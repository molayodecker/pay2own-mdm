package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"howett.net/plist"
)

func TestProfileHandlerServesEnrollmentProfile(t *testing.T) {
	src := &profileSource{
		challenge: "dummy-challenge",
		topic:     "com.apple.mgmt.External.example",
	}

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req := httptest.NewRequest(method, "/mdm/enroll", strings.NewReader("device-info"))
		rec := httptest.NewRecorder()
		src.ServeHTTP(rec, req)
		res := rec.Result()
		got, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s status %d", method, res.StatusCode)
		}
		if res.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("profile must not be cached")
		}
		if ct := res.Header.Get("Content-Type"); ct != contentType {
			t.Fatalf("%s content-type %q", method, ct)
		}
		var profile struct {
			PayloadDisplayName string `plist:"PayloadDisplayName"`
			PayloadContent     []struct {
				PayloadContent struct {
					URL string `plist:"URL"`
				} `plist:"PayloadContent"`
				ServerURL string `plist:"ServerURL"`
				Topic     string `plist:"Topic"`
			} `plist:"PayloadContent"`
		}
		if _, err := plist.Unmarshal(got, &profile); err != nil {
			t.Fatalf("%s plist: %v", method, err)
		}
		if profile.PayloadDisplayName != "Pay2Own" {
			t.Fatalf("%s display %q", method, profile.PayloadDisplayName)
		}
		if profile.PayloadContent[0].PayloadContent.URL != "https://mdm.pay2own.app/scep" {
			t.Fatalf("%s scep url %q", method, profile.PayloadContent[0].PayloadContent.URL)
		}
		if profile.PayloadContent[1].ServerURL != "https://mdm.pay2own.app/mdm" {
			t.Fatalf("%s mdm url %q", method, profile.PayloadContent[1].ServerURL)
		}
	}
}

func TestProfileHandlerUnavailableWithoutTopic(t *testing.T) {
	src := &profileSource{challenge: "dummy-challenge"}
	req := httptest.NewRequest(http.MethodPost, "/mdm/enroll", nil)
	rec := httptest.NewRecorder()
	src.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestProfileHandlerReadsStoredPushCertTopic(t *testing.T) {
	dsn := throwawayNanoMDMDB(t)
	want := "com.apple.mgmt.External.stored-topic"
	insertPushCert(t, dsn, want)

	src := &profileSource{
		challenge: "dummy-challenge",
		dsn:       dsn,
	}
	req := httptest.NewRequest(http.MethodGet, "/mdm/enroll", nil)
	rec := httptest.NewRecorder()
	src.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var profile struct {
		PayloadContent []struct {
			Topic string `plist:"Topic"`
		} `plist:"PayloadContent"`
	}
	if _, err := plist.Unmarshal(rec.Body.Bytes(), &profile); err != nil {
		t.Fatal(err)
	}
	if profile.PayloadContent[1].Topic != want {
		t.Fatalf("topic %q", profile.PayloadContent[1].Topic)
	}
}

func TestNanoMDMPushCertGETDoesNotReturnStoredTopic(t *testing.T) {
	bin := nanomdmBinary(t)
	dsn := throwawayNanoMDMDB(t)
	apiKey := "dummy-api"
	addr := freeAddr(t)
	caPath := writeTempCA(t)

	cmd := exec.Command(bin,
		"-ca", caPath,
		"-api", apiKey,
		"-storage", "pgsql",
		"-storage-dsn", dsn,
		"-listen", addr,
		"-disable-mdm",
	)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	waitHTTP(t, "http://"+addr+"/version")

	client := &http.Client{Timeout: 5 * time.Second}
	getReq, err := http.NewRequest(http.MethodGet, "http://"+addr+"/v1/pushcert", nil)
	if err != nil {
		t.Fatal(err)
	}
	getReq.SetBasicAuth("nanomdm", apiKey)
	getRes, err := client.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	getBody, _ := io.ReadAll(getRes.Body)
	getRes.Body.Close()
	if getRes.StatusCode == http.StatusOK {
		t.Fatalf("GET /v1/pushcert returned 200: %s", getBody)
	}

	src := &profileSource{challenge: "dummy-challenge", dsn: dsn}
	before := httptest.NewRecorder()
	src.ServeHTTP(before, httptest.NewRequest(http.MethodGet, "/mdm/enroll", nil))
	if before.Code != http.StatusServiceUnavailable {
		t.Fatalf("before upload status %d", before.Code)
	}

	topic := "com.apple.mgmt.External.nanomdm-v090"
	certPEM, keyPEM := pushCertPEM(t, topic)
	putReq, err := http.NewRequest(http.MethodPut, "http://"+addr+"/v1/pushcert", bytes.NewReader(append(certPEM, keyPEM...)))
	if err != nil {
		t.Fatal(err)
	}
	putReq.SetBasicAuth("nanomdm", apiKey)
	putRes, err := client.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	putBody, _ := io.ReadAll(putRes.Body)
	putRes.Body.Close()
	if putRes.StatusCode != http.StatusOK {
		t.Fatalf("PUT /v1/pushcert status %d: %s", putRes.StatusCode, putBody)
	}
	var uploaded struct {
		Topic string `json:"topic"`
	}
	if err := json.Unmarshal(putBody, &uploaded); err != nil {
		t.Fatal(err)
	}
	if uploaded.Topic != topic {
		t.Fatalf("uploaded topic %q", uploaded.Topic)
	}

	getAfter, err := http.NewRequest(http.MethodGet, "http://"+addr+"/v1/pushcert", nil)
	if err != nil {
		t.Fatal(err)
	}
	getAfter.SetBasicAuth("nanomdm", apiKey)
	getAfterRes, err := client.Do(getAfter)
	if err != nil {
		t.Fatal(err)
	}
	getAfterBody, _ := io.ReadAll(getAfterRes.Body)
	getAfterRes.Body.Close()
	if getAfterRes.StatusCode == http.StatusOK {
		t.Fatalf("GET /v1/pushcert after upload returned 200: %s", getAfterBody)
	}

	after := httptest.NewRecorder()
	src.ServeHTTP(after, httptest.NewRequest(http.MethodGet, "/mdm/enroll", nil))
	if after.Code != http.StatusOK {
		t.Fatalf("after upload status %d", after.Code)
	}
	var profile struct {
		PayloadContent []struct {
			Topic string `plist:"Topic"`
		} `plist:"PayloadContent"`
	}
	if _, err := plist.Unmarshal(after.Body.Bytes(), &profile); err != nil {
		t.Fatal(err)
	}
	if profile.PayloadContent[1].Topic != topic {
		t.Fatalf("topic %q", profile.PayloadContent[1].Topic)
	}
}

func TestProfileHandlerRejectsPut(t *testing.T) {
	src := &profileSource{challenge: "dummy-challenge", topic: "com.apple.mgmt.External.example"}
	req := httptest.NewRequest(http.MethodPut, "/mdm/enroll", nil)
	rec := httptest.NewRecorder()
	src.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status %d", rec.Code)
	}
}

func throwawayNanoMDMDB(t *testing.T) string {
	t.Helper()
	adminDSN := os.Getenv("NANOMDM_TEST_ADMIN_DSN")
	if adminDSN == "" {
		adminDSN = "postgres:///postgres?host=/tmp"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	admin, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		if os.Getenv("NANOMDM_TEST_ADMIN_DSN") != "" {
			t.Fatal("configured test database unavailable")
		}
		t.Skip("local postgres unavailable")
	}
	defer admin.Close(ctx)

	name := fmt.Sprintf("nanomdm_enroll_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dropCancel()
		dropAdmin, err := pgx.Connect(dropCtx, adminDSN)
		if err != nil {
			return
		}
		defer dropAdmin.Close(dropCtx)
		_, _ = dropAdmin.Exec(dropCtx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	})

	target, err := url.Parse(adminDSN)
	if err != nil || (target.Scheme != "postgres" && target.Scheme != "postgresql") || target.Query().Has("dbname") {
		t.Fatal("expected a PostgreSQL URL with database in the path")
	}
	target.Path = "/" + name
	dsn := target.String()
	schema, err := os.ReadFile(filepath.Join("..", "..", "schema", "nanomdm.sql"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	db, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	if _, err := db.Exec(ctx, string(schema)); err != nil {
		t.Fatalf("apply schema: %v", err)
	}
	return dsn
}

func insertPushCert(t *testing.T, dsn, topic string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	_, err = conn.Exec(ctx, `
		INSERT INTO push_certs (topic, cert_pem, key_pem, stale_token)
		VALUES ($1, $2, $3, 1)
	`, topic, "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n")
	if err != nil {
		t.Fatal(err)
	}
}

func nanomdmBinary(t *testing.T) string {
	t.Helper()
	if path, err := exec.LookPath("nanomdm"); err == nil {
		return path
	}
	local := filepath.Join("..", "..", "nanomdm-darwin-arm64")
	if _, err := os.Stat(local); err == nil {
		return local
	}
	t.Skip("nanomdm v0.9.0 binary not found")
	return ""
}

func writeTempCA(t *testing.T) string {
	t.Helper()
	certPEM, _ := selfSignedPEM(t, "Pay2Own test CA", "")
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func pushCertPEM(t *testing.T, topic string) ([]byte, []byte) {
	t.Helper()
	return selfSignedPEM(t, "MDM Push", topic)
}

func selfSignedPEM(t *testing.T, commonName, topic string) ([]byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	if topic != "" {
		tmpl.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{
			Type:  asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1},
			Value: topic,
		}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return certPEM, keyPEM
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func waitHTTP(t *testing.T, url string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		res, err := http.Get(url)
		if err == nil {
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", url)
}
