package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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

func TestProfileHandlerReadsTopicFromNanoMDM(t *testing.T) {
	nano := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "nanomdm" || pass != "dummy-api" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/v1/pushcert" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"topic":"com.apple.mgmt.External.example"}`))
	}))
	defer nano.Close()

	src := &profileSource{
		challenge:  "dummy-challenge",
		nanomdmURL: nano.URL,
		apiKey:     "dummy-api",
		client:     nano.Client(),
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
	if profile.PayloadContent[1].Topic != "com.apple.mgmt.External.example" {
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
