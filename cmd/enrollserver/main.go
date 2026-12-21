// Command enrollserver serves the Pay2Own enrollment profile at /mdm/enroll.
// SCEP_CHALLENGE is read from the environment and is not printed.
// PUSH_TOPIC is optional: when it is unset, the topic is read from NanoMDM's
// stored push certificate after that certificate has been uploaded.
package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"howett.net/plist"
	"pay2own.com/mdm/internal/enrollprofile"
)

const (
	defaultListen = "127.0.0.1:8082"
	contentType   = "application/x-apple-aspen-config"
	maxBody       = 1 << 20
	lookupTimeout = 5 * time.Second
)

func main() {
	challenge := os.Getenv("SCEP_CHALLENGE")
	if challenge == "" {
		fmt.Fprintln(os.Stderr, "SCEP_CHALLENGE must be set")
		os.Exit(1)
	}

	src := &profileSource{
		challenge: challenge,
		topic:     os.Getenv("PUSH_TOPIC"),
		dsn:       os.Getenv("NANOMDM_STORAGE_DSN"),
	}
	if src.topic != "" {
		if _, err := src.profile(); err != nil {
			fmt.Fprintf(os.Stderr, "encode profile: %v\n", err)
			os.Exit(1)
		}
	}

	listen := os.Getenv("ENROLL_LISTEN")
	if listen == "" {
		listen = defaultListen
	}

	mux := http.NewServeMux()
	mux.Handle("/mdm/enroll", src)
	mux.Handle("/mdm/enroll/", src)

	log.Printf("enroll listen %s", listen)
	if err := http.ListenAndServe(listen, mux); err != nil {
		fmt.Fprintf(os.Stderr, "listen: %v\n", err)
		os.Exit(1)
	}
}

type profileSource struct {
	challenge string
	topic     string
	body      []byte
	dsn       string
	mu        sync.Mutex
}

func (s *profileSource) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet, http.MethodPost, http.MethodHead:
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxBody))
		_ = r.Body.Close()
	}

	body, err := s.profile()
	if err != nil {
		http.Error(w, "enrollment profile unavailable", http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="enroll.mobileconfig"`)
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func (s *profileSource) profile() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.body) > 0 {
		return s.body, nil
	}

	topic := s.topic
	if topic == "" {
		fetched, err := fetchTopic(s.dsn)
		if err != nil {
			return nil, err
		}
		topic = fetched
		s.topic = topic
	}

	body, err := encodeProfile(s.challenge, topic)
	if err != nil {
		return nil, err
	}
	s.body = body
	return body, nil
}

func encodeProfile(challenge, topic string) ([]byte, error) {
	var buf bytes.Buffer
	if err := plist.NewEncoder(&buf).Encode(enrollprofile.Build(challenge, topic)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// fetchTopic reads the topic NanoMDM stored after PUT /v1/pushcert.
// NanoMDM v0.9.0 has no GET for that certificate, so the topic comes from
// the push_certs table. The private key is never selected.
func fetchTopic(dsn string) (string, error) {
	if dsn == "" {
		return "", fmt.Errorf("push topic is not available")
	}
	ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
	defer cancel()

	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return "", fmt.Errorf("push topic lookup failed")
	}
	defer conn.Close(ctx)

	var topic string
	err = conn.QueryRow(ctx, `SELECT topic FROM push_certs ORDER BY updated_at DESC LIMIT 1`).Scan(&topic)
	if err != nil {
		return "", fmt.Errorf("push topic is not available")
	}
	if topic == "" {
		return "", fmt.Errorf("push topic is empty")
	}
	return topic, nil
}
