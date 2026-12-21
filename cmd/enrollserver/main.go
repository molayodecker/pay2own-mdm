// Command enrollserver serves the Pay2Own enrollment profile at /mdm/enroll.
// SCEP_CHALLENGE is read from the environment and is not printed.
// PUSH_TOPIC is optional: when it is unset, the topic is read from NanoMDM
// after the push certificate has been uploaded.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"howett.net/plist"
	"pay2own.com/mdm/internal/enrollprofile"
)

const (
	defaultListen = "127.0.0.1:8082"
	contentType   = "application/x-apple-aspen-config"
	maxBody       = 1 << 20
)

func main() {
	challenge := os.Getenv("SCEP_CHALLENGE")
	if challenge == "" {
		fmt.Fprintln(os.Stderr, "SCEP_CHALLENGE must be set")
		os.Exit(1)
	}

	src := &profileSource{
		challenge:  challenge,
		topic:      os.Getenv("PUSH_TOPIC"),
		nanomdmURL: os.Getenv("NANOMDM_URL"),
		apiKey:     os.Getenv("NANOMDM_API"),
		client:     &http.Client{Timeout: 5 * time.Second},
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
	challenge  string
	topic      string
	body       []byte
	nanomdmURL string
	apiKey     string
	client     *http.Client
	mu         sync.Mutex
}

func (s *profileSource) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
		fetched, err := fetchTopic(s.client, s.nanomdmURL, s.apiKey)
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

func fetchTopic(client *http.Client, nanomdmURL, apiKey string) (string, error) {
	if nanomdmURL == "" || apiKey == "" {
		return "", fmt.Errorf("push topic is not available")
	}
	req, err := http.NewRequest(http.MethodGet, nanomdmURL+"/v1/pushcert", nil)
	if err != nil {
		return "", err
	}
	req.SetBasicAuth("nanomdm", apiKey)
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("pushcert status %d", res.StatusCode)
	}
	var body struct {
		Topic string `json:"topic"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, maxBody)).Decode(&body); err != nil {
		return "", err
	}
	if body.Topic == "" {
		return "", fmt.Errorf("push topic is empty")
	}
	return body.Topic, nil
}
