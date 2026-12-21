// Command enrollserver serves the Pay2Own enrollment profile at /mdm/enroll.
// SCEP_CHALLENGE is read from the environment and is not printed.
package main

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"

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
	topic := os.Getenv("PUSH_TOPIC")
	if challenge == "" || topic == "" {
		fmt.Fprintln(os.Stderr, "SCEP_CHALLENGE and PUSH_TOPIC must be set")
		os.Exit(1)
	}

	body, err := encodeProfile(challenge, topic)
	if err != nil {
		fmt.Fprintf(os.Stderr, "encode profile: %v\n", err)
		os.Exit(1)
	}

	listen := os.Getenv("ENROLL_LISTEN")
	if listen == "" {
		listen = defaultListen
	}

	mux := http.NewServeMux()
	mux.Handle("/mdm/enroll", profileHandler(body))
	mux.Handle("/mdm/enroll/", profileHandler(body))

	log.Printf("enroll listen %s", listen)
	if err := http.ListenAndServe(listen, mux); err != nil {
		fmt.Fprintf(os.Stderr, "listen: %v\n", err)
		os.Exit(1)
	}
}

func encodeProfile(challenge, topic string) ([]byte, error) {
	var buf bytes.Buffer
	if err := plist.NewEncoder(&buf).Encode(enrollprofile.Build(challenge, topic)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func profileHandler(body []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Disposition", `attachment; filename="enroll.mobileconfig"`)
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(body)
		}
	})
}
