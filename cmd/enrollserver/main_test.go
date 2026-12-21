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
	body, err := encodeProfile("dummy-challenge", "com.apple.mgmt.External.example")
	if err != nil {
		t.Fatal(err)
	}
	handler := profileHandler(body)

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req := httptest.NewRequest(method, "/mdm/enroll", strings.NewReader("device-info"))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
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

func TestProfileHandlerRejectsPut(t *testing.T) {
	handler := profileHandler([]byte("profile"))
	req := httptest.NewRequest(http.MethodPut, "/mdm/enroll", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status %d", rec.Code)
	}
}
