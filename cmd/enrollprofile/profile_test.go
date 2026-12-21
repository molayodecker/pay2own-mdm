package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"howett.net/plist"
	"pay2own.com/mdm/internal/enrollprofile"
)

func TestBuildProfile(t *testing.T) {
	const challenge = "dummy-challenge"
	const topic = "com.apple.mgmt.External.example"
	profile := enrollprofile.Build(challenge, topic)

	var buf bytes.Buffer
	enc := plist.NewEncoder(&buf)
	if err := enc.Encode(profile); err != nil {
		t.Fatal(err)
	}

	var got struct {
		PayloadDisplayName string `plist:"PayloadDisplayName"`
		PayloadContent     []struct {
			PayloadType    string `plist:"PayloadType"`
			PayloadContent struct {
				URL       string `plist:"URL"`
				Challenge string `plist:"Challenge"`
				KeyType   string `plist:"Key Type"`
				KeyUsage  int    `plist:"Key Usage"`
				Keysize   int    `plist:"Keysize"`
			} `plist:"PayloadContent"`
			ServerURL string `plist:"ServerURL"`
			Topic     string `plist:"Topic"`
		} `plist:"PayloadContent"`
	}
	if _, err := plist.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.PayloadDisplayName != "Pay2Own" {
		t.Fatalf("display name %q", got.PayloadDisplayName)
	}
	if len(got.PayloadContent) != 2 {
		t.Fatalf("payloads %d", len(got.PayloadContent))
	}
	scep := got.PayloadContent[0]
	if scep.PayloadContent.URL != enrollprofile.SCEPURL || scep.PayloadContent.Challenge != challenge {
		t.Fatalf("scep payload url=%q", scep.PayloadContent.URL)
	}
	if scep.PayloadContent.KeyType != "RSA" || scep.PayloadContent.KeyUsage != 5 || scep.PayloadContent.Keysize != 2048 {
		t.Fatalf("scep key type=%q usage=%d size=%d", scep.PayloadContent.KeyType, scep.PayloadContent.KeyUsage, scep.PayloadContent.Keysize)
	}
	mdm := got.PayloadContent[1]
	if mdm.ServerURL != enrollprofile.MDMURL || mdm.Topic != topic {
		t.Fatalf("mdm url=%q topic=%q", mdm.ServerURL, mdm.Topic)
	}
}

func TestTopicFileAndStdoutOmitsChallenge(t *testing.T) {
	dir := t.TempDir()
	topicPath := filepath.Join(dir, "pushcert.json")
	if err := os.WriteFile(topicPath, []byte(`{"topic":"com.apple.mgmt.External.example","not_after":"2030-01-01T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "enroll.mobileconfig")
	t.Setenv("SCEP_CHALLENGE", "dummy-challenge")
	t.Setenv("PUSH_TOPIC", "com.apple.mgmt.External.ignored")

	var stdout, stderr bytes.Buffer
	code := run([]string{"-topic-file", topicPath, "-o", outPath}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "dummy-challenge") || strings.Contains(stderr.String(), "dummy-challenge") {
		t.Fatal("output included the SCEP challenge")
	}
	if !strings.Contains(stdout.String(), "topic com.apple.mgmt.External.example") {
		t.Fatalf("stdout %q", stdout.String())
	}
	if _, err := os.Stat(outPath); err != nil {
		t.Fatal(err)
	}
}
