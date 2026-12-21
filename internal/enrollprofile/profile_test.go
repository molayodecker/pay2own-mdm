package enrollprofile

import (
	"bytes"
	"testing"

	"howett.net/plist"
)

func TestBuild(t *testing.T) {
	const challenge = "dummy-challenge"
	const topic = "com.apple.mgmt.External.example"
	profile := Build(challenge, topic)

	var buf bytes.Buffer
	enc := plist.NewEncoder(&buf)
	if err := enc.Encode(profile); err != nil {
		t.Fatal(err)
	}

	var got struct {
		PayloadDisplayName string `plist:"PayloadDisplayName"`
		PayloadScope       string `plist:"PayloadScope"`
		PayloadUUID        string `plist:"PayloadUUID"`
		PayloadContent     []struct {
			PayloadType    string `plist:"PayloadType"`
			PayloadUUID    string `plist:"PayloadUUID"`
			PayloadContent struct {
				URL       string `plist:"URL"`
				Challenge string `plist:"Challenge"`
				KeyType   string `plist:"Key Type"`
				KeyUsage  int    `plist:"Key Usage"`
				Keysize   int    `plist:"Keysize"`
			} `plist:"PayloadContent"`
			ServerURL               string `plist:"ServerURL"`
			Topic                   string `plist:"Topic"`
			IdentityCertificateUUID string `plist:"IdentityCertificateUUID"`
		} `plist:"PayloadContent"`
	}
	if _, err := plist.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.PayloadDisplayName != "Pay2Own" {
		t.Fatalf("display name %q", got.PayloadDisplayName)
	}
	if got.PayloadScope != "System" {
		t.Fatalf("scope %q", got.PayloadScope)
	}
	if got.PayloadUUID != profileUUID {
		t.Fatalf("profile uuid %q", got.PayloadUUID)
	}
	if len(got.PayloadContent) != 2 {
		t.Fatalf("payloads %d", len(got.PayloadContent))
	}
	scep := got.PayloadContent[0]
	if scep.PayloadContent.URL != SCEPURL || scep.PayloadContent.Challenge != challenge {
		t.Fatalf("scep payload url=%q", scep.PayloadContent.URL)
	}
	if scep.PayloadContent.KeyType != "RSA" || scep.PayloadContent.KeyUsage != 5 || scep.PayloadContent.Keysize != 2048 {
		t.Fatalf("scep key type=%q usage=%d size=%d", scep.PayloadContent.KeyType, scep.PayloadContent.KeyUsage, scep.PayloadContent.Keysize)
	}
	if scep.PayloadUUID != scepUUID {
		t.Fatalf("scep uuid %q", scep.PayloadUUID)
	}
	mdm := got.PayloadContent[1]
	if mdm.ServerURL != MDMURL || mdm.Topic != topic {
		t.Fatalf("mdm url=%q topic=%q", mdm.ServerURL, mdm.Topic)
	}
	if mdm.IdentityCertificateUUID != scepUUID {
		t.Fatalf("identity uuid %q", mdm.IdentityCertificateUUID)
	}

	again := Build(challenge, topic)
	if again.PayloadUUID != profile.PayloadUUID {
		t.Fatal("profile uuid changed between builds")
	}
}
