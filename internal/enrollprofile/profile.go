// Package enrollprofile builds the Pay2Own MDM enrollment profile.
package enrollprofile

const (
	SCEPURL = "https://mdm.pay2own.app/scep"
	MDMURL  = "https://mdm.pay2own.app/mdm"

	profileUUID = "5996D68F-CCED-4698-A8B0-A92A13B62E54"
	scepUUID    = "17B46F01-D0CC-440A-9FCB-18A96976E1E6"
	mdmUUID     = "6EA0AC07-BB01-4D3D-B2F1-0BFABC024F68"
)

type Configuration struct {
	PayloadDisplayName  string `plist:"PayloadDisplayName"`
	PayloadIdentifier   string `plist:"PayloadIdentifier"`
	PayloadOrganization string `plist:"PayloadOrganization"`
	PayloadScope        string `plist:"PayloadScope"`
	PayloadType         string `plist:"PayloadType"`
	PayloadUUID         string `plist:"PayloadUUID"`
	PayloadVersion      int    `plist:"PayloadVersion"`
	PayloadContent      []any  `plist:"PayloadContent"`
}

type scepPayload struct {
	PayloadIdentifier string    `plist:"PayloadIdentifier"`
	PayloadType       string    `plist:"PayloadType"`
	PayloadUUID       string    `plist:"PayloadUUID"`
	PayloadVersion    int       `plist:"PayloadVersion"`
	PayloadContent    scepInner `plist:"PayloadContent"`
}

type scepInner struct {
	URL       string `plist:"URL"`
	Challenge string `plist:"Challenge"`
	KeyType   string `plist:"Key Type"`
	KeyUsage  int    `plist:"Key Usage"`
	Keysize   int    `plist:"Keysize"`
}

type mdmPayload struct {
	PayloadIdentifier       string   `plist:"PayloadIdentifier"`
	PayloadType             string   `plist:"PayloadType"`
	PayloadUUID             string   `plist:"PayloadUUID"`
	PayloadVersion          int      `plist:"PayloadVersion"`
	AccessRights            int      `plist:"AccessRights"`
	CheckOutWhenRemoved     bool     `plist:"CheckOutWhenRemoved"`
	IdentityCertificateUUID string   `plist:"IdentityCertificateUUID"`
	ServerCapabilities      []string `plist:"ServerCapabilities"`
	ServerURL               string   `plist:"ServerURL"`
	SignMessage             bool     `plist:"SignMessage"`
	Topic                   string   `plist:"Topic"`
}

// Build returns the enrollment profile for the given SCEP challenge and push topic.
// The payload UUIDs stay the same so a retried download updates the same profile.
func Build(challenge, topic string) Configuration {
	return Configuration{
		PayloadDisplayName:  "Pay2Own",
		PayloadIdentifier:   "com.pay2own.mdm.enroll",
		PayloadOrganization: "Pay2Own",
		PayloadScope:        "System",
		PayloadType:         "Configuration",
		PayloadUUID:         profileUUID,
		PayloadVersion:      1,
		PayloadContent: []any{
			scepPayload{
				PayloadIdentifier: "com.pay2own.mdm.scep",
				PayloadType:       "com.apple.security.scep",
				PayloadUUID:       scepUUID,
				PayloadVersion:    1,
				PayloadContent: scepInner{
					URL:       SCEPURL,
					Challenge: challenge,
					KeyType:   "RSA",
					KeyUsage:  5,
					Keysize:   2048,
				},
			},
			mdmPayload{
				PayloadIdentifier:       "com.pay2own.mdm",
				PayloadType:             "com.apple.mdm",
				PayloadUUID:             mdmUUID,
				PayloadVersion:          1,
				AccessRights:            8191,
				CheckOutWhenRemoved:     true,
				IdentityCertificateUUID: scepUUID,
				ServerCapabilities: []string{
					"com.apple.mdm.per-user-connections",
					"com.apple.mdm.bootstraptoken",
					"com.apple.mdm.token",
				},
				ServerURL:   MDMURL,
				SignMessage: true,
				Topic:       topic,
			},
		},
	}
}
