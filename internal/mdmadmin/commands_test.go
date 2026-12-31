package mdmadmin

import (
	"strings"
	"testing"

	"howett.net/plist"
)

func TestBatteryLevelFormatsAsPercentage(t *testing.T) {
	raw := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>QueryResponses</key>
	<dict>
		<key>BatteryLevel</key>
		<real>0.94</real>
		<key>DeviceName</key>
		<string>INSTACLEAN's MacBook Air</string>
	</dict>
	<key>Status</key>
	<string>Acknowledged</string>
</dict>
</plist>`
	facts := summarizeResult("DeviceInformation", "Acknowledged", raw)
	got := map[string]string{}
	for _, fact := range facts {
		got[fact.Label] = fact.Value
	}
	if got["BatteryLevel"] != "94%" {
		t.Fatalf("BatteryLevel %q", got["BatteryLevel"])
	}
	if got["DeviceName"] != "INSTACLEAN's MacBook Air" {
		t.Fatalf("DeviceName %q", got["DeviceName"])
	}
}

func TestBatteryLevelUnknownWhenUnavailable(t *testing.T) {
	if got := formatBatteryLevel(-1.0); got != "Unknown" {
		t.Fatalf("got %q", got)
	}
}

func TestDeviceLockPlistIncludesPIN(t *testing.T) {
	body, err := commandPlist("11111111-1111-4111-8111-111111111111", "DeviceLock", commandOpts{PIN: "A1B2C3"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "DeviceLock") || !strings.Contains(string(body), "A1B2C3") {
		t.Fatalf("body %s", body)
	}
}

func TestScheduleOSUpdatePlistUsesSafeAction(t *testing.T) {
	body, err := commandPlist("11111111-1111-4111-8111-111111111111", "ScheduleOSUpdate", commandOpts{
		ProductKey:    "MSU_UPDATE_TEST",
		InstallAction: "Default",
	})
	if err != nil {
		t.Fatal(err)
	}
	got := string(body)
	for _, want := range []string{"ScheduleOSUpdate", "MSU_UPDATE_TEST", "Default"} {
		if !strings.Contains(got, want) {
			t.Fatalf("body missing %q: %s", want, got)
		}
	}
	if strings.Contains(got, "InstallForceRestart") || strings.Contains(got, "InstallASAP") {
		t.Fatalf("unsafe action in body %s", got)
	}
}

func TestInstalledApplicationListSummary(t *testing.T) {
	raw := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>InstalledApplicationList</key>
	<array>
		<dict>
			<key>Name</key>
			<string>Safari</string>
			<key>ShortVersion</key>
			<string>18.2</string>
		</dict>
	</array>
	<key>Status</key>
	<string>Acknowledged</string>
</dict>
</plist>`
	facts := summarizeResult("InstalledApplicationList", "Acknowledged", raw)
	got := map[string]string{}
	for _, fact := range facts {
		got[fact.Label] = fact.Value
	}
	if got["Apps"] != "1 installed" {
		t.Fatalf("Apps %q", got["Apps"])
	}
	if got["App"] != "Safari 18.2" {
		t.Fatalf("App %q", got["App"])
	}
}

func TestAvailableOSUpdatesSummary(t *testing.T) {
	raw := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AvailableOSUpdates</key>
	<array>
		<dict>
			<key>HumanReadableName</key>
			<string>macOS Sonoma</string>
			<key>Version</key>
			<string>14.8.10</string>
			<key>ProductKey</key>
			<string>MSU_UPDATE_TEST</string>
		</dict>
	</array>
	<key>Status</key>
	<string>Acknowledged</string>
</dict>
</plist>`
	facts := summarizeResult("AvailableOSUpdates", "Acknowledged", raw)
	found := false
	for _, fact := range facts {
		if fact.Label == "Update" && strings.Contains(fact.Value, "MSU_UPDATE_TEST") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing update fact: %#v", facts)
	}
}

func TestHideAdminProfileListsNamedUser(t *testing.T) {
	body, err := commandPlist("11111111-1111-4111-8111-111111111111", "InstallProfile", commandOpts{HiddenUsers: []string{"maintenance", "shop"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "InstallProfile") {
		t.Fatalf("body %s", body)
	}
	var command struct {
		Command struct {
			Payload []byte `plist:"Payload"`
		} `plist:"Command"`
	}
	if _, err := plist.Unmarshal(body, &command); err != nil {
		t.Fatal(err)
	}
	var profile struct {
		PayloadIdentifier string
		PayloadContent    []struct {
			PayloadType    string
			PayloadContent map[string]struct {
				Forced []struct {
					Settings map[string][]string `plist:"mcx_preference_settings"`
				}
			}
		}
	}
	if _, err := plist.Unmarshal(command.Command.Payload, &profile); err != nil {
		t.Fatal(err)
	}
	if profile.PayloadIdentifier != hideAdminProfileID || len(profile.PayloadContent) != 1 {
		t.Fatalf("unexpected profile: %#v", profile)
	}
	payload := profile.PayloadContent[0]
	forced := payload.PayloadContent["com.apple.loginwindow"].Forced
	if payload.PayloadType != "com.apple.ManagedClient.preferences" || len(payload.PayloadContent) != 1 || len(forced) != 1 {
		t.Fatalf("unexpected payload: %#v", payload)
	}
	names := forced[0].Settings["HiddenUsersList"]
	if len(forced[0].Settings) != 1 || len(names) != 2 || names[0] != "maintenance" || names[1] != "shop" {
		t.Fatalf("unexpected login preferences: %#v", forced)
	}
}

func TestParseHiddenUsersRejectsUnsafeName(t *testing.T) {
	if _, err := parseHiddenUsers("admin;rm"); err == nil {
		t.Fatal("expected invalid short name")
	}
	users, err := parseHiddenUsers("admin, shop")
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 2 || users[0] != "admin" || users[1] != "shop" {
		t.Fatalf("users %#v", users)
	}
}

func TestEmptyUpdateSnapshotSuggestsRefresh(t *testing.T) {
	facts := updateFacts(map[string]any{"AvailableOSUpdates": []any{}})
	if len(facts) != 1 || !strings.Contains(facts[0].Value, "Refresh available updates") {
		t.Fatalf("unexpected empty update summary: %#v", facts)
	}
}
