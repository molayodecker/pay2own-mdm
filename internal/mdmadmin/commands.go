package mdmadmin

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode"

	"howett.net/plist"
)

var allowedCommands = map[string]bool{
	"DeviceInformation":        true,
	"ProfileList":              true,
	"SecurityInfo":             true,
	"InstalledApplicationList": true,
	"DeviceLock":               true,
	"ScheduleOSUpdateScan":     true,
	"AvailableOSUpdates":       true,
	"ScheduleOSUpdate":         true,
	"OSUpdateStatus":           true,
	"CheckForUpdates":          true,
}

var allowedInstallActions = map[string]bool{
	"Default":      true,
	"DownloadOnly": true,
	"NotifyOnly":   true,
	"InstallLater": true,
}

type commandOpts struct {
	PIN            string
	ProductKey     string
	ProductVersion string
	InstallAction  string
}

func newCommandUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s-%s-%s-%s-%s", hex.EncodeToString(b[0:4]), hex.EncodeToString(b[4:6]), hex.EncodeToString(b[6:8]), hex.EncodeToString(b[8:10]), hex.EncodeToString(b[10:])), nil
}

func commandPlist(uuid, requestType string, opts commandOpts) ([]byte, error) {
	command := map[string]any{"RequestType": requestType}
	switch requestType {
	case "DeviceInformation":
		command["Queries"] = []string{
			"DeviceName",
			"OSVersion",
			"ModelName",
			"Model",
			"ProductName",
			"SerialNumber",
			"BatteryLevel",
			"IsSupervised",
			"PINRequiredForDeviceLock",
		}
	case "InstalledApplicationList":
		command["Items"] = []string{"Identifier", "Name", "ShortVersion", "Version"}
	case "DeviceLock":
		if opts.PIN != "" {
			command["PIN"] = opts.PIN
		}
	case "ScheduleOSUpdateScan":
		command["Force"] = true
	case "ScheduleOSUpdate":
		item := map[string]any{"InstallAction": opts.InstallAction}
		if opts.ProductKey != "" {
			item["ProductKey"] = opts.ProductKey
		}
		if opts.ProductVersion != "" {
			item["ProductVersion"] = opts.ProductVersion
		}
		command["Updates"] = []map[string]any{item}
	}
	var buf bytes.Buffer
	if err := plist.NewEncoder(&buf).Encode(map[string]any{
		"CommandUUID": uuid,
		"Command":     command,
	}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func validLockPIN(pin string) bool {
	if pin == "" {
		return true
	}
	if len(pin) != 6 {
		return false
	}
	for _, r := range pin {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func (h *Handler) enqueue(ctx context.Context, enrollmentID, requestType string, opts commandOpts) (string, error) {
	if h.nanomdmURL == "" || h.apiKey == "" {
		return "", fmt.Errorf("nanomdm api is not configured")
	}
	uuid, err := newCommandUUID()
	if err != nil {
		return "", err
	}
	body, err := commandPlist(uuid, requestType, opts)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, strings.TrimRight(h.nanomdmURL, "/")+"/v1/enqueue/"+enrollmentID, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.SetBasicAuth("nanomdm", h.apiKey)
	req.Header.Set("Content-Type", "application/xml")
	res, err := h.client.Do(req)
	if err != nil {
		// NanoMDM may have committed the command before the response was lost.
		return uuid, err
	}
	defer res.Body.Close()
	resBody, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode == http.StatusOK || res.StatusCode == http.StatusMultiStatus {
		return uuid, nil
	}
	var result struct {
		CommandUUID string `json:"command_uuid"`
	}
	_ = json.Unmarshal(resBody, &result)
	if result.CommandUUID != "" {
		return result.CommandUUID, fmt.Errorf("enqueue status %d", res.StatusCode)
	}
	return uuid, fmt.Errorf("enqueue status %d", res.StatusCode)
}

func (h *Handler) waitForResult(ctx context.Context, enrollmentID, commandUUID string) Command {
	deadline := time.Now().Add(8 * time.Second)
	var last Command
	for time.Now().Before(deadline) {
		cmd, err := h.store.Command(ctx, enrollmentID, commandUUID)
		if err == nil {
			last = cmd
			if cmd.Status != "" && cmd.Status != "NotNow" {
				return cmd
			}
		}
		select {
		case <-ctx.Done():
			return last
		case <-time.After(400 * time.Millisecond):
		}
	}
	return last
}

func summarizeResult(requestType, status, raw string) []Fact {
	if status == "" {
		return []Fact{{Label: "Status", Value: "Waiting for the device"}}
	}
	facts := []Fact{{Label: "Status", Value: status}}
	if raw == "" {
		return facts
	}
	var payload map[string]any
	if _, err := plist.Unmarshal([]byte(raw), &payload); err != nil {
		return facts
	}
	switch requestType {
	case "DeviceInformation":
		facts = append(facts, queryFacts(payload, []string{
			"DeviceName", "ModelName", "Model", "ProductName", "OSVersion", "SerialNumber", "BatteryLevel", "IsSupervised", "PINRequiredForDeviceLock",
		})...)
	case "SecurityInfo":
		facts = append(facts, nestedFacts(payload, "SecurityInfo", []string{
			"PasscodePresent", "PasscodeCompliant", "HardwareEncryptionCaps",
		})...)
	case "ProfileList":
		facts = append(facts, profileFacts(payload)...)
	case "InstalledApplicationList":
		facts = append(facts, applicationFacts(payload)...)
	case "AvailableOSUpdates":
		facts = append(facts, updateFacts(payload)...)
	case "ScheduleOSUpdate":
		facts = append(facts, scheduleFacts(payload)...)
	case "OSUpdateStatus":
		facts = append(facts, updateStatusFacts(payload)...)
	case "ScheduleOSUpdateScan":
		if value, ok := payload["ScanInitiated"]; ok {
			facts = append(facts, Fact{Label: "Scan started", Value: formatValue(value)})
		}
	case "DeviceLock":
		if value, ok := payload["MessageResult"]; ok {
			facts = append(facts, Fact{Label: "Lock screen message", Value: formatValue(value)})
		}
	}
	return facts
}

func queryFacts(payload map[string]any, keys []string) []Fact {
	responses, _ := payload["QueryResponses"].(map[string]any)
	if responses == nil {
		return nil
	}
	var facts []Fact
	for _, key := range keys {
		if value, ok := responses[key]; ok {
			facts = append(facts, Fact{Label: key, Value: formatQueryValue(key, value)})
		}
	}
	return facts
}

func nestedFacts(payload map[string]any, field string, keys []string) []Fact {
	nested, _ := payload[field].(map[string]any)
	if nested == nil {
		return nil
	}
	var facts []Fact
	for _, key := range keys {
		if value, ok := nested[key]; ok {
			facts = append(facts, Fact{Label: key, Value: formatValue(value)})
		}
	}
	return facts
}

func profileFacts(payload map[string]any) []Fact {
	raw, _ := payload["ProfileList"].([]any)
	if len(raw) == 0 {
		return []Fact{{Label: "Profiles", Value: "None reported"}}
	}
	var facts []Fact
	for _, item := range raw {
		profile, _ := item.(map[string]any)
		if profile == nil {
			continue
		}
		name := formatValue(profile["PayloadDisplayName"])
		id := formatValue(profile["PayloadIdentifier"])
		if name == "" {
			name = id
		}
		if name == "" {
			continue
		}
		facts = append(facts, Fact{Label: "Profile", Value: name})
	}
	return facts
}

func applicationFacts(payload map[string]any) []Fact {
	raw, _ := payload["InstalledApplicationList"].([]any)
	if len(raw) == 0 {
		return []Fact{{Label: "Apps", Value: "None reported"}}
	}
	type app struct {
		name    string
		version string
	}
	var apps []app
	for _, item := range raw {
		entry, _ := item.(map[string]any)
		if entry == nil {
			continue
		}
		name := formatValue(entry["Name"])
		if name == "" {
			name = formatValue(entry["Identifier"])
		}
		if name == "" {
			continue
		}
		version := formatValue(entry["ShortVersion"])
		if version == "" {
			version = formatValue(entry["Version"])
		}
		apps = append(apps, app{name: name, version: version})
	}
	sort.Slice(apps, func(i, j int) bool { return strings.ToLower(apps[i].name) < strings.ToLower(apps[j].name) })
	facts := []Fact{{Label: "Apps", Value: fmt.Sprintf("%d installed", len(apps))}}
	limit := len(apps)
	if limit > 40 {
		limit = 40
	}
	for _, item := range apps[:limit] {
		value := item.name
		if item.version != "" {
			value += " " + item.version
		}
		facts = append(facts, Fact{Label: "App", Value: value})
	}
	if len(apps) > limit {
		facts = append(facts, Fact{Label: "App", Value: fmt.Sprintf("and %d more", len(apps)-limit)})
	}
	return facts
}

func updateFacts(payload map[string]any) []Fact {
	raw, _ := payload["AvailableOSUpdates"].([]any)
	if len(raw) == 0 {
		return []Fact{{Label: "Updates", Value: "None reported yet. Refresh available updates after the scan finishes."}}
	}
	var facts []Fact
	for _, item := range raw {
		update, _ := item.(map[string]any)
		if update == nil {
			continue
		}
		name := formatValue(update["HumanReadableName"])
		version := formatValue(update["Version"])
		key := formatValue(update["ProductKey"])
		value := strings.TrimSpace(strings.Join([]string{name, version}, " "))
		if key != "" {
			if value != "" {
				value += " · " + key
			} else {
				value = key
			}
		}
		if value == "" {
			continue
		}
		facts = append(facts, Fact{Label: "Update", Value: value})
	}
	if len(facts) == 0 {
		return []Fact{{Label: "Updates", Value: "None reported yet. Refresh available updates after the scan finishes."}}
	}
	return facts
}

func scheduleFacts(payload map[string]any) []Fact {
	raw, _ := payload["UpdateResults"].([]any)
	var facts []Fact
	for _, item := range raw {
		result, _ := item.(map[string]any)
		if result == nil {
			continue
		}
		key := formatValue(result["ProductKey"])
		status := formatValue(result["Status"])
		action := formatValue(result["InstallAction"])
		value := strings.TrimSpace(strings.Join([]string{key, action, status}, " · "))
		if value == "" {
			continue
		}
		facts = append(facts, Fact{Label: "Update", Value: value})
	}
	return facts
}

func updateStatusFacts(payload map[string]any) []Fact {
	raw, _ := payload["OSUpdateStatus"].([]any)
	if len(raw) == 0 {
		return []Fact{{Label: "Updates", Value: "None in progress"}}
	}
	var facts []Fact
	for _, item := range raw {
		status, _ := item.(map[string]any)
		if status == nil {
			continue
		}
		key := formatValue(status["ProductKey"])
		state := formatValue(status["Status"])
		progress := ""
		if value, ok := status["DownloadPercentComplete"]; ok {
			progress = formatBatteryLevel(value)
		}
		value := strings.TrimSpace(strings.Join([]string{key, state, progress}, " · "))
		if value == "" {
			continue
		}
		facts = append(facts, Fact{Label: "Update", Value: value})
	}
	return facts
}

func formatQueryValue(key string, value any) string {
	if key == "BatteryLevel" {
		return formatBatteryLevel(value)
	}
	return formatValue(value)
}

func formatBatteryLevel(value any) string {
	level, ok := asFloat(value)
	if !ok {
		return formatValue(value)
	}
	if level < 0 {
		return "Unknown"
	}
	if level <= 1 {
		level *= 100
	}
	return fmt.Sprintf("%.0f%%", level)
}

func asFloat(value any) (float64, bool) {
	switch v := value.(type) {
	case float64:
		return v, true
	case float32:
		return float64(v), true
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case uint64:
		return float64(v), true
	default:
		return 0, false
	}
}

func formatValue(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case bool:
		if v {
			return "Yes"
		}
		return "No"
	case float64:
		return fmt.Sprintf("%g", v)
	case float32:
		return fmt.Sprintf("%g", v)
	case int:
		return fmt.Sprintf("%d", v)
	case int64:
		return fmt.Sprintf("%d", v)
	case uint64:
		return fmt.Sprintf("%d", v)
	default:
		return fmt.Sprintf("%v", v)
	}
}
