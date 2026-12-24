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
	"strings"
	"time"

	"howett.net/plist"
)

var allowedCommands = map[string]bool{
	"DeviceInformation": true,
	"ProfileList":       true,
	"SecurityInfo":      true,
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

func commandPlist(uuid, requestType string) ([]byte, error) {
	command := map[string]any{"RequestType": requestType}
	if requestType == "DeviceInformation" {
		command["Queries"] = []string{
			"DeviceName",
			"OSVersion",
			"ModelName",
			"Model",
			"ProductName",
			"SerialNumber",
			"BatteryLevel",
			"IsSupervised",
		}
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

func (h *Handler) enqueue(ctx context.Context, enrollmentID, requestType string) (string, error) {
	if h.nanomdmURL == "" || h.apiKey == "" {
		return "", fmt.Errorf("nanomdm api is not configured")
	}
	uuid, err := newCommandUUID()
	if err != nil {
		return "", err
	}
	body, err := commandPlist(uuid, requestType)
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
			"DeviceName", "ModelName", "Model", "ProductName", "OSVersion", "SerialNumber", "BatteryLevel", "IsSupervised",
		})...)
	case "SecurityInfo":
		facts = append(facts, nestedFacts(payload, "SecurityInfo", []string{
			"PasscodePresent", "PasscodeCompliant", "HardwareEncryptionCaps",
		})...)
	case "ProfileList":
		facts = append(facts, profileFacts(payload)...)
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
			facts = append(facts, Fact{Label: key, Value: formatValue(value)})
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
