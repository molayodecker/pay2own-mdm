package mdmadmin

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"howett.net/plist"
)

func TestAdminRequiresPassword(t *testing.T) {
	h := New(NewStore(""), "", "", "", nil)
	req := httptest.NewRequest(http.MethodGet, "/admin", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestAdminServesBrandAssetsWithoutLogin(t *testing.T) {
	h := New(NewStore(""), "shop-secret", "", "", nil)
	login := get(t, h, "/admin/login", "")
	if login.Code != http.StatusOK {
		t.Fatalf("login status %d", login.Code)
	}
	body := login.Body.String()
	if !strings.Contains(body, "/admin/static/logo-light.png") || !strings.Contains(body, "/admin/static/favicon.png") {
		t.Fatalf("login page missing brand assets: %s", body)
	}
	for _, path := range []string{"/admin/static/logo-light.png", "/admin/static/logo-dark.png", "/admin/static/favicon.png", "/admin/static/favicon-32.png", "/admin/static/apple-touch-icon.png", "/favicon.ico"} {
		res := get(t, h, path, "")
		if res.Code != http.StatusOK {
			t.Fatalf("%s status %d", path, res.Code)
		}
		if ctype := res.Header().Get("Content-Type"); !strings.HasPrefix(ctype, "image/png") {
			t.Fatalf("%s content type %q", path, ctype)
		}
	}
}

func TestAdminLoginAndListsEnrolledDevice(t *testing.T) {
	dsn := throwawayNanoMDMDB(t)
	insertDevice(t, dsn, "BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D", "FVFZ3061M6X7")
	h := New(NewStore(dsn), "shop-secret", "", "", nil)

	login := postForm(t, h, "/admin/login", "", url.Values{"password": {"shop-secret"}})
	if login.Code != http.StatusSeeOther {
		t.Fatalf("login status %d", login.Code)
	}
	cookie := login.Result().Cookies()
	if len(cookie) == 0 {
		t.Fatal("missing session cookie")
	}

	home := get(t, h, "/admin", cookie[0].String())
	if home.Code != http.StatusOK {
		t.Fatalf("home status %d", home.Code)
	}
	body := home.Body.String()
	if !strings.Contains(body, "FVFZ3061M6X7") {
		t.Fatalf("device list missing serial: %s", body)
	}
	if !strings.Contains(body, "/admin/static/logo-dark.png") {
		t.Fatal("device list missing logo")
	}

	page := get(t, h, "/admin/devices/BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D", cookie[0].String())
	if page.Code != http.StatusOK {
		t.Fatalf("device status %d", page.Code)
	}
	body = page.Body.String()
	for _, want := range []string{"Ask for device information", "List installed apps", "Check for updates", "Refresh available updates", "Hide admin user", "Show admin users", "Lock Mac"} {
		if !strings.Contains(body, want) {
			t.Fatalf("device page missing %q", want)
		}
	}
}

func TestAdminRejectsEraseCommand(t *testing.T) {
	dsn := throwawayNanoMDMDB(t)
	insertDevice(t, dsn, "BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D", "FVFZ3061M6X7")
	h := New(NewStore(dsn), "shop-secret", "http://127.0.0.1:9", "dummy-api", nil)
	login := postForm(t, h, "/admin/login", "", url.Values{"password": {"shop-secret"}})
	cookie := login.Result().Cookies()[0]
	csrf := csrfFromHome(t, h, cookie.String())
	res := postForm(t, h, "/admin/devices/BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D/commands", cookie.String(), url.Values{
		"csrf":         {csrf},
		"request_type": {"EraseDevice"},
	})
	if res.Code != http.StatusBadRequest {
		t.Fatalf("status %d", res.Code)
	}
}

func TestAdminRejectsForceRestartUpdate(t *testing.T) {
	dsn := throwawayNanoMDMDB(t)
	insertDevice(t, dsn, "BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D", "FVFZ3061M6X7")
	h := New(NewStore(dsn), "shop-secret", "http://127.0.0.1:9", "dummy-api", nil)
	login := postForm(t, h, "/admin/login", "", url.Values{"password": {"shop-secret"}})
	cookie := login.Result().Cookies()[0]
	csrf := csrfFromHome(t, h, cookie.String())
	res := postForm(t, h, "/admin/devices/BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D/commands", cookie.String(), url.Values{
		"csrf":           {csrf},
		"request_type":   {"ScheduleOSUpdate"},
		"product_key":    {"MSU_UPDATE_TEST"},
		"install_action": {"InstallForceRestart"},
	})
	if res.Code != http.StatusBadRequest {
		t.Fatalf("status %d", res.Code)
	}
}

func TestAdminRejectsRawInstallProfile(t *testing.T) {
	dsn := throwawayNanoMDMDB(t)
	insertDevice(t, dsn, "BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D", "FVFZ3061M6X7")
	h := New(NewStore(dsn), "shop-secret", "http://127.0.0.1:9", "dummy-api", nil)
	login := postForm(t, h, "/admin/login", "", url.Values{"password": {"shop-secret"}})
	cookie := login.Result().Cookies()[0]
	csrf := csrfFromHome(t, h, cookie.String())
	res := postForm(t, h, "/admin/devices/BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D/commands", cookie.String(), url.Values{
		"csrf":         {csrf},
		"request_type": {"InstallProfile"},
	})
	if res.Code != http.StatusBadRequest {
		t.Fatalf("status %d", res.Code)
	}
}

func TestAdminRejectsHideWithoutConfirm(t *testing.T) {
	dsn := throwawayNanoMDMDB(t)
	insertDevice(t, dsn, "BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D", "FVFZ3061M6X7")
	h := New(NewStore(dsn), "shop-secret", "http://127.0.0.1:9", "dummy-api", nil)
	login := postForm(t, h, "/admin/login", "", url.Values{"password": {"shop-secret"}})
	cookie := login.Result().Cookies()[0]
	csrf := csrfFromHome(t, h, cookie.String())
	res := postForm(t, h, "/admin/devices/BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D/commands", cookie.String(), url.Values{
		"csrf":         {csrf},
		"request_type": {"HideAdminUser"},
		"hidden_users": {"admin"},
	})
	if res.Code != http.StatusBadRequest {
		t.Fatalf("status %d", res.Code)
	}
}

func TestAdminRejectsLockWithoutConfirm(t *testing.T) {
	dsn := throwawayNanoMDMDB(t)
	insertDevice(t, dsn, "BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D", "FVFZ3061M6X7")
	h := New(NewStore(dsn), "shop-secret", "http://127.0.0.1:9", "dummy-api", nil)
	login := postForm(t, h, "/admin/login", "", url.Values{"password": {"shop-secret"}})
	cookie := login.Result().Cookies()[0]
	csrf := csrfFromHome(t, h, cookie.String())
	res := postForm(t, h, "/admin/devices/BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D/commands", cookie.String(), url.Values{
		"csrf":         {csrf},
		"request_type": {"DeviceLock"},
	})
	if res.Code != http.StatusBadRequest {
		t.Fatalf("status %d", res.Code)
	}
}

func TestAdminEnqueuesHideAdminUser(t *testing.T) {
	dsn := throwawayNanoMDMDB(t)
	insertDevice(t, dsn, "BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D", "FVFZ3061M6X7")

	var gotBody string
	nano := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotBody = string(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"command_uuid":"ignored","request_type":"InstallProfile"}`))
	}))
	defer nano.Close()

	h := New(NewStore(dsn), "shop-secret", nano.URL, "dummy-api", nil)
	login := postForm(t, h, "/admin/login", "", url.Values{"password": {"shop-secret"}})
	cookie := login.Result().Cookies()[0]
	csrf := csrfFromHome(t, h, cookie.String())
	res := postForm(t, h, "/admin/devices/BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D/commands", cookie.String(), url.Values{
		"csrf":         {csrf},
		"request_type": {"HideAdminUser"},
		"hidden_users": {"admin"},
		"confirm":      {"yes"},
	})
	if res.Code != http.StatusSeeOther {
		t.Fatalf("status %d body %s", res.Code, res.Body.String())
	}
	if !strings.Contains(gotBody, "InstallProfile") {
		t.Fatalf("body %s", gotBody)
	}
	profile := installedProfileFromCommand(t, gotBody)
	if strings.Contains(profile, "HideAdminUsers") || !strings.Contains(profile, "HiddenUsersList") || !strings.Contains(profile, "<string>admin</string>") || !strings.Contains(profile, hideAdminProfileID) {
		t.Fatalf("profile %s", profile)
	}
}

func TestAdminEnqueuesShowAdminUser(t *testing.T) {
	dsn := throwawayNanoMDMDB(t)
	insertDevice(t, dsn, "BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D", "FVFZ3061M6X7")

	var gotBody string
	nano := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotBody = string(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"command_uuid":"ignored","request_type":"RemoveProfile"}`))
	}))
	defer nano.Close()

	h := New(NewStore(dsn), "shop-secret", nano.URL, "dummy-api", nil)
	login := postForm(t, h, "/admin/login", "", url.Values{"password": {"shop-secret"}})
	cookie := login.Result().Cookies()[0]
	csrf := csrfFromHome(t, h, cookie.String())
	res := postForm(t, h, "/admin/devices/BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D/commands", cookie.String(), url.Values{
		"csrf":         {csrf},
		"request_type": {"ShowAdminUser"},
	})
	if res.Code != http.StatusSeeOther {
		t.Fatalf("status %d body %s", res.Code, res.Body.String())
	}
	if !strings.Contains(gotBody, "RemoveProfile") || !strings.Contains(gotBody, hideAdminProfileID) {
		t.Fatalf("body %s", gotBody)
	}
}

func installedProfileFromCommand(t *testing.T, body string) string {
	t.Helper()
	var command struct {
		Command struct {
			Payload []byte `plist:"Payload"`
		} `plist:"Command"`
	}
	if _, err := plist.Unmarshal([]byte(body), &command); err != nil {
		t.Fatal(err)
	}
	return string(command.Command.Payload)
}

func TestAdminEnqueuesDeviceLock(t *testing.T) {
	dsn := throwawayNanoMDMDB(t)
	insertDevice(t, dsn, "BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D", "FVFZ3061M6X7")

	var gotBody string
	nano := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotBody = string(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"command_uuid":"ignored","request_type":"DeviceLock"}`))
	}))
	defer nano.Close()

	h := New(NewStore(dsn), "shop-secret", nano.URL, "dummy-api", nil)
	login := postForm(t, h, "/admin/login", "", url.Values{"password": {"shop-secret"}})
	cookie := login.Result().Cookies()[0]
	csrf := csrfFromHome(t, h, cookie.String())
	res := postForm(t, h, "/admin/devices/BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D/commands", cookie.String(), url.Values{
		"csrf":         {csrf},
		"request_type": {"DeviceLock"},
		"confirm":      {"yes"},
		"pin":          {"A1B2C3"},
	})
	if res.Code != http.StatusSeeOther {
		t.Fatalf("status %d body %s", res.Code, res.Body.String())
	}
	if !strings.Contains(gotBody, "DeviceLock") || !strings.Contains(gotBody, "A1B2C3") {
		t.Fatalf("body %s", gotBody)
	}
}

func TestAdminScanAndRefreshAreSeparateCommands(t *testing.T) {
	dsn := throwawayNanoMDMDB(t)
	insertDevice(t, dsn, "BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D", "FVFZ3061M6X7")

	var got []string
	nano := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = append(got, string(body))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"command_uuid":"ignored"}`))
	}))
	defer nano.Close()

	h := New(NewStore(dsn), "shop-secret", nano.URL, "dummy-api", nil)
	login := postForm(t, h, "/admin/login", "", url.Values{"password": {"shop-secret"}})
	cookie := login.Result().Cookies()[0]
	csrf := csrfFromHome(t, h, cookie.String())
	res := postForm(t, h, "/admin/devices/BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D/commands", cookie.String(), url.Values{
		"csrf":         {csrf},
		"request_type": {"CheckForUpdates"},
	})
	if res.Code != http.StatusSeeOther {
		t.Fatalf("status %d body %s", res.Code, res.Body.String())
	}
	if len(got) != 1 || !strings.Contains(got[0], "ScheduleOSUpdateScan") {
		t.Fatalf("expected only a background scan, got %#v", got)
	}
	res = postForm(t, h, "/admin/devices/BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D/commands", cookie.String(), url.Values{
		"csrf":         {csrf},
		"request_type": {"AvailableOSUpdates"},
	})
	if res.Code != http.StatusSeeOther {
		t.Fatalf("refresh status %d body %s", res.Code, res.Body.String())
	}
	if len(got) != 2 {
		t.Fatalf("enqueued %d commands", len(got))
	}
	if !strings.Contains(got[0], "ScheduleOSUpdateScan") || !strings.Contains(got[1], "AvailableOSUpdates") {
		t.Fatalf("bodies %#v", got)
	}
}

func TestAdminEnqueuesDeviceInformation(t *testing.T) {
	dsn := throwawayNanoMDMDB(t)
	insertDevice(t, dsn, "BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D", "FVFZ3061M6X7")

	var gotPath, gotBody string
	nano := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "nanomdm" || pass != "dummy-api" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		gotPath = r.URL.Path
		body, _ := io.ReadAll(r.Body)
		gotBody = string(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"command_uuid":"ignored","request_type":"DeviceInformation"}`))
	}))
	defer nano.Close()

	h := New(NewStore(dsn), "shop-secret", nano.URL, "dummy-api", nil)
	login := postForm(t, h, "/admin/login", "", url.Values{"password": {"shop-secret"}})
	cookie := login.Result().Cookies()[0]
	csrf := csrfFromHome(t, h, cookie.String())
	res := postForm(t, h, "/admin/devices/BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D/commands", cookie.String(), url.Values{
		"csrf":         {csrf},
		"request_type": {"DeviceInformation"},
	})
	if res.Code != http.StatusSeeOther {
		t.Fatalf("status %d body %s", res.Code, res.Body.String())
	}
	if loc := res.Header().Get("Location"); loc != "/admin/devices/BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D?queued=1" {
		t.Fatalf("location %q", loc)
	}
	if gotPath != "/v1/enqueue/BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D" {
		t.Fatalf("path %q", gotPath)
	}
	if !strings.Contains(gotBody, "DeviceInformation") {
		t.Fatalf("body %s", gotBody)
	}
}

func TestAdminTreatsQueuedCommandAsSentWhenPushFails(t *testing.T) {
	dsn := throwawayNanoMDMDB(t)
	insertDevice(t, dsn, "BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D", "FVFZ3061M6X7")

	nano := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		uuid := commandUUIDFromPlist(string(body))
		if uuid == "" {
			http.Error(w, "missing uuid", http.StatusBadRequest)
			return
		}
		insertQueuedCommand(t, dsn, "BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D", uuid, "DeviceInformation", string(body))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"command_uuid":"` + uuid + `","request_type":"DeviceInformation","push_error":"no push cert"}`))
	}))
	defer nano.Close()

	h := New(NewStore(dsn), "shop-secret", nano.URL, "dummy-api", nil)
	login := postForm(t, h, "/admin/login", "", url.Values{"password": {"shop-secret"}})
	cookie := login.Result().Cookies()[0]
	csrf := csrfFromHome(t, h, cookie.String())
	res := postForm(t, h, "/admin/devices/BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D/commands", cookie.String(), url.Values{
		"csrf":         {csrf},
		"request_type": {"DeviceInformation"},
	})
	if res.Code != http.StatusSeeOther {
		t.Fatalf("status %d body %s", res.Code, res.Body.String())
	}
	if loc := res.Header().Get("Location"); loc != "/admin/devices/BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D?queued=1" {
		t.Fatalf("location %q", loc)
	}
}

func commandUUIDFromPlist(body string) string {
	const start = "<key>CommandUUID</key>"
	i := strings.Index(body, start)
	if i < 0 {
		return ""
	}
	rest := body[i+len(start):]
	open := strings.Index(rest, "<string>")
	close := strings.Index(rest, "</string>")
	if open < 0 || close < 0 || close <= open+8 {
		return ""
	}
	return rest[open+8 : close]
}

func insertQueuedCommand(t *testing.T, dsn, enrollmentID, uuid, requestType, command string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if !strings.HasPrefix(command, "<?xml") {
		command = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" + command
	}
	if _, err := conn.Exec(ctx, `
		INSERT INTO commands (command_uuid, request_type, command)
		VALUES ($1, $2, $3)
	`, uuid, requestType, command); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `
		INSERT INTO enrollment_queue (id, command_uuid)
		VALUES ($1, $2)
	`, enrollmentID, uuid); err != nil {
		t.Fatal(err)
	}
}

func csrfFromHome(t *testing.T, h http.Handler, cookie string) string {
	t.Helper()
	page := get(t, h, "/admin/devices/BB7EC7C3-DE4E-54A0-A6A5-13107B3DB89D", cookie)
	body := page.Body.String()
	const marker = `name="csrf" value="`
	i := strings.Index(body, marker)
	if i < 0 {
		t.Fatal("csrf missing")
	}
	rest := body[i+len(marker):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		t.Fatal("csrf unterminated")
	}
	return rest[:j]
}

func get(t *testing.T, h http.Handler, path, cookie string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func postForm(t *testing.T, h http.Handler, path, cookie string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func throwawayNanoMDMDB(t *testing.T) string {
	t.Helper()
	adminDSN := os.Getenv("NANOMDM_TEST_ADMIN_DSN")
	if adminDSN == "" {
		adminDSN = "postgres:///postgres?host=/tmp"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		if os.Getenv("NANOMDM_TEST_ADMIN_DSN") != "" {
			t.Fatal("configured test database unavailable")
		}
		t.Skip("local postgres unavailable")
	}
	defer admin.Close(ctx)

	name := fmt.Sprintf("nanomdm_admin_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dropCancel()
		dropAdmin, err := pgx.Connect(dropCtx, adminDSN)
		if err != nil {
			return
		}
		defer dropAdmin.Close(dropCtx)
		_, _ = dropAdmin.Exec(dropCtx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	})

	target, err := url.Parse(adminDSN)
	if err != nil || (target.Scheme != "postgres" && target.Scheme != "postgresql") || target.Query().Has("dbname") {
		t.Fatal("expected a PostgreSQL URL with database in the path")
	}
	target.Path = "/" + name
	dsn := target.String()
	schema, err := os.ReadFile(filepath.Join("..", "..", "schema", "nanomdm.sql"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	db, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	if _, err := db.Exec(ctx, string(schema)); err != nil {
		t.Fatalf("apply schema: %v", err)
	}
	return dsn
}

func insertDevice(t *testing.T, dsn, id, serial string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	_, err = conn.Exec(ctx, `
		INSERT INTO devices (id, serial_number, authenticate, authenticate_at)
		VALUES ($1, $2, 'authenticate', NOW())
	`, id, serial)
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.Exec(ctx, `
		INSERT INTO enrollments (id, device_id, type, topic, push_magic, token_hex, last_seen_at)
		VALUES ($1, $1, 'Device', 'com.apple.mgmt.External.example', 'magic', '00', NOW())
	`, id)
	if err != nil {
		t.Fatal(err)
	}
}

func TestLoginKeyTrustsFlyOnlyViaLocalProxy(t *testing.T) {
	t.Setenv("FLY_APP_NAME", "mdm-test")
	h := &Handler{}
	r := httptest.NewRequest(http.MethodPost, "/admin/login", nil)
	r.RemoteAddr = "127.0.0.1:8083"
	r.Header.Set("X-Forwarded-For", "203.0.113.55")
	for _, ip := range []string{"192.0.2.1", "2001:db8::1"} {
		r.Header.Set("Fly-Client-IP", ip)
		if got := h.loginKey(r); got != ip {
			t.Fatalf("login key %q, want %q", got, ip)
		}
	}
	r.RemoteAddr = "198.51.100.2:1234"
	if got := h.loginKey(r); got != "198.51.100.2" {
		t.Fatalf("trusted direct request header: %q", got)
	}
	t.Setenv("FLY_APP_NAME", "")
	r.RemoteAddr = "127.0.0.1:8083"
	if got := h.loginKey(r); got != "127.0.0.1" {
		t.Fatalf("trusted Fly header outside Fly: %q", got)
	}
}

func TestSessionSecureBehindHTTPProxy(t *testing.T) {
	h := &Handler{secret: sessionSecret("test")}
	r := httptest.NewRequest(http.MethodPost, "/admin/login", nil)
	r.Header.Set("X-Forwarded-Proto", "http")
	w := httptest.NewRecorder()
	if _, err := h.startSession(w, r); err != nil {
		t.Fatal(err)
	}
	h.clearSession(w, r)
	cookies := w.Result().Cookies()
	if len(cookies) != 2 || !cookies[0].Secure || !cookies[1].Secure {
		t.Fatal("session and expiry cookies must both be Secure")
	}
}

func TestEnqueuePreservesUUIDOnLostResponse(t *testing.T) {
	sent := make(chan string, 1)
	nano := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sent <- commandUUIDFromPlist(string(body))
		panic(http.ErrAbortHandler)
	}))
	defer nano.Close()
	h := &Handler{client: nano.Client(), nanomdmURL: nano.URL, apiKey: "test"}
	id, err := h.enqueue(context.Background(), "device", "DeviceInformation", commandOpts{})
	if err == nil || id == "" {
		t.Fatalf("expected transport error and UUID, got %q, %v", id, err)
	}
	select {
	case want := <-sent:
		if id != want {
			t.Fatalf("UUID %q, sent %q", id, want)
		}
	default:
		t.Fatal("request never reached NanoMDM")
	}
}
