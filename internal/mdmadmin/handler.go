// Package mdmadmin serves the Pay2Own MDM operator pages under /admin.
package mdmadmin

import (
	"context"
	"embed"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

//go:embed templates/*.html
var templateFiles embed.FS

//go:embed static/*
var staticFiles embed.FS

type Handler struct {
	store      *Store
	password   string
	secret     []byte
	nanomdmURL string
	apiKey     string
	client     *http.Client
	log        *slog.Logger
	tmpl       *template.Template
	mux        *http.ServeMux
	loginMu    sync.Mutex
	failures   map[string]loginFailures
}

type loginFailures struct {
	count int
	until time.Time
}

type pageView struct {
	CSRF     string
	Error    string
	Notice   string
	Devices  []Device
	Device   Device
	Commands []Command
}

func New(store *Store, password, nanomdmURL, apiKey string, log *slog.Logger) http.Handler {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	h := &Handler{
		store:      store,
		password:   password,
		secret:     sessionSecret(password),
		nanomdmURL: nanomdmURL,
		apiKey:     apiKey,
		client:     &http.Client{Timeout: 10 * time.Second},
		log:        log,
		tmpl: template.Must(template.New("").Funcs(template.FuncMap{
			"when": func(t time.Time) string { return t.UTC().Format("2 Jan 2006 15:04 UTC") },
		}).ParseFS(templateFiles, "templates/*.html")),
	}
	mux := http.NewServeMux()
	brand, err := fs.Sub(staticFiles, "static")
	if err != nil {
		panic(err)
	}
	static := http.StripPrefix("/admin/static/", http.FileServer(http.FS(brand)))
	mux.Handle("GET /admin/static/", static)
	mux.HandleFunc("GET /favicon.ico", h.favicon)
	mux.HandleFunc("GET /apple-touch-icon.png", h.appleTouchIcon)
	mux.HandleFunc("GET /admin/login", h.loginForm)
	mux.HandleFunc("POST /admin/login", h.login)
	mux.HandleFunc("POST /admin/logout", h.logout)
	mux.HandleFunc("GET /admin", h.home)
	mux.HandleFunc("GET /admin/{$}", h.home)
	mux.HandleFunc("GET /admin/devices/{id}", h.device)
	mux.HandleFunc("POST /admin/devices/{id}/commands", h.command)
	h.mux = mux
	return h.logged(mux)
}

func (h *Handler) favicon(w http.ResponseWriter, r *http.Request) {
	http.ServeFileFS(w, r, staticFiles, "static/favicon.png")
}

func (h *Handler) appleTouchIcon(w http.ResponseWriter, r *http.Request) {
	http.ServeFileFS(w, r, staticFiles, "static/apple-touch-icon.png")
}

func (h *Handler) logged(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) mustStaff(w http.ResponseWriter, r *http.Request) (string, bool) {
	if !h.configured() {
		http.Error(w, "MDM admin is not configured.", http.StatusServiceUnavailable)
		return "", false
	}
	csrf, ok := h.session(r)
	if !ok {
		http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
		return "", false
	}
	return csrf, true
}

func (h *Handler) loginForm(w http.ResponseWriter, r *http.Request) {
	if !h.configured() {
		http.Error(w, "MDM admin is not configured.", http.StatusServiceUnavailable)
		return
	}
	if _, ok := h.session(r); ok {
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
		return
	}
	h.render(w, http.StatusOK, "login", pageView{})
}

func (h *Handler) loginKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	// Fly Proxy supplies Fly-Client-IP. Only accept it via local Caddy
	// on Fly, never from direct connections or arbitrary forwarded chains.
	if net.ParseIP(host).IsLoopback() && os.Getenv("FLY_APP_NAME") != "" {
		if values := r.Header.Values("Fly-Client-IP"); len(values) == 1 {
			if ip := net.ParseIP(values[0]); ip != nil {
				return ip.String()
			}
		}
	}
	return host
}

func (h *Handler) blockedLogin(key string) bool {
	h.loginMu.Lock()
	defer h.loginMu.Unlock()
	v := h.failures[key]
	if time.Now().After(v.until) {
		delete(h.failures, key)
		return false
	}
	return v.count >= 5
}

func (h *Handler) recordLogin(key string, success bool) {
	h.loginMu.Lock()
	defer h.loginMu.Unlock()
	if success {
		delete(h.failures, key)
		return
	}
	if h.failures == nil {
		h.failures = make(map[string]loginFailures)
	}
	v := h.failures[key]
	if time.Now().After(v.until) {
		v = loginFailures{until: time.Now().Add(15 * time.Minute)}
	}
	v.count++
	h.failures[key] = v
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	if !h.configured() {
		http.Error(w, "MDM admin is not configured.", http.StatusServiceUnavailable)
		return
	}
	key := h.loginKey(r)
	if h.blockedLogin(key) {
		w.Header().Set("Retry-After", "900")
		http.Error(w, "Too many sign-in attempts. Try again later.", http.StatusTooManyRequests)
		return
	}
	if !sameSecret(r.FormValue("password"), h.password) {
		h.recordLogin(key, false)
		h.render(w, http.StatusUnauthorized, "login", pageView{Error: "Wrong password."})
		return
	}
	h.recordLogin(key, true)
	if _, err := h.startSession(w, r); err != nil {
		http.Error(w, "Could not start the session.", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.mustStaff(w, r); !ok {
		return
	}
	if !h.checkCSRF(r) {
		http.Error(w, "Form expired. Sign in and try again.", http.StatusBadRequest)
		return
	}
	h.clearSession(w, r)
	http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
}

func (h *Handler) home(w http.ResponseWriter, r *http.Request) {
	csrf, ok := h.mustStaff(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	devices, err := h.store.ListDevices(ctx)
	if err != nil {
		h.log.Info("list devices", "err", err)
		h.render(w, http.StatusInternalServerError, "devices", pageView{CSRF: csrf, Error: "Could not load enrolled devices."})
		return
	}
	h.render(w, http.StatusOK, "devices", pageView{CSRF: csrf, Devices: devices})
}

func (h *Handler) device(w http.ResponseWriter, r *http.Request) {
	csrf, ok := h.mustStaff(w, r)
	if !ok {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	device, err := h.store.Device(ctx, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	commands, err := h.store.RecentCommands(ctx, id)
	if err != nil {
		h.log.Info("list commands", "err", err)
		h.render(w, http.StatusInternalServerError, "device", pageView{CSRF: csrf, Device: device, Error: "Could not load recent commands."})
		return
	}
	view := pageView{CSRF: csrf, Device: device, Commands: commands}
	if r.URL.Query().Get("error") == "command" {
		view.Error = "Could not send the command."
	}
	if r.URL.Query().Get("queued") == "1" {
		view.Notice = "Command queued. Waiting for the device."
	}
	h.render(w, http.StatusOK, "device", view)
}

func (h *Handler) command(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.mustStaff(w, r); !ok {
		return
	}
	if !h.checkCSRF(r) {
		http.Error(w, "Form expired. Sign in and try again.", http.StatusBadRequest)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	requestType := strings.TrimSpace(r.FormValue("request_type"))
	if !allowedCommands[requestType] {
		http.Error(w, "That command is not available.", http.StatusBadRequest)
		return
	}
	opts, err := parseCommandOpts(r, requestType)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if _, err := h.store.Device(ctx, id); err != nil {
		http.NotFound(w, r)
		return
	}
	// Acknowledgement only means the background scan started. The separate
	// AvailableOSUpdates action can be repeated without restarting the scan.
	switch requestType {
	case "CheckForUpdates":
		requestType = "ScheduleOSUpdateScan"
	case "HideAdminUser":
		requestType = "InstallProfile"
	case "ShowAdminUser":
		requestType = "RemoveProfile"
	}
	uuid, err := h.enqueue(ctx, id, requestType, opts)
	if err != nil {
		h.log.Info("enqueue", "err", err)
		if uuid == "" {
			http.Redirect(w, r, "/admin/devices/"+id+"?error=command", http.StatusSeeOther)
			return
		}
		if _, lookupErr := h.store.Command(ctx, id, uuid); lookupErr != nil {
			http.Redirect(w, r, "/admin/devices/"+id+"?error=command", http.StatusSeeOther)
			return
		}
	}
	cmd := h.waitForResult(ctx, id, uuid)
	if cmd.Status == "" {
		http.Redirect(w, r, "/admin/devices/"+id+"?queued=1", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/admin/devices/"+id, http.StatusSeeOther)
}

func parseCommandOpts(r *http.Request, requestType string) (commandOpts, error) {
	opts := commandOpts{
		PIN:            strings.TrimSpace(r.FormValue("pin")),
		ProductKey:     strings.TrimSpace(r.FormValue("product_key")),
		ProductVersion: strings.TrimSpace(r.FormValue("product_version")),
		InstallAction:  strings.TrimSpace(r.FormValue("install_action")),
	}
	switch requestType {
	case "DeviceLock":
		if r.FormValue("confirm") != "yes" {
			return commandOpts{}, fmt.Errorf("Confirm the lock before sending it.")
		}
		if !validLockPIN(opts.PIN) {
			return commandOpts{}, fmt.Errorf("The lock PIN must be six letters or digits.")
		}
	case "ScheduleOSUpdate":
		if opts.ProductKey == "" && opts.ProductVersion == "" {
			return commandOpts{}, fmt.Errorf("Choose an update to request.")
		}
		if opts.InstallAction == "" {
			opts.InstallAction = "Default"
		}
		if !allowedInstallActions[opts.InstallAction] {
			return commandOpts{}, fmt.Errorf("That update action is not available.")
		}
	case "HideAdminUser":
		if r.FormValue("confirm") != "yes" {
			return commandOpts{}, fmt.Errorf("Confirm hiding the admin user before sending it.")
		}
		users, err := parseHiddenUsers(r.FormValue("hidden_users"))
		if err != nil {
			return commandOpts{}, err
		}
		opts.HiddenUsers = users
	}
	return opts, nil
}

func (h *Handler) render(w http.ResponseWriter, status int, name string, view pageView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := h.tmpl.ExecuteTemplate(w, name, view); err != nil {
		h.log.Info("render", "err", err)
	}
}
