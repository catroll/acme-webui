// Package webui is the HTTP layer. It uses the standard library only: the
// routing is net/http's method+pattern mux, templates are html/template, and
// the assets are embedded. There is no client-side framework.
package webui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"acme-webui/internal/acme"
	"acme-webui/internal/config"
	"acme-webui/internal/history"
	"acme-webui/internal/jobs"
	"acme-webui/internal/scheduler"
)

// Server holds the handler dependencies.
type Server struct {
	cfg      *config.Manager
	hist     *history.Store
	client   *acme.Client
	runner   *jobs.Runner
	notifier *jobs.Notifier
	sched    *scheduler.Scheduler
	logger   *slog.Logger
	version  string
	started  time.Time

	static     fs.FS
	assets     http.Handler
	templates  map[string]*template.Template
	allowed    map[string]bool
	hostCronFn func(time.Time, *time.Location) []scheduler.HostCronEntry
}

// New builds the server. webRoot is the embedded "web" directory.
func New(cfg *config.Manager, hist *history.Store, client *acme.Client,
	runner *jobs.Runner, notifier *jobs.Notifier, sched *scheduler.Scheduler,
	webRoot fs.FS, version string, logger *slog.Logger) (*Server, error) {

	sub, err := fs.Sub(webRoot, "web")
	if err != nil {
		return nil, err
	}
	staticFS, err := fs.Sub(sub, "static")
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg: cfg, hist: hist, client: client,
		runner: runner, notifier: notifier, sched: sched, logger: logger,
		version: version, started: time.Now(),
		static: staticFS, assets: http.FileServer(http.FS(staticFS)),
		hostCronFn: scheduler.HostCronEntries,
	}
	if err := s.parseTemplates(sub); err != nil {
		return nil, err
	}
	return s, nil
}

// Handler returns the routed, wrapped handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.Handle("GET /static/", http.StripPrefix("/static/", cacheStatic(s.assets)))

	mux.HandleFunc("GET /{$}", s.dashboard)
	mux.HandleFunc("GET /healthz", s.healthz)

	mux.HandleFunc("GET /certs", s.certsPage)
	mux.HandleFunc("POST /certs", s.certsIssue)
	mux.HandleFunc("GET /certs/{domain}/{key}", s.certDetail)
	mux.HandleFunc("POST /certs/{domain}/{key}/renew", s.certRenew)
	mux.HandleFunc("POST /certs/{domain}/{key}/provider", s.certChangeProvider)
	mux.HandleFunc("POST /certs/{domain}/{key}/remove", s.certRemove)
	mux.HandleFunc("GET /certs/{domain}/{key}/files/{name}", s.certFile)

	mux.HandleFunc("GET /jobs", s.jobsPage)
	mux.HandleFunc("POST /jobs", s.jobsStart)
	mux.HandleFunc("GET /jobs/{id}", s.jobDetail)
	mux.HandleFunc("GET /jobs/{id}/status", s.jobStatus)
	mux.HandleFunc("GET /jobs/{id}/log", s.jobLog)

	mux.HandleFunc("GET /dns", s.dnsPage)
	mux.HandleFunc("POST /dns", s.dnsSave)
	mux.HandleFunc("POST /dns/{hook}/delete", s.dnsDelete)
	mux.HandleFunc("POST /dns/{hook}/import", s.dnsImport)
	mux.HandleFunc("POST /dns/{hook}/test", s.dnsTestStart)

	mux.HandleFunc("GET /notify", s.notifyPage)
	mux.HandleFunc("POST /notify", s.notifySave)
	mux.HandleFunc("POST /notify/test", s.notifyTest)
	mux.HandleFunc("POST /notify/token/clear", s.notifyClearToken)

	mux.HandleFunc("GET /logs", s.logsPage)
	mux.HandleFunc("GET /logs/download", s.logsDownload)
	mux.HandleFunc("POST /logs/rotate", s.logsRotate)

	mux.HandleFunc("GET /settings", s.settingsPage)
	mux.HandleFunc("POST /settings", s.settingsSave)

	var h http.Handler = mux
	h = s.securityHeaders(h)
	h = s.csrfProtect(h)
	h = s.requireIdentity(h)
	h = s.logRequests(h)
	h = recoverer(s.logger, h)
	return h
}

// --- middleware ------------------------------------------------------------

func recoverer(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				logger.Error("panic", "path", r.URL.Path, "panic", rec, "stack", stackTrace())
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	csp := "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
		"script-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", csp)
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// requireIdentity fails closed when the reverse proxy stops injecting the
// identity header: without it, nobody has been authenticated.
func (s *Server) requireIdentity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || strings.HasPrefix(r.URL.Path, "/static/") {
			next.ServeHTTP(w, r)
			return
		}
		if s.cfg.Current().Auth.RequireIdentity() && s.identity(r) == "" {
			s.logger.Warn("rejected request without identity header", "path", r.URL.Path, "ip", clientIP(r))
			http.Error(w, "forbidden: no authenticated identity (is the reverse proxy configured?)", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// csrfProtect guards state-changing requests with a double-submit token.
//
// Every page carries a random token in an HttpOnly, SameSite=Lax cookie and in
// a hidden field of every form; a POST must present both, and they must match.
// A cross-site page cannot read the cookie, and SameSite=Lax keeps it off
// cross-site POSTs, so a forged form fails even when the browser sends no
// Origin header (Safari omits it on same-origin POSTs) or a privacy setting
// strips the Referer. When an Origin header is present it is still checked
// against auth.allowed_origins as defence in depth.
func (s *Server) csrfProtect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := ""
		if c, err := r.Cookie(csrfCookie); err == nil && len(c.Value) >= 32 {
			token = c.Value
		}
		if token == "" {
			token = newCSRFToken()
			http.SetCookie(w, &http.Cookie{
				Name: csrfCookie, Value: token, Path: "/", HttpOnly: true,
				SameSite: http.SameSiteLaxMode, MaxAge: 12 * 60 * 60,
			})
		}
		r = r.WithContext(context.WithValue(r.Context(), csrfContextKey{}, token))

		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			presented := r.PostFormValue("csrf")
			if subtle.ConstantTimeCompare([]byte(presented), []byte(token)) != 1 {
				s.logger.Warn("rejected mutation without a valid CSRF token", "path", r.URL.Path, "ip", clientIP(r))
				http.Error(w, "forbidden: invalid or missing CSRF token (reload the page and try again)", http.StatusForbidden)
				return
			}
			if origin := normalizeOrigin(r.Header.Get("Origin")); origin != "" && !s.originAllowed(origin, r) {
				s.logger.Warn("rejected cross-origin mutation", "path", r.URL.Path, "origin", origin, "ip", clientIP(r))
				http.Error(w, "forbidden: cross-origin request", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

type csrfContextKey struct{}

const csrfCookie = "acme_webui_csrf"

func newCSRFToken() string {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		// crypto/rand failing is not recoverable; fall back to a value that
		// cannot validate so the request is rejected instead of silently open.
		return ""
	}
	return hex.EncodeToString(buf)
}

func csrfFromContext(r *http.Request) string {
	token, _ := r.Context().Value(csrfContextKey{}).(string)
	return token
}

func (s *Server) originAllowed(origin string, r *http.Request) bool {
	for _, o := range s.cfg.Current().Auth.AllowedOrigins {
		if normalizeOrigin(o) == origin {
			return true
		}
	}
	host := normalizeOrigin(r.Host)
	if host == "" {
		return false
	}
	return origin == "https://"+host || origin == "http://"+host
}

func normalizeOrigin(v string) string {
	v = strings.TrimSpace(strings.ToLower(v))
	if v == "" {
		return ""
	}
	if !strings.Contains(v, "://") {
		return ""
	}
	u, err := url.Parse(v)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func (s *Server) identity(r *http.Request) string {
	header := s.cfg.Current().Auth.IdentityHeader
	if header == "" {
		return ""
	}
	v := strings.TrimSpace(r.Header.Get(header))
	if len(v) > 128 {
		v = v[:128]
	}
	return v
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		if sw.status == 0 {
			sw.status = http.StatusOK
		}
		level := slog.LevelInfo
		switch {
		case sw.status >= 500:
			level = slog.LevelError
		case sw.status >= 400:
			level = slog.LevelWarn
		}
		s.logger.Log(r.Context(), level, "http request",
			"method", r.Method, "path", r.URL.Path, "query", r.URL.RawQuery,
			"status", sw.status, "bytes", sw.bytes,
			"duration_ms", time.Since(start).Milliseconds(),
			"ip", clientIP(r), "actor", s.identity(r))
	})
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func cacheStatic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=86400")
		next.ServeHTTP(w, r)
	})
}

// --- rendering -------------------------------------------------------------

// basePage is embedded in every view so templates can use .Title, .Page, etc.
type basePage struct {
	Title     string
	Page      string
	Identity  string
	Version   string
	Now       time.Time
	Listen    string
	AcmeHome  string
	FlashKind string
	FlashMsg  string
	CSRF      string
	Certs     int
	Schedule  scheduler.Status
}

type flash struct {
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

const flashCookie = "acme_webui_flash"

func (s *Server) base(r *http.Request, title, page string) basePage {
	b := basePage{
		Title: title, Page: page, Identity: s.identity(r),
		Version: s.version, Now: time.Now(),
		Listen: s.cfg.Current().Listen, AcmeHome: s.cfg.Current().ACME.Home,
	}
	b.CSRF = csrfFromContext(r)
	if s.sched != nil {
		b.Schedule = s.sched.Status()
	}
	if f := s.takeFlash(r); f != nil {
		b.FlashKind, b.FlashMsg = f.Kind, f.Message
	}
	return b
}

func (s *Server) setFlash(w http.ResponseWriter, kind, message string) {
	raw, err := json.Marshal(flash{Kind: kind, Message: message})
	if err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: flashCookie, Value: base64.RawURLEncoding.EncodeToString(raw),
		Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 120,
	})
}

func (s *Server) takeFlash(r *http.Request) *flash {
	c, err := r.Cookie(flashCookie)
	if err != nil || c.Value == "" {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		return nil
	}
	var f flash
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil
	}
	return &f
}

func (s *Server) clearFlash(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: flashCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
}

func (s *Server) redirect(w http.ResponseWriter, r *http.Request, path, kind, message string) {
	if message != "" {
		s.setFlash(w, kind, message)
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, page string, status int, view any) {
	tpl, ok := s.templates[page]
	if !ok {
		s.logger.Error("missing template", "page", page)
		http.Error(w, "template not found", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := tpl.ExecuteTemplate(w, "layout", view); err != nil {
		s.logger.Error("render failed", "page", page, "err", err)
	}
	s.clearFlash(w)
}

type errorView struct {
	basePage
	Status  int
	Message string
}

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, status int, message string) {
	v := errorView{basePage: s.base(r, http.StatusText(status), "error"), Status: status, Message: message}
	s.render(w, r, "error", status, v)
}

// --- health ----------------------------------------------------------------

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	type check struct {
		Name  string `json:"name"`
		OK    bool   `json:"ok"`
		Error string `json:"error,omitempty"`
	}
	var checks []check
	ok := true
	current := s.cfg.Current()

	if info, err := os.Stat(current.ACME.CommandPath()); err != nil || info.IsDir() {
		checks = append(checks, check{Name: "acme.sh", OK: false, Error: fmt.Sprint(err)})
		ok = false
	} else {
		checks = append(checks, check{Name: "acme.sh", OK: true})
	}
	if _, err := os.Stat(current.ACME.Home); err != nil {
		checks = append(checks, check{Name: "acme home", OK: false, Error: err.Error()})
		ok = false
	} else {
		checks = append(checks, check{Name: "acme home", OK: true})
	}
	if info, err := os.Stat(current.StateDir); err != nil || !info.IsDir() {
		checks = append(checks, check{Name: "state dir", OK: false, Error: fmt.Sprint(err)})
		ok = false
	} else if probe, err := os.CreateTemp(current.StateDir, ".health-*"); err != nil {
		checks = append(checks, check{Name: "state dir", OK: false, Error: err.Error()})
		ok = false
	} else {
		probe.Close()
		os.Remove(probe.Name())
		checks = append(checks, check{Name: "state dir", OK: true})
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":  map[bool]string{true: "ok", false: "degraded"}[ok],
		"version": s.version,
		"uptime":  time.Since(s.started).Round(time.Second).String(),
		"checks":  checks,
	})
}

// --- small helpers ---------------------------------------------------------

func newBadRequest(msg string) error { return &httpError{status: http.StatusBadRequest, msg: msg} }

type httpError struct {
	status int
	msg    string
}

func (e *httpError) Error() string { return e.msg }

func statusOf(err error) int {
	var he *httpError
	if errors.As(err, &he) {
		return he.status
	}
	return http.StatusInternalServerError
}

func stackTrace() string { return string(debug.Stack()) }

func parseID(raw string) (int64, error) {
	id, err := history.ParseID(raw)
	if err != nil {
		return 0, newBadRequest("invalid id")
	}
	return id, nil
}
