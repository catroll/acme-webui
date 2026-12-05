package webui

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"acme-webui/internal/acme"
	"acme-webui/internal/config"
	"acme-webui/internal/history"
	"acme-webui/internal/jobs"
	"acme-webui/internal/scheduler"
)

// fakeACME is a stand-in for acme.sh. It records its arguments, answers --list
// from a state file and takes its renewal verdict from FAKE_ACME_MODE.
const fakeACME = `#!/usr/bin/env bash
set -u
state="${FAKE_ACME_STATE:?}"
printf '%s\n' "$*" >> "$state/calls.log"
cmd=""
domain=""
mode="${FAKE_ACME_MODE:-skip}"
while [ $# -gt 0 ]; do
  case "$1" in
    --home) shift 2 ;;
    --list) cmd=list; shift ;;
    --renew) cmd=renew; shift ;;
    --issue) cmd=issue; shift ;;
    --remove) cmd=remove; shift ;;
    --version) printf '%s\n' "https://github.com/acmesh-official/acme.sh"; printf '%s\n' "v3.1.3-test"; exit 0 ;;
    --ecc|--force) shift ;;
    -d) domain="$2"; shift 2 ;;
    --dns|--keylength|--server|--log|--log-level) shift 2 ;;
    *) shift ;;
  esac
done
case "$cmd" in
  list)
    printf '%s\n' "Main_Domain|KeyLength|SAN_Domains|Profile|CA|Created|Renew"
    cat "$state/certs.txt"
    exit 0 ;;
  renew)
    case "$mode" in
      success) printf '%s\n' "Renew: '$domain'"; printf '%s\n' "Cert success."; exit 0 ;;
      skip) printf '%s\n' "Skipping. Next renewal time is: 2030-01-01T00:00:00Z"; exit 2 ;;
      fail) printf '%s\n' "dns_ali: InvalidAccessKeyId.NotFound"; exit 1 ;;
    esac ;;
  issue)
    printf '%s\n' "Creating new order for $domain"
    printf '%s\n' "Ali_Key=${Ali_Key:-<unset>}"
    printf '%s\n' "Cert success."
    exit 0 ;;
  remove)
    printf '%s\n' "Removed $domain"
    exit 0 ;;
esac
printf '%s\n' "unexpected invocation" >&2
exit 1
`

type cfZoneStub struct {
	mu    sync.Mutex
	zones []string
	fail  bool
}

type notifyHit struct {
	Path     string
	Title    string
	Body     string
	Priority string
	Auth     string
}

type notifyRecorder struct {
	mu   sync.Mutex
	hits []notifyHit
}

func (r *notifyRecorder) add(h notifyHit) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hits = append(r.hits, h)
}

func (r *notifyRecorder) list() []notifyHit {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]notifyHit(nil), r.hits...)
}

type harness struct {
	t      *testing.T
	srv    *Server
	http   *httptest.Server
	cfg    *config.Manager
	hist   *history.Store
	client *acme.Client
	runner *jobs.Runner
	home   string
	state  string
	config string
	notify *notifyRecorder
	cf     *cfZoneStub
	csrfMu sync.Mutex
	csrf   string
}

func newHarness(t *testing.T, mutate func(*config.Config)) *harness {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "acme-home")
	state := filepath.Join(root, "state")
	for _, d := range []string{home, filepath.Join(home, "dnsapi"), state} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(root, "fake-acme.sh"), fakeACME, 0o755)
	// The DNS test harness sources <home>/acme.sh for its helpers.
	writeFile(t, filepath.Join(home, "acme.sh"), `#!/usr/bin/env bash
# stand-in for acme.sh when sourced by the DNS test harness
_initpath() { return 0; }
__check_txt() { return 0; }
`, 0o755)
	writeFile(t, filepath.Join(home, "dnsapi", "dns_ali.sh"), `#!/usr/bin/bash
dns_ali_info='AlibabaCloud.com
Domains: Aliyun.com
Site: AlibabaCloud.com
Docs: github.com/acmesh-official/acme.sh/wiki/dnsapi#dns_ali
Options:
 Ali_Key API Key
 Ali_Secret API Secret
'
dns_ali_add() { echo "fake add $1"; return 0; }
dns_ali_rm() { echo "fake remove $1"; return 0; }
`, 0o644)
	writeFile(t, filepath.Join(home, "dnsapi", "dns_debug.sh"), `#!/usr/bin/bash
dns_debug_info='Debug provider
Site: example.invalid
Options:
 DEBUG_TOKEN Debug token
'
`, 0o644)
	writeFile(t, filepath.Join(home, "dnsapi", "dns_cf.sh"), `#!/usr/bin/bash
dns_cf_info='Cloudflare
Site: cloudflare.com
Options:
 CF_Key API Key
 CF_Email Your account email
OptionsAlt:
 CF_Token API Token
 CF_Account_ID Account ID
'
dns_cf_add() { echo "fake add $1"; return 0; }
dns_cf_rm() { echo "fake remove $1"; return 0; }
`, 0o644)

	makeCertDir(t, home, "old.example", false, "dns_ali", 8)
	makeCertDir(t, home, "fresh.example", true, "dns_ali", 200)
	writeFile(t, filepath.Join(state, "certs.txt"), strings.Join([]string{
		`old.example|"2048"|no||LetsEncrypt.org|2026-11-01T00:00:00Z|2026-12-01T00:00:00Z`,
		`fresh.example|"ec-256"|www.fresh.example||LetsEncrypt.org|2026-11-20T00:00:00Z|2027-06-01T00:00:00Z`,
	}, "\n")+"\n", 0o644)

	cf := &cfZoneStub{zones: []string{"old.example", "elsewhere.test"}}
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cf.mu.Lock()
		fail, zones := cf.fail, append([]string(nil), cf.zones...)
		cf.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if fail {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"success":false,"errors":[{"code":403,"message":"Authentication error"}]}`)
			return
		}
		type zone struct {
			Name string `json:"name"`
		}
		result := make([]zone, 0, len(zones))
		for _, z := range zones {
			result = append(result, zone{Name: z})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true, "result": result,
			"result_info": map[string]int{"total_pages": 1},
		})
	}))
	t.Cleanup(cfSrv.Close)

	rec := &notifyRecorder{}
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rec.add(notifyHit{
			Path: r.URL.Path, Title: r.Header.Get("Title"), Body: string(body),
			Priority: r.Header.Get("Priority"), Auth: r.Header.Get("Authorization"),
		})
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"test","expires":1893456000}`)
	}))
	t.Cleanup(ntfy.Close)

	configPath := filepath.Join(root, "config", "config.yaml")
	configBody := fmt.Sprintf(`listen: 127.0.0.1:8796
state_dir: %s
acme:
  home: %s
  command: %s
  log_file: %s
  timeout: 10s
  default_ca: letsencrypt
  default_key_length: ec-256
auth:
  identity_header: Remote-User
  require_identity_header: false
  allowed_origins:
    - https://acme.test
notify:
  provider: ntfy
  enabled: true
  ntfy:
    base_url: %s
    topic: certs-test
    token: ntfy-secret-token
    priority: default
    on_skipped: false
log:
  level: error
  format: text
`, state, home, filepath.Join(root, "fake-acme.sh"), filepath.Join(home, "acme.sh.log"), ntfy.URL)
	writeFile(t, configPath, configBody, 0o600)

	cfg, err := config.LoadFile(configPath, true)
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	hist, err := history.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	manager := config.NewManager(cfg, configPath, true, logger)
	client := acme.NewClient(cfg.ACME.Home, cfg.ACME.Command, cfg.ACME.LogFile, 10*time.Second)
	// The fake script reads its state from the environment.
	client.Env = []string{"FAKE_ACME_STATE=" + state}
	client.CloudflareBase = cfSrv.URL
	notifier := jobs.NewNotifier(hist, manager, logger)
	runner, err := jobs.NewRunner(hist, client, manager, notifier, logger)
	if err != nil {
		t.Fatal(err)
	}
	runner.Start()
	t.Cleanup(runner.Stop)
	sched := scheduler.New(manager, runner, hist, client, logger)
	server, err := New(manager, hist, client, runner, notifier, sched, os.DirFS(filepath.Join("..", "..")), "test", logger)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, srv: server, cfg: manager, hist: hist, client: client, runner: runner,
		home: home, state: state, config: configPath, notify: rec, cf: cf}
	h.http = httptest.NewServer(server.Handler())
	t.Cleanup(h.http.Close)
	return h
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

// makeCertDir writes the acme.sh-style directory plus a self-signed certificate
// that expires in daysLeft days.
func makeCertDir(t *testing.T, home, domain string, ecc bool, hook string, daysLeft int) {
	t.Helper()
	dir := filepath.Join(home, domain)
	if ecc {
		dir = filepath.Join(home, domain+"_ecc")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	keyLen := "2048"
	alt := "no"
	if ecc {
		keyLen = "ec-256"
		alt = "www." + domain
	}
	writeFile(t, filepath.Join(dir, domain+".conf"), fmt.Sprintf(`Le_Domain='%s'
Le_Alt='%s'
Le_Webroot='%s'
Le_API='https://acme-v02.api.letsencrypt.org/directory'
Le_Keylength='%s'
Le_CertCreateTimeStr='2026-11-01T00:00:00Z'
Le_NextRenewTimeStr='2026-12-01T00:00:00Z'
`, domain, alt, hook, keyLen), 0o600)
	pemBytes := selfSigned(t, domain, time.Now().Add(-time.Hour), time.Now().Add(time.Duration(daysLeft)*24*time.Hour))
	writeFile(t, filepath.Join(dir, "fullchain.cer"), pemBytes, 0o644)
	writeFile(t, filepath.Join(dir, "ca.cer"), pemBytes, 0o644)
	writeFile(t, filepath.Join(dir, domain+".cer"), pemBytes, 0o644)
	writeFile(t, filepath.Join(dir, domain+".key"), "-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----\n", 0o600)
}

func selfSigned(t *testing.T, domain string, notBefore, notAfter time.Time) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// --- HTTP helpers ----------------------------------------------------------

func (h *harness) do(method, path string, form url.Values, headers map[string]string) (*http.Response, string) {
	h.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, h.http.URL+path, body)
	if err != nil {
		h.t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	return resp, string(raw)
}

func (h *harness) get(path string) (*http.Response, string) {
	return h.do(http.MethodGet, path, nil, nil)
}

// token returns the CSRF token the server handed out with a page, and the
// matching cookie value. It is fetched once per harness.
func (h *harness) token() string {
	h.t.Helper()
	h.csrfMu.Lock()
	defer h.csrfMu.Unlock()
	if h.csrf != "" {
		return h.csrf
	}
	resp, _ := h.get("/")
	for _, c := range resp.Cookies() {
		if c.Name == csrfCookie {
			h.csrf = c.Value
			break
		}
	}
	if h.csrf == "" {
		h.t.Fatal("no CSRF cookie in the page response")
	}
	return h.csrf
}

// post sends a same-origin form submission with the CSRF token every browser
// would send.
func (h *harness) post(path string, form url.Values) (*http.Response, string) {
	if form == nil {
		form = url.Values{}
	}
	token := h.token()
	form.Set("csrf", token)
	return h.do(http.MethodPost, path, form, map[string]string{
		"Origin": "https://acme.test",
		"Cookie": csrfCookie + "=" + token,
	})
}

func (h *harness) waitJob(id int64) history.Job {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		job, err := h.hist.Get(id)
		if err != nil {
			h.t.Fatal(err)
		}
		if job.Finished() {
			return job
		}
		time.Sleep(20 * time.Millisecond)
	}
	h.t.Fatalf("job %d did not finish", id)
	return history.Job{}
}

func (h *harness) lastJob(t *testing.T) history.Job {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		jobs, err := h.hist.Recent(1)
		if err != nil {
			t.Fatal(err)
		}
		if len(jobs) == 1 && jobs[0].Finished() {
			return jobs[0]
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no job finished")
	return history.Job{}
}

func (h *harness) waitNotifications(n int) []notifyHit {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if hits := h.notify.list(); len(hits) >= n {
			return hits
		}
		time.Sleep(20 * time.Millisecond)
	}
	h.t.Fatalf("expected %d notification(s), got %d", n, len(h.notify.list()))
	return nil
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func itoa64(v int64) string { return fmt.Sprintf("%d", v) }

func (h *harness) jobCount() int {
	_, total, err := h.hist.List("", "", "", 1, 0)
	if err != nil {
		h.t.Fatal(err)
	}
	return total
}
