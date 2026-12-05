package webui

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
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
	"acme-webui/internal/jobs"
	"acme-webui/internal/scheduler"
	"acme-webui/internal/secrets"
	"acme-webui/internal/settings"
	"acme-webui/internal/store"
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
	t    *testing.T
	srv  *Server
	http *httptest.Server

	store    *store.Store
	client   *acme.Client
	secrets  *secrets.Store
	settings *settings.Service
	runner   *jobs.Runner
	cfg      *config.Config
	home     string
	dataDir  string
	notify   *notifyRecorder
}

func newHarness(t *testing.T, mutate func(*config.Config)) *harness {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "acme-home")
	data := filepath.Join(root, "data")
	for _, d := range []string{home, filepath.Join(home, "dnsapi"), data} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(root, "fake-acme.sh"), fakeACME, 0o755)
	writeFile(t, filepath.Join(home, "dnsapi", "dns_ali.sh"), `#!/usr/bin/bash
dns_ali_info='AlibabaCloud.com
Domains: Aliyun.com
Site: AlibabaCloud.com
Docs: github.com/acmesh-official/acme.sh/wiki/dnsapi#dns_ali
Options:
 Ali_Key API Key
 Ali_Secret API Secret
'
`, 0o644)
	writeFile(t, filepath.Join(home, "dnsapi", "dns_debug.sh"), `#!/usr/bin/bash
dns_debug_info='Debug provider
Site: example.invalid
Options:
 DEBUG_TOKEN Debug token
'
`, 0o644)

	// One certificate that is expiring soon and one fresh ECC certificate.
	makeCertDir(t, home, "old.example", false, "dns_ali", 8)
	makeCertDir(t, home, "fresh.example", true, "dns_ali", 200)
	writeFile(t, filepath.Join(data, "certs.txt"), strings.Join([]string{
		`old.example|"2048"|no||LetsEncrypt.org|2026-11-01T00:00:00Z|2026-12-01T00:00:00Z`,
		`fresh.example|"ec-256"|www.fresh.example||LetsEncrypt.org|2026-11-20T00:00:00Z|2027-06-01T00:00:00Z`,
	}, "\n")+"\n", 0o644)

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

	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.DataDir = data
	cfg.ACME.Home = home
	cfg.ACME.Command = filepath.Join(root, "fake-acme.sh")
	cfg.ACME.LogFile = filepath.Join(home, "acme.sh.log")
	cfg.ACME.Timeout = "10s"
	cfg.Auth.AllowedOrigins = []string{"https://acme.test"}
	cfg.Notify.Provider = "ntfy"
	cfg.Notify.Ntfy.BaseURL = ntfy.URL
	cfg.Notify.Ntfy.Topic = "certs-test"
	cfg.Notify.Ntfy.Token = "ntfy-secret-token"
	cfg.Log.Level = "error"
	cfg.Log.Format = "text"
	if mutate != nil {
		mutate(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(filepath.Join(data, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	sec := secrets.New(data)
	client := acme.NewClient(cfg.ACME.Home, cfg.ACME.Command, cfg.ACME.LogFile, 10*time.Second)
	// The fake script reads its state from the environment.
	client.Env = []string{"FAKE_ACME_STATE=" + data}
	set := settings.New(&cfg, st, sec)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	notifier := jobs.NewNotifier(st, set, logger)
	runner, err := jobs.NewRunner(st, client, sec, set, notifier, filepath.Join(data, "logs"), logger)
	if err != nil {
		t.Fatal(err)
	}
	runner.Start()
	t.Cleanup(runner.Stop)
	sched := scheduler.New(&cfg, set, runner, client, logger)

	// The templates live in the checkout; the binary embeds the same tree.
	server, err := New(&cfg, st, client, sec, set, runner, notifier, sched,
		os.DirFS(filepath.Join("..", "..")), "test", logger)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, srv: server, store: st, client: client, secrets: sec,
		settings: set, runner: runner, cfg: &cfg, home: home, dataDir: data, notify: rec}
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

// post sends a same-origin form submission.
func (h *harness) post(path string, form url.Values) (*http.Response, string) {
	return h.do(http.MethodPost, path, form, map[string]string{"Origin": "https://acme.test"})
}

func (h *harness) waitJob(id int64) store.Job {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		job, err := h.store.GetJob(h.t.Context(), id)
		if err != nil {
			h.t.Fatal(err)
		}
		if job.Finished() {
			return job
		}
		time.Sleep(20 * time.Millisecond)
	}
	h.t.Fatalf("job %d did not finish", id)
	return store.Job{}
}
