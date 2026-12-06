package webui

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"acme-webui/internal/acme"
	"acme-webui/internal/config"
	"acme-webui/internal/history"
	"acme-webui/internal/jobs"
)

func TestPagesRender(t *testing.T) {
	h := newHarness(t, nil)
	cases := []struct {
		path     string
		contains []string
	}{
		{"/", []string{"Overview", "old.example", "state dir"}},
		{"/certs", []string{"Certificates", "New certificate", "dns_ali", "old.example"}},
		{"/certs/old.example/rsa", []string{"old.example", "Le_Webroot", "Remove certificate", "fullchain.cer"}},
		{"/certs/fresh.example/ecc", []string{"fresh.example", "www.fresh.example"}},
		{"/jobs", []string{"Renewal jobs", "Start renewal check"}},
		{"/dns", []string{"DNS API", "dns_ali", "How credentials are used", h.config}},
		{"/dns?hook=dns_ali", []string{"Ali_Key", "Ali_Secret", "Save credentials"}},
		{"/notify", []string{"Push on rotation", "ntfy", "certs-test", h.config}},
		{"/logs", []string{"acme.sh log"}},
		{"/settings", []string{"Renewal schedule", "Access", "Runtime", h.config, h.state}},
	}
	for _, tc := range cases {
		resp, body := h.get(tc.path)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s: status %d, want 200", tc.path, resp.StatusCode)
			continue
		}
		for _, want := range tc.contains {
			if !strings.Contains(body, want) {
				t.Errorf("GET %s: body does not contain %q; body starts: %.400s", tc.path, want, body)
			}
		}
	}
}

func TestThemeControlAndAssets(t *testing.T) {
	h := newHarness(t, nil)
	resp, body := h.get("/certs")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for _, want := range []string{
		`/static/theme.js`,
		`data-theme-label`,
		`data-theme-choice="light"`,
		`data-theme-choice="dark"`,
		`data-theme-choice="auto"`,
		`aria-label="Color theme"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page does not contain %q", want)
		}
	}
	resp, js := h.get("/static/theme.js")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("theme.js status %d", resp.StatusCode)
	}
	for _, want := range []string{"acme-webui-theme", "prefers-color-scheme", "data-bs-theme"} {
		if !strings.Contains(js, want) {
			t.Errorf("theme.js does not contain %q", want)
		}
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Errorf("theme.js content type %q", ct)
	}
}

func TestCertNotFound(t *testing.T) {
	h := newHarness(t, nil)
	resp, body := h.get("/certs/missing.example/rsa")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d, want 404", resp.StatusCode)
	}
	if !strings.Contains(body, "certificate not found") {
		t.Errorf("body does not explain the missing certificate")
	}
}

func TestFileDownloadAndTraversal(t *testing.T) {
	h := newHarness(t, nil)
	resp, body := h.get("/certs/old.example/rsa/files/fullchain.cer")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download status %d", resp.StatusCode)
	}
	if !strings.Contains(body, "BEGIN CERTIFICATE") {
		t.Errorf("download body is not a certificate")
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/x-pem-file" {
		t.Errorf("content type %q", ct)
	}
	for _, bad := range []string{"account.conf", "../../etc/passwd", "..%2f..%2fetc%2fpasswd"} {
		if _, err := h.client.FilePath("old.example", false, bad); err == nil {
			t.Errorf("FilePath accepted %q", bad)
		}
	}
}

func TestCrossOriginRejected(t *testing.T) {
	h := newHarness(t, nil)
	token := h.token()
	cookie := csrfCookie + "=" + token
	base := url.Values{"domain": {"new.example"}, "dns_hook": {"dns_ali"}, "key_length": {"ec-256"}, "server": {"letsencrypt"}}
	withToken := func() url.Values {
		form := url.Values{}
		for k, v := range base {
			form[k] = v
		}
		form.Set("csrf", token)
		return form
	}

	// No token: rejected even though the Origin looks right.
	resp, _ := h.do(http.MethodPost, "/certs", base, map[string]string{"Origin": "https://acme.test"})
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("missing token: status %d, want 403", resp.StatusCode)
	}
	// Valid token but a foreign Origin: rejected as defence in depth.
	resp, _ = h.do(http.MethodPost, "/certs", withToken(), map[string]string{
		"Origin": "https://evil.example", "Cookie": cookie,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("foreign Origin: status %d, want 403", resp.StatusCode)
	}
	// Valid token and no Origin at all: this is what Safari does for a
	// same-origin form POST, and it must be accepted.
	resp, _ = h.do(http.MethodPost, "/certs", withToken(), map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("token without Origin: status %d, want 303", resp.StatusCode)
	}
	if n := h.jobCount(); n != 1 {
		t.Errorf("jobs created = %d, want 1 (only the tokened request may submit)", n)
	}
}

func TestCSRFTokenValidation(t *testing.T) {
	h := newHarness(t, nil)
	resp, _ := h.get("/")
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == csrfCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("no CSRF cookie")
	}
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || len(cookie.Value) < 32 {
		t.Errorf("weak cookie: %+v", cookie)
	}

	form := url.Values{"hook": {"dns_ali"}, "cred_Ali_Key": {"x"}, "csrf": {cookie.Value}}
	// Matching token and cookie: accepted.
	if resp, _ := h.do(http.MethodPost, "/dns", form, map[string]string{"Cookie": cookie.Name + "=" + cookie.Value}); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("matching token: status %d", resp.StatusCode)
	}
	// Token in the form but a different cookie: rejected.
	if resp, _ := h.do(http.MethodPost, "/dns", form, map[string]string{"Cookie": csrfCookie + "=another-value-0123456789abcdef"}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("cookie mismatch: status %d", resp.StatusCode)
	}
	// Token without the cookie: rejected (the server mints a new token).
	if resp, _ := h.do(http.MethodPost, "/dns", form, nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("missing cookie: status %d", resp.StatusCode)
	}
	if len(h.cfg.Current().DNSProviders) != 1 {
		t.Errorf("providers = %+v", h.cfg.Current().DNSProviders)
	}
}

func TestIdentityRequired(t *testing.T) {
	h := newHarness(t, func(c *config.Config) {
		yes := true
		c.Auth.RequireIdentityHeader = &yes
		c.Auth.IdentityHeader = "Remote-User"
	})
	resp, _ := h.get("/")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing identity: status %d, want 403", resp.StatusCode)
	}
	resp, body := h.do(http.MethodGet, "/", nil, map[string]string{"Remote-User": "woody"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("with identity: status %d", resp.StatusCode)
	}
	if !strings.Contains(body, "woody") {
		t.Error("identity is not shown in the page")
	}
	if resp, _ := h.get("/healthz"); resp.StatusCode != http.StatusOK {
		t.Errorf("healthz must stay reachable, got %d", resp.StatusCode)
	}
}

func TestIssueValidationKeepsInput(t *testing.T) {
	h := newHarness(t, nil)
	form := url.Values{"domain": {"bad_domain!"}, "dns_hook": {"dns_ali"}, "key_length": {"ec-256"}}
	resp, body := h.post("/certs", form)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", resp.StatusCode)
	}
	if !strings.Contains(body, "bad_domain!") {
		t.Error("the rejected value was not preserved in the form")
	}
	if !strings.Contains(body, "not a valid domain") {
		t.Error("the validation message is missing")
	}
	if n := h.jobCount(); n != 0 {
		t.Errorf("a job was created for an invalid form (%d)", n)
	}
}

func TestIssueRejectsBadKeyLengthAndHook(t *testing.T) {
	h := newHarness(t, nil)
	for _, form := range []url.Values{
		{"domain": {"x.example"}, "dns_hook": {"dns_ali"}, "key_length": {"1024"}},
		{"domain": {"x.example"}, "dns_hook": {"dns_nope"}, "key_length": {"ec-256"}},
		{"domain": {"x.example"}, "dns_hook": {"dns_ali"}, "key_length": {"ec-256"}, "server": {"http://evil.example/dir"}},
	} {
		resp, _ := h.post("/certs", form)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("form %v: status %d, want 400", form, resp.StatusCode)
		}
	}
}

func TestIssueFlowSendsNotificationAndRedacts(t *testing.T) {
	h := newHarness(t, nil)
	resp, _ := h.post("/dns", url.Values{
		"hook": {"dns_ali"}, "note": {"test"},
		"cred_Ali_Key": {"super-secret-key"}, "cred_Ali_Secret": {"another-secret"},
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save dns status %d", resp.StatusCode)
	}
	// Credentials live in the single config file, mode 0600.
	info, err := os.Stat(h.config)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("config mode = %v, want 0600", info.Mode().Perm())
	}
	if raw := readFile(t, h.config); !strings.Contains(raw, "super-secret-key") {
		t.Errorf("config file does not hold the credential:\n%s", raw)
	}

	form := url.Values{
		"domain": {"new.example"}, "alt_names": {"www.new.example"},
		"dns_hook": {"dns_ali"}, "key_length": {"ec-256"}, "server": {"letsencrypt"},
	}
	resp, body := h.post("/certs", form)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("issue status %d: %s", resp.StatusCode, body)
	}
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, "/jobs/") {
		t.Fatalf("redirect to %q, want a job page", loc)
	}
	job := h.lastJob(t)
	if job.Status != history.StatusSuccess {
		t.Fatalf("job status %s (%s)", job.Status, job.Summary)
	}
	if job.Domain != "new.example" || !job.ECC {
		t.Errorf("job domain/key = %s/%t", job.Domain, job.ECC)
	}

	calls := readFile(t, filepath.Join(h.state, "calls.log"))
	for _, want := range []string{"--issue", "--dns dns_ali", "-d new.example", "-d www.new.example", "--keylength ec-256"} {
		if !strings.Contains(calls, want) {
			t.Errorf("acme.sh was not called with %q:\n%s", want, calls)
		}
	}

	hits := h.waitNotifications(1)
	hit := hits[0]
	if !strings.Contains(hit.Title, "new.example issued") {
		t.Errorf("title %q", hit.Title)
	}
	if !strings.Contains(hit.Body, "trigger: manual") {
		t.Errorf("body is missing the trigger: %q", hit.Body)
	}
	if hit.Auth != "Bearer ntfy-secret-token" {
		t.Errorf("authorization header %q", hit.Auth)
	}
	if hit.Path != "/certs-test" {
		t.Errorf("ntfy path %q", hit.Path)
	}

	job, _ = h.hist.Get(job.ID)
	if job.LogPath == "" {
		t.Fatal("job has no log path")
	}
	logText := readFile(t, job.LogPath)
	if strings.Contains(logText, "super-secret-key") {
		t.Error("job log leaks a stored credential")
	}
	if !strings.Contains(logText, "***") {
		t.Error("job log does not show the redacted value")
	}
	if !strings.Contains(logText, "Cert success.") {
		t.Errorf("job log is missing acme.sh output")
	}

	rows, err := h.hist.Notifications(10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("notifications = %d (%v)", len(rows), err)
	}
	if rows[0].Status != "sent" || rows[0].Event != "issued" {
		t.Errorf("notification row = %+v", rows[0])
	}
}

func TestRenewSkippedAndOnSkipped(t *testing.T) {
	h := newHarness(t, nil)
	resp, _ := h.post("/certs/old.example/rsa/renew", url.Values{})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("renew status %d", resp.StatusCode)
	}
	job := h.lastJob(t)
	if job.Status != history.StatusSkipped {
		t.Fatalf("job status %s, want skipped (%s)", job.Status, job.Summary)
	}
	if job.ExitCode != 2 {
		t.Errorf("exit code %d, want 2", job.ExitCode)
	}
	if !strings.Contains(job.Summary, "not due") {
		t.Errorf("summary %q", job.Summary)
	}
	time.Sleep(100 * time.Millisecond)
	if hits := h.notify.list(); len(hits) != 0 {
		t.Errorf("a skipped renewal pushed a message by default: %+v", hits)
	}
	if rows, _ := h.hist.Notifications(10); len(rows) != 0 {
		t.Errorf("notification rows for a skipped run: %+v", rows)
	}

	// Turning "also push skipped" on changes that.
	if resp, _ := h.post("/notify", url.Values{
		"enabled": {"on"}, "base_url": {h.cfg.Current().Notify.Ntfy.BaseURL}, "topic": {"certs-test"},
		"priority": {"default"}, "on_skipped": {"on"},
	}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save notify status %d", resp.StatusCode)
	}
	if resp, _ := h.post("/certs/fresh.example/ecc/renew", url.Values{}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("renew status %d", resp.StatusCode)
	}
	hits := h.waitNotifications(1)
	if !strings.Contains(hits[0].Title, "skipped") {
		t.Errorf("title %q", hits[0].Title)
	}
}

func TestRenewFailureIsPushedHighPriority(t *testing.T) {
	h := newHarness(t, nil)
	h.client.Env = append(h.client.Env, "FAKE_ACME_MODE=fail")
	if resp, _ := h.post("/certs/old.example/rsa/renew", url.Values{}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("renew status %d", resp.StatusCode)
	}
	job := h.lastJob(t)
	if job.Status != history.StatusFailed {
		t.Fatalf("job status %s, want failed", job.Status)
	}
	if !strings.Contains(job.Summary, "InvalidAccessKeyId") {
		t.Errorf("summary does not include the acme.sh error: %q", job.Summary)
	}
	hits := h.waitNotifications(1)
	if hits[0].Priority != "high" {
		t.Errorf("priority %q, want high", hits[0].Priority)
	}
	if !strings.Contains(hits[0].Title, "failed") {
		t.Errorf("title %q", hits[0].Title)
	}
}

func TestRemoveFlow(t *testing.T) {
	h := newHarness(t, nil)
	resp, _ := h.post("/certs/old.example/rsa/remove", url.Values{"confirm": {"old.example"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("remove status %d", resp.StatusCode)
	}
	job := h.lastJob(t)
	if job.Kind != "remove" || job.Status != history.StatusSuccess {
		t.Fatalf("job = %+v", job)
	}
	if !strings.Contains(job.Summary, "removed") {
		t.Errorf("summary %q", job.Summary)
	}
	time.Sleep(100 * time.Millisecond)
	if hits := h.notify.list(); len(hits) != 0 {
		t.Errorf("removing a certificate pushed a message: %+v", hits)
	}
	before := h.jobCount()
	resp, _ = h.post("/certs/fresh.example/ecc/remove", url.Values{"confirm": {"wrong"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if after := h.jobCount(); after != before {
		t.Error("a job started despite the wrong confirmation")
	}
	calls := readFile(t, filepath.Join(h.state, "calls.log"))
	if !strings.Contains(calls, "--remove -d old.example") {
		t.Errorf("--remove was not called: %s", calls)
	}
}

func TestJobDetailAndStatus(t *testing.T) {
	h := newHarness(t, nil)
	resp, _ := h.post("/certs/old.example/rsa/renew", url.Values{})
	loc := resp.Header.Get("Location")
	job := h.lastJob(t)

	resp, body := h.get(loc)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Job #") {
		t.Fatalf("job page %d", resp.StatusCode)
	}
	if !strings.Contains(body, "Skipping. Next renewal time") {
		t.Error("job page does not show the log")
	}

	resp, body = h.get("/jobs/" + itoa64(job.ID) + "/status")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status endpoint %d", resp.StatusCode)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("status JSON: %v (%s)", err, body)
	}
	if payload["finished"] != true || payload["status"] != "skipped" {
		t.Errorf("status payload %+v", payload)
	}

	resp, body = h.get("/jobs/" + itoa64(job.ID) + "/log")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Skipping") {
		t.Errorf("log download %d", resp.StatusCode)
	}
}

func TestDNSCredentialsStoredMasked(t *testing.T) {
	h := newHarness(t, nil)
	resp, _ := h.post("/dns", url.Values{
		"hook": {"dns_ali"}, "note": {"primary account"},
		"cred_Ali_Key": {"AIzaSyTOPSECRET"}, "cred_Ali_Secret": {"shhh-very-secret"},
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	raw := readFile(t, h.config)
	if !strings.Contains(raw, "AIzaSyTOPSECRET") {
		t.Errorf("config does not hold the credential:\n%s", raw)
	}
	_, body := h.get("/dns")
	if strings.Contains(body, "AIzaSyTOPSECRET") {
		t.Error("the DNS page prints the credential value")
	}
	if !strings.Contains(body, "****CRET") {
		t.Error("the DNS page does not show the masked tail")
	}
	providers := h.cfg.Current().DNSProviders
	if len(providers) != 1 || len(providers[0].Credentials) != 2 || providers[0].Note != "primary account" {
		t.Errorf("providers = %+v", providers)
	}

	// A blank field keeps the stored value; the clear box removes it.
	if resp, _ := h.post("/dns", url.Values{"hook": {"dns_ali"}, "cred_Ali_Key": {""}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if keys := len(h.cfg.Current().DNSProviders[0].Credentials); keys != 2 {
		t.Errorf("credentials after blank save = %d", keys)
	}
	if resp, _ := h.post("/dns", url.Values{"hook": {"dns_ali"}, "clear": {"on"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if keys := len(h.cfg.Current().DNSProviders[0].Credentials); keys != 0 {
		t.Errorf("credentials after clear = %d", keys)
	}
}

func TestDNSDetectsAccountConfProviders(t *testing.T) {
	h := newHarness(t, nil)
	writeFile(t, filepath.Join(h.home, "account.conf"),
		"ACCOUNT_EMAIL='a@example.com'\nSAVED_Ali_Key='k'\nSAVED_Ali_Secret='s'\nSAVED_CF_Token='t'\n", 0o600)

	resp, body := h.get("/dns")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for _, want := range []string{
		"Found in acme.sh account.conf",
		"dns_ali",
		"Ali_Key",
		"Ali_Secret",
		`action="/dns/dns_ali/import"`,
		"dns_cf",
		"CF_Token",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("DNS page does not list %q", want)
		}
	}
	// The values themselves must not be rendered.
	for _, secret := range []string{"imported-key", "'k'", "'s'", "'t'"} {
		if strings.Contains(body, secret) {
			t.Errorf("DNS page leaks %q", secret)
		}
	}
}

func TestDNSTestOneClick(t *testing.T) {
	h := newHarness(t, nil)
	resp, _ := h.post("/dns", url.Values{
		"hook": {"dns_cf"}, "cred_CF_Token": {"test-token"}, "cred_CF_Account_ID": {"test-account"},
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save provider: status %d", resp.StatusCode)
	}

	resp, _ = h.post("/dns/dns_cf/test", nil)
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/jobs/") {
		t.Fatalf("start: status %d location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	job := h.lastJob(t)
	if job.Kind != "dns-test" || job.Hook != "dns_cf" {
		t.Fatalf("job = %+v", job)
	}
	if job.Status != history.StatusSuccess {
		t.Fatalf("status %s (%s)", job.Status, job.Summary)
	}
	for _, want := range []string{"credentials work", "2 zone(s) visible", "_acme-challenge.acme-webui-"} {
		if !strings.Contains(job.Summary, want) {
			t.Errorf("summary %q does not contain %q", job.Summary, want)
		}
	}
	if !strings.Contains(job.Summary, "old.example") {
		t.Errorf("summary %q should prefer the zone of a managed certificate", job.Summary)
	}
	logText := readFile(t, job.LogPath)
	if !strings.Contains(logText, "fake add _acme-challenge.acme-webui-") {
		t.Errorf("log does not show the TXT write: %s", logText)
	}
	// A DNS test is not a rotation: no push.
	time.Sleep(100 * time.Millisecond)
	if hits := h.notify.list(); len(hits) != 0 {
		t.Errorf("DNS test pushed a message: %+v", hits)
	}
}

func TestDNSTestZoneListingFails(t *testing.T) {
	h := newHarness(t, nil)
	if resp, _ := h.post("/dns", url.Values{
		"hook": {"dns_cf"}, "cred_CF_Token": {"test-token"}, "cred_CF_Account_ID": {"test-account"},
	}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save provider: status %d", resp.StatusCode)
	}
	h.cf.mu.Lock()
	h.cf.fail = true
	h.cf.mu.Unlock()

	if resp, _ := h.post("/dns/dns_cf/test", nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("start: status %d", resp.StatusCode)
	}
	job := h.lastJob(t)
	if job.Status != history.StatusFailed {
		t.Fatalf("status %s", job.Status)
	}
	if !strings.Contains(job.Summary, "zone listing failed") || !strings.Contains(job.Summary, "Authentication error") {
		t.Errorf("summary %q", job.Summary)
	}
	if logText := readFile(t, job.LogPath); !strings.Contains(logText, "Authentication error") {
		t.Errorf("log = %s", logText)
	}
}

func TestDNSTestUnsupportedHook(t *testing.T) {
	h := newHarness(t, nil)
	if resp, _ := h.post("/dns", url.Values{
		"hook": {"dns_debug"}, "cred_DEBUG_TOKEN": {"token"},
	}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save provider: status %d", resp.StatusCode)
	}
	if resp, _ := h.post("/dns/dns_debug/test", nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("start: status %d", resp.StatusCode)
	}
	job := h.lastJob(t)
	if job.Status != history.StatusFailed {
		t.Fatalf("status %s", job.Status)
	}
	if !strings.Contains(job.Summary, "does not support listing zones") {
		t.Errorf("summary %q", job.Summary)
	}
}

func TestDNSImportFromAccountConf(t *testing.T) {
	h := newHarness(t, nil)
	writeFile(t, filepath.Join(h.home, "account.conf"), "ACCOUNT_EMAIL='a@example.com'\nSAVED_Ali_Key='imported-key'\nSAVED_Ali_Secret='imported-secret'\n", 0o600)

	_, before := h.get("/dns")
	if !strings.Contains(before, "Found in acme.sh account.conf") {
		t.Fatal("detected section missing before import")
	}

	resp, _ := h.post("/dns/dns_ali/import", url.Values{})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	provider, ok := h.cfg.Current().DNSProviderByHook("dns_ali")
	if !ok || provider.Credentials["Ali_Key"] != "imported-key" || provider.Credentials["Ali_Secret"] != "imported-secret" {
		t.Errorf("imported provider = %+v", provider)
	}

	_, after := h.get("/dns")
	if strings.Contains(after, "Found in acme.sh account.conf") {
		t.Error("the imported provider is still listed as detected")
	}
	if !strings.Contains(after, "****-key") {
		t.Error("the imported provider is not shown in the configured table")
	}
}

func TestDetectFromAccountConf(t *testing.T) {
	hooks := []acme.DNSHook{
		{Name: "dns_ali", Options: []acme.DNSOption{{Name: "Ali_Key"}, {Name: "Ali_Secret"}}},
		{Name: "dns_cf", Options: []acme.DNSOption{{Name: "CF_Token"}}},
		{Name: "dns_none", Options: nil},
	}
	account := map[string]bool{"Ali_Key": true, "Ali_Secret": true, "CF_Token": true}
	got := detectFromAccountConf(hooks, account, map[string]bool{})
	if len(got) != 2 || got[0].Hook != "dns_ali" || len(got[0].Keys) != 2 || got[1].Hook != "dns_cf" {
		t.Errorf("detected = %+v", got)
	}
	// A partially stored set is still shown; a configured hook is not.
	partial := detectFromAccountConf(hooks, map[string]bool{"Ali_Key": true}, map[string]bool{})
	if len(partial) != 1 || len(partial[0].Keys) != 1 || partial[0].Keys[0] != "Ali_Key" {
		t.Errorf("partial = %+v", partial)
	}
	if left := detectFromAccountConf(hooks, account, map[string]bool{"dns_ali": true, "dns_cf": true}); len(left) != 0 {
		t.Errorf("configured hooks listed again: %+v", left)
	}
}

func TestLogsPageTailAndFilter(t *testing.T) {
	h := newHarness(t, nil)
	content := strings.Join([]string{
		"[Sat Dec  5 21:10:00 CST 2026] Renew: 'old.example'",
		"[Sat Dec  5 21:10:01 CST 2026] Renew: 'fresh.example'",
		"[Sat Dec  5 21:10:02 CST 2026] dns_ali: InvalidAccessKeyId.NotFound",
	}, "\n") + "\n"
	writeFile(t, h.cfg.Current().ACME.LogFile, content, 0o600)

	_, body := h.get("/logs?lines=2")
	if !strings.Contains(body, "InvalidAccessKeyId") || !strings.Contains(body, "fresh.example") {
		t.Error("tail is missing the last two lines")
	}
	if strings.Contains(body, "Renew: 'old.example'") {
		t.Error("tail kept a line outside the last two")
	}
	_, body = h.get("/logs?filter=old.example")
	if !strings.Contains(body, "old.example") || strings.Contains(body, "InvalidAccessKeyId") {
		t.Error("filter did not restrict the output")
	}
	resp, body := h.get("/logs/download")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Renew: 'old.example'") {
		t.Errorf("download %d", resp.StatusCode)
	}
	// The log directory also holds account.conf; only log files are served.
	if resp, _ := h.get("/logs/download?file=account.conf"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("account.conf download status %d, want 400", resp.StatusCode)
	}
}

func TestScheduleSave(t *testing.T) {
	h := newHarness(t, nil)
	resp, _ := h.post("/settings", url.Values{"enabled": {"on"}, "cron": {"*/5 * * * *"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	current := h.cfg.Current()
	if !current.Schedule.EnabledBool() || current.Schedule.Cron != "*/5 * * * *" {
		t.Errorf("schedule = %+v", current.Schedule)
	}
	if raw := readFile(t, h.config); !strings.Contains(raw, "*/5 * * * *") {
		t.Errorf("the config file was not updated:\n%s", raw)
	}
	// An invalid cron changes nothing.
	resp, _ = h.post("/settings", url.Values{"cron": {"not a cron"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := h.cfg.Current().Schedule.Cron; got != "*/5 * * * *" {
		t.Errorf("invalid cron replaced the value: %q", got)
	}
	if raw := readFile(t, h.config); strings.Contains(raw, "not a cron") {
		t.Error("the invalid cron reached the file")
	}
}

func TestNotifyTestRecordsPush(t *testing.T) {
	h := newHarness(t, nil)
	resp, _ := h.post("/notify/test", url.Values{})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	hits := h.waitNotifications(1)
	if !strings.Contains(hits[0].Title, "test notification") {
		t.Errorf("title %q", hits[0].Title)
	}
	rows, _ := h.hist.Notifications(10)
	if len(rows) != 1 || rows[0].Event != "test" || rows[0].Status != "sent" {
		t.Errorf("rows = %+v", rows)
	}
}

func TestNotifySaveWritesConfig(t *testing.T) {
	h := newHarness(t, nil)
	resp, _ := h.post("/notify", url.Values{
		"enabled": {"on"}, "base_url": {"https://ntfy.example"},
		"topic": {"new-topic"}, "priority": {"high"}, "token": {"tok-value"},
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	current := h.cfg.Current()
	if !current.Notify.NotifyEnabled() || current.Notify.Ntfy.Topic != "new-topic" ||
		current.Notify.Ntfy.Token != "tok-value" || current.Notify.Ntfy.Priority != "high" {
		t.Errorf("notify = %+v", current.Notify)
	}
	raw := readFile(t, h.config)
	if !strings.Contains(raw, "new-topic") || !strings.Contains(raw, "tok-value") {
		t.Errorf("config file not updated:\n%s", raw)
	}
	// Clearing the token disables notifications.
	if resp, _ := h.post("/notify/token/clear", url.Values{}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("clear status %d", resp.StatusCode)
	}
	current = h.cfg.Current()
	if current.Notify.Ntfy.Token != "" || current.Notify.NotifyEnabled() {
		t.Errorf("token not cleared: %+v", current.Notify)
	}
}

func TestHealthz(t *testing.T) {
	h := newHarness(t, nil)
	resp, body := h.get("/healthz")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var payload struct {
		Status string `json:"status"`
		Checks []struct {
			Name string `json:"name"`
			OK   bool   `json:"ok"`
		} `json:"checks"`
	}
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Status != "ok" || len(payload.Checks) < 3 {
		t.Errorf("payload %+v", payload)
	}
	found := false
	for _, c := range payload.Checks {
		if c.Name == "state dir" && c.OK {
			found = true
		}
	}
	if !found {
		t.Errorf("state dir check missing: %+v", payload.Checks)
	}
}

func TestCertsPageShowsDNSProviderState(t *testing.T) {
	h := newHarness(t, nil)
	resp, body := h.get("/certs")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if !strings.Contains(body, "dns_ali") {
		t.Fatalf("certificate list does not show the hook:\n%.600s", body)
	}
	// The hook script documents Ali_Key/Ali_Secret and nothing is stored yet.
	if !strings.Contains(body, "no credentials") {
		t.Errorf("certificate list does not warn about the missing credentials")
	}
	if _, body = h.get("/certs/old.example/rsa"); !strings.Contains(body, "No credentials are stored") {
		t.Errorf("certificate page does not warn about the missing credentials")
	}
	if !strings.Contains(body, "Change provider") {
		t.Errorf("certificate page has no change-provider action")
	}

	// Storing the credentials on the DNS API page clears the warning.
	if resp, _ := h.post("/dns", url.Values{
		"hook": {"dns_ali"}, "cred_Ali_Key": {"k"}, "cred_Ali_Secret": {"s"},
	}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save dns status %d", resp.StatusCode)
	}
	if _, body = h.get("/certs"); !strings.Contains(body, "credentials stored") {
		t.Errorf("certificate list does not show the stored credentials")
	}
	if _, body = h.get("/certs/old.example/rsa"); strings.Contains(body, "No credentials are stored") {
		t.Errorf("certificate page still warns after the credentials were stored")
	}
}

func TestDNSProviderPageListsCertificatesPerHook(t *testing.T) {
	h := newHarness(t, nil)
	resp, body := h.get("/dns")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if !strings.Contains(body, "Certificates by provider") {
		t.Fatalf("DNS page has no per-provider certificate list")
	}
	for _, want := range []string{"old.example (2048)", "fresh.example (ec-256)", "their renewals fail"} {
		if !strings.Contains(body, want) {
			t.Errorf("DNS page does not contain %q", want)
		}
	}
}

func TestChangeDNSProviderReissuesWithSameNamesAndKey(t *testing.T) {
	h := newHarness(t, func(c *config.Config) {
		c.DNSProviders = []config.DNSProvider{{
			Hook: "dns_cf", Credentials: map[string]string{"CF_Token": "cf-token"},
		}}
	})
	// Let the Cloudflare stub manage the zone of the certificate under test.
	h.cf.mu.Lock()
	h.cf.zones = append(h.cf.zones, "fresh.example")
	h.cf.mu.Unlock()

	before := h.jobCount()
	resp, body := h.post("/certs/fresh.example/ecc/provider", url.Values{"dns_hook": {"dns_cf"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, "/jobs/") {
		t.Fatalf("redirect to %q, want a job page", loc)
	}
	if h.jobCount() != before+1 {
		t.Fatalf("expected exactly one job, got %d new", h.jobCount()-before)
	}
	job := h.lastJob(t)
	if job.Kind != jobs.KindIssue {
		t.Errorf("job kind %q, want an issue job", job.Kind)
	}
	if job.Status != history.StatusSuccess {
		t.Fatalf("job status %s (%s)", job.Status, job.Summary)
	}
	if job.Domain != "fresh.example" || !job.ECC {
		t.Errorf("job domain/key = %s/%t", job.Domain, job.ECC)
	}
	calls := readFile(t, filepath.Join(h.state, "calls.log"))
	for _, want := range []string{
		"--issue", "--dns dns_cf", "-d fresh.example", "-d www.fresh.example",
		"--keylength ec-256", "--server letsencrypt", "--force",
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("acme.sh was not called with %q:\n%s", want, calls)
		}
	}
}

func TestChangeDNSProviderRefusals(t *testing.T) {
	// No credentials for dns_cf: refuse before spending an order.
	h := newHarness(t, nil)
	before := h.jobCount()
	if resp, body := h.post("/certs/fresh.example/ecc/provider", url.Values{"dns_hook": {"dns_cf"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if h.jobCount() != before {
		t.Errorf("a job was queued without credentials")
	}

	// Unknown hook: refused.
	if resp, _ := h.post("/certs/fresh.example/ecc/provider", url.Values{"dns_hook": {"dns_nope"}}); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("unknown hook: status %d, want a redirect", resp.StatusCode)
	}
	if h.jobCount() != before {
		t.Errorf("a job was queued for an unknown hook")
	}

	// Same hook: nothing to do.
	h2 := newHarness(t, func(c *config.Config) {
		c.DNSProviders = []config.DNSProvider{{
			Hook: "dns_ali", Credentials: map[string]string{"Ali_Key": "k", "Ali_Secret": "s"},
		}}
	})
	if resp, _ := h2.post("/certs/fresh.example/ecc/provider", url.Values{"dns_hook": {"dns_ali"}}); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("same hook: status %d, want a redirect", resp.StatusCode)
	}
	if h2.jobCount() != 0 {
		t.Errorf("a job was queued although the hook did not change")
	}
}

func TestChangeDNSProviderRefusesUncoveredZone(t *testing.T) {
	// The certificate's zone is not in the provider account: acme.sh would
	// only fail at the DNS-01 round, so the panel refuses before ordering.
	h := newHarness(t, func(c *config.Config) {
		c.DNSProviders = []config.DNSProvider{{
			Hook: "dns_cf", Credentials: map[string]string{"CF_Token": "cf-token"},
		}}
	})
	h.cf.mu.Lock()
	h.cf.zones = []string{"elsewhere.test"}
	h.cf.mu.Unlock()

	before := h.jobCount()
	resp, _ := h.post("/certs/fresh.example/ecc/provider", url.Values{"dns_hook": {"dns_cf"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d, want a redirect", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "/certs/fresh.example/ecc" {
		t.Errorf("redirect to %q, want the certificate page", loc)
	}
	if h.jobCount() != before {
		t.Errorf("a job was queued for a zone the provider does not manage")
	}
	if calls, err := os.ReadFile(filepath.Join(h.state, "calls.log")); err == nil && strings.Contains(string(calls), "--issue") {
		t.Errorf("acme.sh was invoked anyway:\n%s", calls)
	}
}

func TestZoneFor(t *testing.T) {
	zones := []string{"d3v.cn", "Example.COM"}
	cases := []struct {
		name string
		want string
		ok   bool
	}{
		{"d3v.cn", "d3v.cn", true},
		{"*.d3v.cn", "d3v.cn", true},
		{"learning.d3v.cn", "d3v.cn", true},
		{"hosts.d3v.cn", "d3v.cn", true},
		{"*.eqr.hosts.d3v.cn", "d3v.cn", true},
		{"example.com", "example.com", true},
		{"www.example.com", "example.com", true},
		{"notd3v.cn", "", false},
		{"d3v.cn.evil.test", "", false},
	}
	for _, tc := range cases {
		got, ok := zoneFor(zones, tc.name)
		if ok != tc.ok || got != tc.want {
			t.Errorf("zoneFor(%q) = %q,%t, want %q,%t", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}
