package webui

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"acme-webui/internal/config"
	"acme-webui/internal/store"
)

func TestPagesRender(t *testing.T) {
	h := newHarness(t, nil)
	cases := []struct {
		path     string
		contains []string
	}{
		{"/", []string{"Overview", "old.example"}},
		{"/certs", []string{"Certificates", "New certificate", "dns_ali", "old.example"}},
		{"/certs/old.example/rsa", []string{"old.example", "Le_Webroot", "Remove certificate", "fullchain.cer"}},
		{"/certs/fresh.example/ecc", []string{"fresh.example", "www.fresh.example"}},
		{"/jobs", []string{"Renewal jobs", "Start renewal check"}},
		{"/dns", []string{"DNS API", "dns_ali", "How credentials are used"}},
		{"/dns?hook=dns_ali", []string{"Ali_Key", "Ali_Secret", "Save credentials"}},
		{"/notify", []string{"Push on rotation", "ntfy", "certs-test"}},
		{"/logs", []string{"acme.sh log"}},
		{"/settings", []string{"Renewal schedule", "Access", "Runtime"}},
	}
	for _, tc := range cases {
		resp, body := h.get(tc.path)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s: status %d, want 200", tc.path, resp.StatusCode)
			continue
		}
		for _, want := range tc.contains {
			if !strings.Contains(body, want) {
				t.Errorf("GET %s: body does not contain %q", tc.path, want)
			}
		}
	}
}

func TestCertNotFound(t *testing.T) {
	h := newHarness(t, nil)
	resp, body := h.get("/certs/missing.example/rsa")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d, want 404", resp.StatusCode)
	}
	if !strings.Contains(body, "certificate not found") {
		t.Errorf("body does not explain the missing certificate: %s", body)
	}
}

func TestFileDownloadAndTraversal(t *testing.T) {
	h := newHarness(t, nil)
	resp, body := h.get("/certs/old.example/rsa/files/fullchain.cer")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download status %d", resp.StatusCode)
	}
	if !strings.Contains(body, "BEGIN CERTIFICATE") {
		t.Errorf("download body is not a certificate: %q", body[:min(60, len(body))])
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/x-pem-file" {
		t.Errorf("content type %q", ct)
	}
	for _, bad := range []string{"learning.d3v.cn.conf.bak", "../../etc/passwd", "..%2f..%2fetc%2fpasswd"} {
		if _, err := h.client.FilePath("old.example", false, bad); err == nil {
			t.Errorf("FilePath accepted %q", bad)
		}
	}
}

func TestCrossOriginRejected(t *testing.T) {
	h := newHarness(t, nil)
	form := url.Values{"domain": {"new.example"}, "dns_hook": {"dns_ali"}, "key_length": {"ec-256"}, "server": {"letsencrypt"}}

	resp, _ := h.do(http.MethodPost, "/certs", form, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("missing Origin: status %d, want 403", resp.StatusCode)
	}
	resp, _ = h.do(http.MethodPost, "/certs", form, map[string]string{"Origin": "https://evil.example"})
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("foreign Origin: status %d, want 403", resp.StatusCode)
	}
	resp, _ = h.do(http.MethodPost, "/certs", form, map[string]string{"Referer": "https://acme.test/certs"})
	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("same-origin Referer: status %d, want 303", resp.StatusCode)
	}
	if n, _ := h.store.CountJobs(t.Context(), "", "", ""); n != 1 {
		t.Errorf("jobs created = %d, want 1 (only the same-origin request may submit)", n)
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
	if n, _ := h.store.CountJobs(t.Context(), "", "", ""); n != 0 {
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
	// Store provider credentials so they can show up in the job log and have to
	// be redacted.
	resp, _ := h.post("/dns", url.Values{
		"hook": {"dns_ali"}, "note": {"test"},
		"cred_Ali_Key": {"super-secret-key"}, "cred_Ali_Secret": {"another-secret"},
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("save dns status %d", resp.StatusCode)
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
	if job.Status != store.StatusSuccess {
		t.Fatalf("job status %s (%s)", job.Status, job.Summary)
	}
	if job.Domain != "new.example" || !job.ECC {
		t.Errorf("job domain/key = %s/%t", job.Domain, job.ECC)
	}

	// The command line carries the chosen hook and both names.
	calls := readFile(t, filepath.Join(h.dataDir, "calls.log"))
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

	// The job log exists, contains the output and redacts the stored secret.
	job, _ = h.store.GetJob(t.Context(), job.ID)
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
		t.Errorf("job log is missing acme.sh output:\n%s", logText)
	}

	// The notification is recorded for the UI.
	list, err := h.store.ListNotifications(t.Context(), 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("notifications = %d (%v)", len(list), err)
	}
	if list[0].Status != "sent" || list[0].Event != "issued" {
		t.Errorf("notification row = %+v", list[0])
	}
}

func TestRenewSkippedAndOnSkipped(t *testing.T) {
	h := newHarness(t, nil)
	resp, _ := h.post("/certs/old.example/rsa/renew", url.Values{})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("renew status %d", resp.StatusCode)
	}
	job := h.lastJob(t)
	if job.Status != store.StatusSkipped {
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
	if rows, _ := h.store.ListNotifications(t.Context(), 10); len(rows) != 0 {
		t.Errorf("notification rows for a skipped run: %+v", rows)
	}

	// Turning "also push skipped" on changes that.
	if resp, _ := h.post("/notify", url.Values{
		"enabled": {"on"}, "base_url": {h.cfg.Notify.Ntfy.BaseURL}, "topic": {"certs-test"},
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
	if job.Status != store.StatusFailed {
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
	if job.Kind != "remove" || job.Status != store.StatusSuccess {
		t.Fatalf("job = %+v", job)
	}
	if !strings.Contains(job.Summary, "removed") {
		t.Errorf("summary %q", job.Summary)
	}
	time.Sleep(100 * time.Millisecond)
	if hits := h.notify.list(); len(hits) != 0 {
		t.Errorf("removing a certificate pushed a message: %+v", hits)
	}
	// Wrong confirmation is refused without starting a job.
	before, _ := h.store.CountJobs(t.Context(), "", "", "")
	resp, _ = h.post("/certs/fresh.example/ecc/remove", url.Values{"confirm": {"wrong"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	after, _ := h.store.CountJobs(t.Context(), "", "", "")
	if after != before {
		t.Error("a job started despite the wrong confirmation")
	}
	calls := readFile(t, filepath.Join(h.dataDir, "calls.log"))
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
	path := filepath.Join(h.dataDir, "secrets", "dns_ali.env")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("secret file mode %v, want 0600", info.Mode().Perm())
	}
	if data := readFile(t, path); !strings.Contains(data, "Ali_Key=AIzaSyTOPSECRET") {
		t.Errorf("secret file content: %q", data)
	}
	_, body := h.get("/dns")
	if strings.Contains(body, "AIzaSyTOPSECRET") {
		t.Error("the DNS page prints the credential value")
	}
	if !strings.Contains(body, "****CRET") {
		t.Error("the DNS page does not show the masked tail")
	}
	providers, _ := h.store.ListProviders(t.Context())
	if len(providers) != 1 || len(providers[0].Keys) != 2 || providers[0].Note != "primary account" {
		t.Errorf("providers = %+v", providers)
	}

	// A blank field keeps the stored value; the clear box removes it.
	if resp, _ := h.post("/dns", url.Values{"hook": {"dns_ali"}, "cred_Ali_Key": {""}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if keys := h.secrets.Keys("dns_ali"); len(keys) != 2 {
		t.Errorf("keys after blank save = %v", keys)
	}
	if resp, _ := h.post("/dns", url.Values{"hook": {"dns_ali"}, "clear": {"on"}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if keys := h.secrets.Keys("dns_ali"); len(keys) != 0 {
		t.Errorf("keys after clear = %v", keys)
	}
}

func TestDNSImportFromAccountConf(t *testing.T) {
	h := newHarness(t, nil)
	writeFile(t, filepath.Join(h.home, "account.conf"), "ACCOUNT_EMAIL='a@example.com'\nSAVED_Ali_Key='imported-key'\nSAVED_Ali_Secret='imported-secret'\n", 0o600)
	resp, _ := h.post("/dns/dns_ali/import", url.Values{})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	values, err := h.secrets.Get("dns_ali")
	if err != nil || values["Ali_Key"] != "imported-key" || values["Ali_Secret"] != "imported-secret" {
		t.Errorf("imported values = %v (%v)", values, err)
	}
}

func TestLogsPageTailAndFilter(t *testing.T) {
	h := newHarness(t, nil)
	content := strings.Join([]string{
		"[Sat Dec  5 21:10:00 CST 2026] Renew: 'old.example'",
		"[Sat Dec  5 21:10:01 CST 2026] Renew: 'fresh.example'",
		"[Sat Dec  5 21:10:02 CST 2026] dns_ali: InvalidAccessKeyId.NotFound",
	}, "\n") + "\n"
	writeFile(t, h.cfg.ACME.LogFile, content, 0o600)

	_, body := h.get("/logs?lines=2")
	if !strings.Contains(body, "InvalidAccessKeyId") || !strings.Contains(body, "fresh.example") {
		t.Errorf("tail is missing the last two lines:\n%s", body)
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

func TestScheduleSaveAndReset(t *testing.T) {
	h := newHarness(t, nil)
	resp, _ := h.post("/settings", url.Values{"enabled": {"on"}, "cron": {"*/5 * * * *"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if v, err := h.store.GetSetting(t.Context(), "schedule.cron"); err != nil || v != "*/5 * * * *" {
		t.Errorf("saved cron = %q (%v)", v, err)
	}
	resp, _ = h.post("/settings", url.Values{"cron": {"not a cron"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if v, _ := h.store.GetSetting(t.Context(), "schedule.cron"); v != "*/5 * * * *" {
		t.Errorf("an invalid cron replaced the saved value: %q", v)
	}
	resp, _ = h.post("/settings/reset", url.Values{})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if _, err := h.store.GetSetting(t.Context(), "schedule.cron"); err == nil {
		t.Error("reset left the cron override behind")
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
}

// --- helpers ---------------------------------------------------------------

func (h *harness) lastJob(t *testing.T) store.Job {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		jobs, err := h.store.RecentJobs(t.Context(), 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(jobs) == 1 && jobs[0].Finished() {
			return jobs[0]
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no job finished")
	return store.Job{}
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

func itoa64(v int64) string { return strconv.FormatInt(v, 10) }
