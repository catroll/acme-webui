package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func newTestManager(t *testing.T, body string) (*Manager, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "acme-webui", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path, true)
	if err != nil {
		t.Fatal(err)
	}
	return NewManager(cfg, path, true, nil), path
}

func TestManagerCreatesFile(t *testing.T) {
	m, path := newTestManager(t, "")
	if _, err := m.SaveSchedule(true, "0 4 * * *"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", info.Mode().Perm())
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Schedule.EnabledBool() || cfg.Schedule.Cron != "0 4 * * *" {
		t.Errorf("schedule = %+v", cfg.Schedule)
	}
	if got := m.Current().Schedule.Cron; got != "0 4 * * *" {
		t.Errorf("current = %q", got)
	}
}

func TestManagerPreservesCommentsAndUnknownKeys(t *testing.T) {
	body := `# acme-webui configuration
listen: 127.0.0.1:8796
schedule:
  # the host crontab owns renewals
  enabled: false
  cron: "10 21 * * *"
  timezone: Asia/Shanghai
`
	m, path := newTestManager(t, body)
	if _, err := m.SaveSchedule(true, "*/5 * * * *"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{
		"# acme-webui configuration",
		"# the host crontab owns renewals",
		"cron: \"*/5 * * * *\"",
		"enabled: true",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("saved file is missing %q:\n%s", want, text)
		}
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Schedule.EnabledBool() || cfg.Schedule.Cron != "*/5 * * * *" {
		t.Errorf("schedule = %+v", cfg.Schedule)
	}
}

func TestManagerCreatesNestedSections(t *testing.T) {
	m, path := newTestManager(t, "listen: 127.0.0.1:8796\n")
	enabled := true
	notify := Notify{
		Provider: "ntfy",
		Enabled:  &enabled,
		Ntfy:     Ntfy{BaseURL: "https://ntfy.example", Topic: "certs", Priority: "high", Token: "tok"},
	}
	if _, err := m.SaveNotify(notify, true); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Notify.NotifyEnabled() || cfg.Notify.Ntfy.Topic != "certs" || cfg.Notify.Ntfy.Token != "tok" {
		t.Errorf("notify = %+v", cfg.Notify)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "ntfy:") {
		t.Errorf("nested section missing:\n%s", raw)
	}
}

func TestManagerKeepsTokenWhenNotWritingIt(t *testing.T) {
	body := "notify:\n  provider: ntfy\n  ntfy:\n    topic: a\n    token: original-token\n"
	m, path := newTestManager(t, body)
	enabled := true
	if _, err := m.SaveNotify(Notify{
		Provider: "ntfy", Enabled: &enabled,
		Ntfy: Ntfy{BaseURL: "https://ntfy.sh", Topic: "b", Priority: "default", Token: ""},
	}, false); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Notify.Ntfy.Token != "original-token" {
		t.Errorf("token was cleared: %q", cfg.Notify.Ntfy.Token)
	}
	if cfg.Notify.Ntfy.Topic != "b" {
		t.Errorf("topic = %q", cfg.Notify.Ntfy.Topic)
	}
}

func TestManagerDNSProviders(t *testing.T) {
	m, path := newTestManager(t, "listen: 127.0.0.1:8796\n")
	if _, err := m.UpsertDNSProvider(DNSProvider{
		Hook: "dns_ali", Note: "primary",
		Credentials: map[string]string{"Ali_Secret": "s3cr3t", "Ali_Key": "key1"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.UpsertDNSProvider(DNSProvider{
		Hook: "dns_cf", Credentials: map[string]string{"CF_Token": "tok"},
	}); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.DNSProviders) != 2 || cfg.DNSProviders[0].Hook != "dns_ali" {
		t.Fatalf("providers = %+v", cfg.DNSProviders)
	}
	if cfg.DNSProviders[0].Credentials["Ali_Key"] != "key1" {
		t.Errorf("credentials = %v", cfg.DNSProviders[0].Credentials)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "s3cr3t") {
		t.Error("credential missing from file")
	}
	// The editor keeps the example's 2-space indentation, including sequences.
	if !strings.Contains(string(raw), "\n  - hook:") || strings.Contains(string(raw), "\n    - hook:") {
		t.Errorf("sequence indentation changed:\n%s", raw)
	}

	// Replacing one provider keeps the other.
	if _, err := m.UpsertDNSProvider(DNSProvider{
		Hook: "dns_ali", Credentials: map[string]string{"Ali_Key": "key2"},
	}); err != nil {
		t.Fatal(err)
	}
	cfg, _ = Load(path)
	if len(cfg.DNSProviders) != 2 || cfg.DNSProviders[0].Credentials["Ali_Key"] != "key2" {
		t.Errorf("replace failed: %+v", cfg.DNSProviders)
	}
	if _, err := m.DeleteDNSProvider("dns_ali"); err != nil {
		t.Fatal(err)
	}
	cfg, _ = Load(path)
	if len(cfg.DNSProviders) != 1 || cfg.DNSProviders[0].Hook != "dns_cf" {
		t.Errorf("delete failed: %+v", cfg.DNSProviders)
	}
	if _, err := m.DeleteDNSProvider("dns_cf"); err != nil {
		t.Fatal(err)
	}
	cfg, _ = Load(path)
	if len(cfg.DNSProviders) != 0 {
		t.Errorf("last delete failed: %+v", cfg.DNSProviders)
	}
}

func TestManagerRejectsInvalidUpdateWithoutWriting(t *testing.T) {
	body := "schedule:\n  cron: \"10 21 * * *\"\n"
	m, path := newTestManager(t, body)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// An empty listen is invalid; the update must not reach the file.
	if _, err := m.Update(func(root *yaml.Node) error {
		setString(root, "listen", "")
		return nil
	}); err != nil {
		// Expected: validation rejects the empty listen. A nil error here is fine
		// only if the file is unchanged, checked below.
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Errorf("file changed after an invalid update:\n%s", after)
	}
	if m.Current().Listen != DefaultListen {
		t.Errorf("in-memory config changed: %q", m.Current().Listen)
	}
}

func TestManagerReload(t *testing.T) {
	m, path := newTestManager(t, "listen: 127.0.0.1:8796\n")
	if err := os.WriteFile(path, []byte("listen: 127.0.0.1:9999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := m.Current().Listen; got != "127.0.0.1:9999" {
		t.Errorf("listen = %q", got)
	}
}
