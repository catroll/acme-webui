package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaults(t *testing.T) {
	cfg := Default()
	if cfg.Listen != DefaultListen {
		t.Errorf("listen = %q", cfg.Listen)
	}
	if cfg.Schedule.EnabledBool() {
		t.Error("the in-app scheduler must default to disabled")
	}
	if !cfg.ACME.RotateLogEnabled() || cfg.ACME.MaxLogSize() != 5<<20 {
		t.Errorf("log rotation defaults: %v/%d", cfg.ACME.RotateLogEnabled(), cfg.ACME.MaxLogSize())
	}
	if cfg.Notify.NotifyEnabled() {
		t.Error("notifications must default to disabled without a topic")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults do not validate: %v", err)
	}
}

func TestDefaultPathsByUser(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	old := euid
	defer func() { euid = old }()

	euid = func() int { return 1000 }
	if got, want := DefaultPath(), filepath.Join(home, "cfg", "acme-webui", "config.yaml"); got != want {
		t.Errorf("user config path = %q, want %q", got, want)
	}
	if got, want := DefaultStateDir(), filepath.Join(home, "state", "acme-webui"); got != want {
		t.Errorf("user state dir = %q, want %q", got, want)
	}

	euid = func() int { return 0 }
	if got, want := DefaultPath(), "/etc/acme-webui/config.yaml"; got != want {
		t.Errorf("root config path = %q, want %q", got, want)
	}
	if got, want := DefaultStateDir(), "/var/lib/acme-webui"; got != want {
		t.Errorf("root state dir = %q, want %q", got, want)
	}
}

func TestLoadMissingFiles(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "absent.yaml")); err == nil {
		t.Fatal("an explicit missing config must be an error")
	}
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("missing default config must fall back to defaults: %v", err)
	}
	if cfg.Listen != DefaultListen {
		t.Errorf("listen = %q", cfg.Listen)
	}
}

func TestLoadUnknownKeyFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfg.yaml")
	if err := os.WriteFile(path, []byte("listen: 127.0.0.1:1\nunknown_key: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("an unknown key must fail the load")
	}
}

func TestLoadResolvesPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	path := filepath.Join(t.TempDir(), "cfg.yaml")
	body := "acme:\n  home: ~/.acme.sh\n  log_file: ~/.acme.sh/acme.sh.log\nschedule:\n  enabled: true\n  cron: \"0 1 * * *\"\n  timezone: Europe/Berlin\nauth:\n  require_identity_header: true\nnotify:\n  provider: ntfy\n  ntfy:\n    topic: certs\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ACME.Home != filepath.Join(home, ".acme.sh") {
		t.Errorf("home = %q", cfg.ACME.Home)
	}
	if cfg.StateDir != filepath.Join(home, "state", "acme-webui") {
		t.Errorf("state dir = %q", cfg.StateDir)
	}
	if !cfg.Schedule.EnabledBool() || cfg.Schedule.Timezone != "Europe/Berlin" {
		t.Errorf("schedule = %+v", cfg.Schedule)
	}
	if !cfg.Auth.RequireIdentity() {
		t.Error("require_identity_header not applied")
	}
	if !cfg.Notify.NotifyEnabled() || cfg.Notify.Ntfy.Topic != "certs" {
		t.Errorf("notify = %+v", cfg.Notify)
	}
}

func TestValidateRejectsBadValues(t *testing.T) {
	cases := map[string]func(*Config){
		"empty listen":   func(c *Config) { c.Listen = "" },
		"empty home":     func(c *Config) { c.ACME.Home = "" },
		"bad timeout":    func(c *Config) { c.ACME.Timeout = "soon" },
		"bad provider":   func(c *Config) { c.Notify.Provider = "email" },
		"bad log level":  func(c *Config) { c.Log.Level = "verbose" },
		"bad log format": func(c *Config) { c.Log.Format = "xml" },
		"bad tz": func(c *Config) {
			yes := true
			c.Schedule.Enabled = &yes
			c.Schedule.Timezone = "Mars/Olympus"
		},
		"bad identity header": func(c *Config) { c.Auth.IdentityHeader = "Remote User" },
		"bad hook":            func(c *Config) { c.DNSProviders = []DNSProvider{{Hook: "../evil"}} },
		"duplicate hook": func(c *Config) {
			c.DNSProviders = []DNSProvider{{Hook: "dns_ali"}, {Hook: "dns_ali"}}
		},
		"bad credential name": func(c *Config) {
			c.DNSProviders = []DNSProvider{{Hook: "dns_ali", Credentials: map[string]string{"A B": "x"}}}
		},
		"multiline credential": func(c *Config) {
			c.DNSProviders = []DNSProvider{{Hook: "dns_ali", Credentials: map[string]string{"KEY": "a\nb"}}}
		},
	}
	for name, mutate := range cases {
		cfg := Default()
		mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestApplyEnv(t *testing.T) {
	t.Setenv("ACME_WEBUI_LISTEN", "127.0.0.1:7000")
	t.Setenv("ACME_WEBUI_STATE_DIR", "/tmp/state")
	t.Setenv("ACME_WEBUI_NTFY_TOPIC", "from-env")
	t.Setenv("ACME_WEBUI_SCHEDULE_ENABLED", "true")
	cfg := Default()
	if err := cfg.ApplyEnv(); err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "127.0.0.1:7000" || cfg.StateDir != "/tmp/state" || cfg.Notify.Ntfy.Topic != "from-env" {
		t.Errorf("cfg = %+v", cfg)
	}
	if !cfg.Schedule.EnabledBool() {
		t.Error("schedule env override not applied")
	}
	t.Setenv("ACME_WEBUI_SCHEDULE_ENABLED", "not-a-bool")
	if err := cfg.ApplyEnv(); err == nil {
		t.Error("a bad boolean must fail")
	}
}

func TestDNSProviderHelpers(t *testing.T) {
	cfg := Default()
	cfg.DNSProviders = []DNSProvider{{
		Hook: "dns_ali", Credentials: map[string]string{"Ali_Secret": "s", "Ali_Key": "k"},
	}}
	p, ok := cfg.DNSProviderByHook("dns_ali")
	if !ok {
		t.Fatal("provider not found")
	}
	env := p.CredentialEnv()
	if len(env) != 2 || env[0] != "Ali_Key=k" || env[1] != "Ali_Secret=s" {
		t.Errorf("env = %v", env)
	}
	if _, ok := cfg.DNSProviderByHook("dns_cf"); ok {
		t.Error("unexpected provider")
	}
	if strings.Contains(p.CredentialEnv()[0], "\n") {
		t.Error("credential env must be single-line")
	}
}
