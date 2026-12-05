package config

import (
	"os"
	"path/filepath"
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
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults do not validate: %v", err)
	}
}

func TestLoadMissingDefaultIsFine(t *testing.T) {
	withTempDir(t, func(dir string) {
		if _, err := Load(filepath.Join(dir, "absent.yaml")); err == nil {
			t.Fatal("an explicit missing config must be an error")
		}
	})
}

func TestLoadUnknownKeyFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(path, []byte("listen: 127.0.0.1:1\nunknown_key: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("an unknown key must fail the load")
	}
}

func TestLoadOverrides(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.yaml")
	body := `listen: 127.0.0.1:9999
acme:
  home: /tmp/acme
  timeout: 30s
schedule:
  enabled: true
  cron: "0 1 * * *"
  timezone: Europe/Berlin
auth:
  require_identity_header: true
notify:
  provider: ntfy
  ntfy:
    topic: certs
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "127.0.0.1:9999" || cfg.ACME.Home != "/tmp/acme" {
		t.Errorf("cfg = %+v", cfg)
	}
	if !cfg.Schedule.EnabledBool() || cfg.Schedule.Timezone != "Europe/Berlin" {
		t.Errorf("schedule = %+v", cfg.Schedule)
	}
	if !cfg.Auth.RequireIdentity() {
		t.Error("require_identity_header not applied")
	}
	if cfg.Notify.Ntfy.Topic != "certs" {
		t.Errorf("topic = %q", cfg.Notify.Ntfy.Topic)
	}
	// Defaults survive for keys the file does not mention.
	if cfg.ACME.DefaultKeyLength != "ec-256" {
		t.Errorf("default key length = %q", cfg.ACME.DefaultKeyLength)
	}
}

func TestValidateRejectsBadValues(t *testing.T) {
	cases := map[string]func(*Config){
		"empty listen":   func(c *Config) { c.Listen = "" },
		"empty home":     func(c *Config) { c.ACME.Home = "" },
		"bad timeout":    func(c *Config) { c.ACME.Timeout = "soon" },
		"short timeout":  func(c *Config) { c.ACME.Timeout = "1s" },
		"bad provider":   func(c *Config) { c.Notify.Provider = "email" },
		"bad log level":  func(c *Config) { c.Log.Level = "verbose" },
		"bad log format": func(c *Config) { c.Log.Format = "xml" },
		"bad tz": func(c *Config) {
			yes := true
			c.Schedule.Enabled = &yes
			c.Schedule.Timezone = "Mars/Olympus"
		},
		"bad identity header": func(c *Config) { c.Auth.IdentityHeader = "Remote User" },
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
	t.Setenv("ACME_WEBUI_DATA_DIR", "/tmp/data")
	t.Setenv("ACME_WEBUI_NTFY_TOPIC", "from-env")
	t.Setenv("ACME_WEBUI_SCHEDULE_ENABLED", "true")
	cfg := Default()
	if err := cfg.ApplyEnv(); err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "127.0.0.1:7000" || cfg.DataDir != "/tmp/data" || cfg.Notify.Ntfy.Topic != "from-env" {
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

func TestExpandsHomePaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.yaml")
	body := "data_dir: ~/.local/share/acme-webui\nacme:\n  home: ~/.acme.sh\n  log_file: ~/.acme.sh/acme.sh.log\n"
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
	if cfg.ACME.LogFile != filepath.Join(home, ".acme.sh", "acme.sh.log") {
		t.Errorf("log = %q", cfg.ACME.LogFile)
	}
	if cfg.DataDir != filepath.Join(home, ".local", "share", "acme-webui") {
		t.Errorf("data = %q", cfg.DataDir)
	}
}

func withTempDir(t *testing.T, fn func(string)) {
	t.Helper()
	fn(t.TempDir())
}
