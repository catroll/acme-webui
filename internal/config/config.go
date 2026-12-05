// Package config loads the acme-webui configuration file.
//
// Precedence, low to high: built-in defaults < YAML file < environment
// variables < CLI flags (applied by main). A missing file at the default path
// is fine; a missing file at an explicitly requested path is an error. Unknown
// keys fail the load, so a typo cannot silently fall back to a default.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// DefaultPath is where the service looks for its configuration when no
// -config flag or ACME_WEBUI_CONFIG is given.
const DefaultPath = "acme-webui.yaml"

// DefaultListen is the loopback address: the process is meant to sit behind a
// reverse proxy that owns authentication.
const DefaultListen = "127.0.0.1:8796"

// Config is the whole YAML document.
type Config struct {
	Listen   string   `yaml:"listen"`
	DataDir  string   `yaml:"data_dir"`
	ACME     ACME     `yaml:"acme"`
	Schedule Schedule `yaml:"schedule"`
	Auth     Auth     `yaml:"auth"`
	Notify   Notify   `yaml:"notify"`
	Log      Log      `yaml:"log"`
}

// ACME describes the acme.sh installation this panel drives.
type ACME struct {
	// Home is the acme.sh home (the directory holding acme.sh and the
	// per-domain certificate directories).
	Home string `yaml:"home"`
	// Command overrides the acme.sh executable; empty means <Home>/acme.sh.
	Command string `yaml:"command"`
	// LogFile is passed to every invocation with --log. acme.sh appends to it,
	// which is also what makes cron-driven renewals visible in the log page.
	LogFile string `yaml:"log_file"`
	// Timeout bounds one acme.sh invocation.
	Timeout string `yaml:"timeout"`
	// DefaultCA is the --server value used when the form leaves it empty. It
	// accepts the acme.sh aliases (letsencrypt, letsencrypt_test, zerossl,
	// google, sslcom, actalis) or a full directory URL.
	DefaultCA string `yaml:"default_ca"`
	// DefaultKeyLength is the --keylength value used when the form leaves it
	// empty.
	DefaultKeyLength string `yaml:"default_key_length"`
	// MaxLogBytes is the size above which the acme.sh log is rotated (kept as
	// .1, .2, .3). acme.sh appends per write, so rename + recreate is safe.
	MaxLogBytes *int64 `yaml:"max_log_bytes"`
	// RotateLog enables the daily log rotation.
	RotateLog *bool `yaml:"rotate_log"`
}

// Schedule controls the in-app renewal scheduler. The host crontab is never
// modified: when the panel is not the scheduler, it only reports the crontab
// entry and its next run.
type Schedule struct {
	Enabled  *bool  `yaml:"enabled"`
	Cron     string `yaml:"cron"`
	Timezone string `yaml:"timezone"`
}

// Auth describes how the panel is protected.
type Auth struct {
	// IdentityHeader is the header the reverse proxy injects after
	// authenticating the user. Empty disables the display of the caller.
	IdentityHeader string `yaml:"identity_header"`
	// RequireIdentityHeader rejects requests that arrive without it. Enable
	// this in production: it turns a broken proxy configuration into a
	// fail-closed 403 instead of an open panel.
	RequireIdentityHeader *bool `yaml:"require_identity_header"`
	// AllowedOrigins is the browser-origin allow-list for mutating requests
	// (CSRF defence). The panel's public URL must be listed.
	AllowedOrigins []string `yaml:"allowed_origins"`
}

// Notify configures the certificate rotation push.
type Notify struct {
	Provider string     `yaml:"provider"`
	Ntfy     NtfyConfig `yaml:"ntfy"`
}

// NtfyConfig is one ntfy endpoint.
type NtfyConfig struct {
	BaseURL  string `yaml:"base_url"`
	Topic    string `yaml:"topic"`
	Token    string `yaml:"token"`
	Priority string `yaml:"priority"`
	// OnSkipped sends a message when a renewal was not due. Off by default:
	// a daily "skipped" message is noise.
	OnSkipped *bool `yaml:"on_skipped"`
}

// Log configures slog.
type Log struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

// Default returns the built-in defaults.
func Default() Config {
	home := os.Getenv("HOME")
	timeout := int64(600)
	maxLog := int64(5 << 20)
	trueVal := true

	return Config{
		Listen:  DefaultListen,
		DataDir: "data",
		ACME: ACME{
			Home:             filepath.Join(home, ".acme.sh"),
			LogFile:          filepath.Join(home, ".acme.sh", "acme.sh.log"),
			Timeout:          (time.Duration(timeout) * time.Second).String(),
			DefaultCA:        "letsencrypt",
			DefaultKeyLength: "ec-256",
			MaxLogBytes:      &maxLog,
			RotateLog:        &trueVal,
		},
		Schedule: Schedule{
			Enabled:  new(bool), // disabled: the host crontab owns renewals
			Cron:     "10 21 * * *",
			Timezone: "Local",
		},
		Auth: Auth{
			IdentityHeader:        "Remote-User",
			RequireIdentityHeader: new(bool),
			AllowedOrigins:        nil,
		},
		Notify: Notify{
			Provider: "",
			Ntfy: NtfyConfig{
				BaseURL:   "https://ntfy.sh",
				Priority:  "default",
				OnSkipped: new(bool),
			},
		},
		Log: Log{Level: "info", Format: "json"},
	}
}

// Load reads path on top of the defaults. path may be empty, in which case
// DefaultPath is tried and a missing file is not an error.
func Load(path string) (Config, error) {
	cfg := Default()
	explicit := path != ""
	if path == "" {
		path = DefaultPath
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !explicit {
			return cfg, nil
		}
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}

	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.ExpandPaths()
	if err := cfg.Validate(); err != nil {
		return cfg, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

// ApplyEnv overlays the environment variables documented in the example file.
func (c *Config) ApplyEnv() error {
	if v := os.Getenv("ACME_WEBUI_LISTEN"); v != "" {
		c.Listen = v
	}
	if v := os.Getenv("ACME_WEBUI_DATA_DIR"); v != "" {
		c.DataDir = v
	}
	if v := os.Getenv("ACME_WEBUI_ACME_HOME"); v != "" {
		c.ACME.Home = v
	}
	if v := os.Getenv("ACME_WEBUI_ACME_LOG"); v != "" {
		c.ACME.LogFile = v
	}
	if v := os.Getenv("ACME_WEBUI_NTFY_URL"); v != "" {
		c.Notify.Ntfy.BaseURL = v
	}
	if v := os.Getenv("ACME_WEBUI_NTFY_TOPIC"); v != "" {
		c.Notify.Ntfy.Topic = v
	}
	if v := os.Getenv("ACME_WEBUI_NTFY_TOKEN"); v != "" {
		c.Notify.Ntfy.Token = v
	}
	if v := os.Getenv("ACME_WEBUI_LOG_LEVEL"); v != "" {
		c.Log.Level = v
	}
	if v := os.Getenv("ACME_WEBUI_SCHEDULE_ENABLED"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("ACME_WEBUI_SCHEDULE_ENABLED: %w", err)
		}
		c.Schedule.Enabled = &b
	}
	c.ExpandPaths()
	return c.Validate()
}

// ExpandPaths resolves a leading "~" so a config can say "~/.acme.sh" instead
// of embedding one machine's home directory. Called after loading the file and
// after applying the environment.
func (c *Config) ExpandPaths() {
	c.DataDir = expandHome(c.DataDir)
	c.ACME.Home = expandHome(c.ACME.Home)
	c.ACME.Command = expandHome(c.ACME.Command)
	c.ACME.LogFile = expandHome(c.ACME.LogFile)
}

func expandHome(path string) string {
	if path != "~" && !strings.HasPrefix(path, "~/") {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	if path == "~" {
		return home
	}
	return filepath.Join(home, path[2:])
}

// Validate rejects values the service cannot run with.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Listen) == "" {
		return errors.New("listen must not be empty")
	}
	if strings.TrimSpace(c.ACME.Home) == "" {
		return errors.New("acme.home must not be empty")
	}
	if _, err := c.Timeout(); err != nil {
		return err
	}
	if c.Schedule.EnabledBool() {
		if strings.TrimSpace(c.Schedule.Cron) == "" {
			return errors.New("schedule.cron must not be empty when the scheduler is enabled")
		}
		if _, err := time.LoadLocation(c.Schedule.Timezone); err != nil {
			return fmt.Errorf("schedule.timezone: %w", err)
		}
	}
	if bad := c.identityHeaderProblem(); bad != "" {
		return errors.New(bad)
	}
	switch c.Notify.Provider {
	case "", "ntfy":
	default:
		return fmt.Errorf("notify.provider %q is not supported (only ntfy)", c.Notify.Provider)
	}
	switch c.Log.Format {
	case "", "json", "text":
	default:
		return fmt.Errorf("log.format %q must be json or text", c.Log.Format)
	}
	switch c.Log.Level {
	case "", "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("log.level %q must be debug, info, warn or error", c.Log.Level)
	}
	return nil
}

func (c *Config) identityHeaderProblem() string {
	if c.Auth.IdentityHeader == "" {
		return ""
	}
	for _, r := range c.Auth.IdentityHeader {
		if r > 127 || !(r == '-' || r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return fmt.Sprintf("auth.identity_header %q is not a valid header name", c.Auth.IdentityHeader)
		}
	}
	return ""
}

// Timeout parses acme.timeout.
func (c *Config) Timeout() (time.Duration, error) {
	d, err := time.ParseDuration(c.ACME.Timeout)
	if err != nil {
		return 0, fmt.Errorf("acme.timeout %q: %w", c.ACME.Timeout, err)
	}
	if d < 10*time.Second {
		return 0, fmt.Errorf("acme.timeout %s is too short", d)
	}
	return d, nil
}

// EnabledBool reports schedule.enabled with a false default.
func (s Schedule) EnabledBool() bool { return s.Enabled != nil && *s.Enabled }

// RequireIdentity reports auth.require_identity_header with a false default.
func (a Auth) RequireIdentity() bool {
	return a.RequireIdentityHeader != nil && *a.RequireIdentityHeader
}

// RotateLogEnabled reports acme.rotate_log with a true default.
func (a ACME) RotateLogEnabled() bool {
	if a.RotateLog == nil {
		return true
	}
	return *a.RotateLog
}

// MaxLogSize reports acme.max_log_bytes with a 5 MiB default.
func (a ACME) MaxLogSize() int64 {
	if a.MaxLogBytes == nil || *a.MaxLogBytes <= 0 {
		return 5 << 20
	}
	return *a.MaxLogBytes
}

// OnSkippedEnabled reports notify.ntfy.on_skipped with a false default.
func (n NtfyConfig) OnSkippedEnabled() bool {
	return n.OnSkipped != nil && *n.OnSkipped
}

// CommandPath returns the executable to run.
func (a ACME) CommandPath() string {
	if a.Command != "" {
		return a.Command
	}
	return filepath.Join(a.Home, "acme.sh")
}
