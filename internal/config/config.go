// Package config loads and writes the single acme-webui configuration file.
//
// There is no database: the YAML file is the only persistent configuration,
// and the UI edits it in place (comments and unmanaged keys are preserved).
// The default location depends on the caller:
//
//   - normal user: $XDG_CONFIG_HOME/acme-webui/config.yaml (~/.config/...)
//   - root:        /etc/acme-webui/config.yaml
//
// Precedence: built-in defaults < YAML file < environment variables < CLI
// flags. Unknown keys fail the load, so a typo is an error instead of a
// silently ignored setting.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// euid is a variable so tests can pretend to be root.
var euid = os.Geteuid

// hookRE and credentialRE validate the DNS provider section: hook names are
// acme.sh dnsapi script names, credentials become environment variables.
var (
	hookRE       = regexp.MustCompile(`^dns_[a-z0-9_]+$`)
	credentialRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// DefaultListen is the loopback address: the process is meant to sit behind a
// reverse proxy that owns authentication.
const DefaultListen = "127.0.0.1:8796"

// Config is the whole YAML document.
type Config struct {
	Listen   string   `yaml:"listen"`
	StateDir string   `yaml:"state_dir"`
	ACME     ACME     `yaml:"acme"`
	Schedule Schedule `yaml:"schedule"`
	Auth     Auth     `yaml:"auth"`
	Notify   Notify   `yaml:"notify"`
	// DNSProviders stores the credentials of the dnsapi hooks managed by the
	// panel. Credentials live here (not in a second file) because the panel has
	// exactly one configuration file; the file is written with mode 0600.
	DNSProviders []DNSProvider `yaml:"dns_providers"`
	Log          Log           `yaml:"log"`
}

// ACME describes the acme.sh installation this panel drives.
type ACME struct {
	Home    string `yaml:"home"`
	Command string `yaml:"command"`
	LogFile string `yaml:"log_file"`
	Timeout string `yaml:"timeout"`
	// DefaultCA is the --server value used when the form leaves it empty.
	DefaultCA string `yaml:"default_ca"`
	// DefaultKeyLength is the --keylength value used when the form leaves it empty.
	DefaultKeyLength string `yaml:"default_key_length"`
	// MaxLogBytes is the size above which the acme.sh log is rotated.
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
	IdentityHeader        string   `yaml:"identity_header"`
	RequireIdentityHeader *bool    `yaml:"require_identity_header"`
	AllowedOrigins        []string `yaml:"allowed_origins"`
}

// Notify configures the certificate rotation push.
type Notify struct {
	Provider string `yaml:"provider"`
	Enabled  *bool  `yaml:"enabled"`
	Ntfy     Ntfy   `yaml:"ntfy"`
}

// Ntfy is one ntfy endpoint.
type Ntfy struct {
	BaseURL   string `yaml:"base_url"`
	Topic     string `yaml:"topic"`
	Token     string `yaml:"token"`
	Priority  string `yaml:"priority"`
	OnSkipped *bool  `yaml:"on_skipped"`
}

// DNSProvider is a credential set for one acme.sh dnsapi hook.
type DNSProvider struct {
	Hook        string            `yaml:"hook"`
	Note        string            `yaml:"note,omitempty"`
	Credentials map[string]string `yaml:"credentials"`
}

// Log configures slog.
type Log struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

// Default returns the built-in defaults.
func Default() Config {
	home, _ := os.UserHomeDir()
	timeout := int64(600)
	maxLog := int64(5 << 20)
	trueVal := true

	return Config{
		Listen: DefaultListen,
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
		},
		Notify: Notify{
			Provider: "",
			Ntfy:     Ntfy{BaseURL: "https://ntfy.sh", Priority: "default", OnSkipped: new(bool)},
		},
		Log: Log{Level: "info", Format: "json"},
	}
}

// DefaultPath is the configuration path for this process: the system path for
// root, the per-user XDG path otherwise.
func DefaultPath() string {
	if euid() == 0 {
		return "/etc/acme-webui/config.yaml"
	}
	return filepath.Join(xdgDir("XDG_CONFIG_HOME", ".config"), "acme-webui", "config.yaml")
}

// DefaultStateDir is where job history and logs live: /var/lib for root, the
// per-user XDG state directory otherwise.
func DefaultStateDir() string {
	if euid() == 0 {
		return "/var/lib/acme-webui"
	}
	return filepath.Join(xdgDir("XDG_STATE_HOME", filepath.Join(".local", "state")), "acme-webui")
}

func xdgDir(env, fallback string) string {
	if v := os.Getenv(env); v != "" {
		return v
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, fallback)
}

// Load reads path on top of the defaults. An empty path means DefaultPath(); a
// missing file at the default path is not an error, a missing explicit file is.
func Load(path string) (Config, error) {
	explicit := path != ""
	if path == "" {
		path = DefaultPath()
	}
	return LoadFile(path, explicit)
}

// ApplyEnv overlays the environment variables documented in the example file.
func (c *Config) ApplyEnv() error {
	if v := os.Getenv("ACME_WEBUI_LISTEN"); v != "" {
		c.Listen = v
	}
	if v := os.Getenv("ACME_WEBUI_STATE_DIR"); v != "" {
		c.StateDir = v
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
	c.Resolve()
	return c.Validate()
}

// Resolve expands "~" paths and fills in defaults that depend on the caller.
func (c *Config) Resolve() {
	c.StateDir = expandHome(c.StateDir)
	c.ACME.Home = expandHome(c.ACME.Home)
	c.ACME.Command = expandHome(c.ACME.Command)
	c.ACME.LogFile = expandHome(c.ACME.LogFile)
	if strings.TrimSpace(c.StateDir) == "" {
		c.StateDir = DefaultStateDir()
	}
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
	seen := map[string]bool{}
	for i, p := range c.DNSProviders {
		if !hookRE.MatchString(p.Hook) {
			return fmt.Errorf("dns_providers[%d].hook %q must look like dns_ali", i, p.Hook)
		}
		if seen[p.Hook] {
			return fmt.Errorf("dns_providers[%d]: hook %q is listed twice", i, p.Hook)
		}
		seen[p.Hook] = true
		if len(p.Credentials) > 64 {
			return fmt.Errorf("dns_providers[%d]: too many credentials", i)
		}
		for k, v := range p.Credentials {
			if !credentialRE.MatchString(k) {
				return fmt.Errorf("dns_providers[%d]: credential name %q is not a valid environment name", i, k)
			}
			if strings.ContainsAny(v, "\n\r\x00") {
				return fmt.Errorf("dns_providers[%d]: credential %s must be a single line", i, k)
			}
		}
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

// CommandPath returns the executable to run.
func (a ACME) CommandPath() string {
	if a.Command != "" {
		return a.Command
	}
	return filepath.Join(a.Home, "acme.sh")
}

// NotifyEnabled reports notify.enabled with "a provider and topic are set" as
// the fallback.
func (n Notify) NotifyEnabled() bool {
	if n.Enabled != nil {
		return *n.Enabled
	}
	return n.Provider != "" && strings.TrimSpace(n.Ntfy.Topic) != ""
}

// OnSkippedEnabled reports notify.ntfy.on_skipped with a false default.
func (n Ntfy) OnSkippedEnabled() bool { return n.OnSkipped != nil && *n.OnSkipped }

// DNSProviderByHook returns the configured provider for a hook, if any.
func (c Config) DNSProviderByHook(hook string) (DNSProvider, bool) {
	for _, p := range c.DNSProviders {
		if p.Hook == hook {
			return p, true
		}
	}
	return DNSProvider{}, false
}

// CredentialEnv returns "K=V" entries for one provider, sorted.
func (p DNSProvider) CredentialEnv() []string {
	keys := make([]string, 0, len(p.Credentials))
	for k := range p.Credentials {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+p.Credentials[k])
	}
	return out
}
