// Package settings merges the YAML configuration with the values edited in the
// panel. Values saved from the UI live in the database and take precedence for
// exactly the keys the UI owns; everything else stays in the file.
package settings

import (
	"context"
	"strconv"
	"strings"

	"acme-webui/internal/config"
	"acme-webui/internal/secrets"
	"acme-webui/internal/store"
)

// Keys stored in the settings table.
const (
	KeyNotifyEnabled  = "notify.enabled"
	KeyNtfyBaseURL    = "notify.ntfy.base_url"
	KeyNtfyTopic      = "notify.ntfy.topic"
	KeyNtfyPriority   = "notify.ntfy.priority"
	KeyNtfyOnSkipped  = "notify.ntfy.on_skipped"
	KeyScheduleOn     = "schedule.enabled"
	KeyScheduleCron   = "schedule.cron"
	KeyScheduleLastAt = "schedule.last_run_at"
)

// NtfySecretName is the secrets entry holding the ntfy access token.
const NtfySecretName = "ntfy"

// Effective is the configuration the running service uses.
type Effective struct {
	NotifyEnabled  bool
	NotifyProvider string
	NtfyBaseURL    string
	NtfyTopic      string
	NtfyPriority   string
	NtfyTokenSet   bool
	NtfyOnSkipped  bool

	ScheduleEnabled  bool
	ScheduleCron     string
	ScheduleTimezone string
}

// Service resolves and writes settings.
type Service struct {
	cfg     *config.Config
	store   *store.Store
	secrets *secrets.Store
}

// New returns a settings service.
func New(cfg *config.Config, st *store.Store, sec *secrets.Store) *Service {
	return &Service{cfg: cfg, store: st, secrets: sec}
}

// Get returns the effective settings, with database values overriding YAML.
func (s *Service) Get(ctx context.Context) (Effective, error) {
	stored, err := s.store.AllSettings(ctx)
	if err != nil {
		return Effective{}, err
	}
	eff := Effective{
		NotifyProvider:   s.cfg.Notify.Provider,
		NtfyBaseURL:      s.cfg.Notify.Ntfy.BaseURL,
		NtfyTopic:        s.cfg.Notify.Ntfy.Topic,
		NtfyPriority:     s.cfg.Notify.Ntfy.Priority,
		NtfyOnSkipped:    s.cfg.Notify.Ntfy.OnSkippedEnabled(),
		ScheduleEnabled:  s.cfg.Schedule.EnabledBool(),
		ScheduleCron:     s.cfg.Schedule.Cron,
		ScheduleTimezone: s.cfg.Schedule.Timezone,
	}
	if v, ok := stored[KeyNotifyEnabled]; ok {
		eff.NotifyEnabled = parseBool(v)
	} else {
		eff.NotifyEnabled = eff.NotifyProvider != "" && eff.NtfyTopic != ""
	}
	if v, ok := stored[KeyNtfyBaseURL]; ok && v != "" {
		eff.NtfyBaseURL = v
	}
	if v, ok := stored[KeyNtfyTopic]; ok {
		eff.NtfyTopic = v
	}
	if v, ok := stored[KeyNtfyPriority]; ok && v != "" {
		eff.NtfyPriority = v
	}
	if v, ok := stored[KeyNtfyOnSkipped]; ok {
		eff.NtfyOnSkipped = parseBool(v)
	}
	if v, ok := stored[KeyScheduleOn]; ok {
		eff.ScheduleEnabled = parseBool(v)
	}
	if v, ok := stored[KeyScheduleCron]; ok && v != "" {
		eff.ScheduleCron = v
	}
	eff.NtfyTokenSet = len(s.secrets.Env(NtfySecretName)) > 0 || s.cfg.Notify.Ntfy.Token != ""
	return eff, nil
}

// NtfyToken returns the token from the secret store, falling back to YAML.
func (s *Service) NtfyToken() string {
	if env := s.secrets.GetPair(NtfySecretName, "NTFY_TOKEN"); env != "" {
		return env
	}
	return s.cfg.Notify.Ntfy.Token
}

// SetNtfyToken stores or clears the ntfy access token.
func (s *Service) SetNtfyToken(token string) error {
	if token == "" {
		return s.secrets.Delete(NtfySecretName)
	}
	return s.secrets.Set(NtfySecretName, map[string]string{"NTFY_TOKEN": token})
}

// SaveNotify stores the notification form. token is only written when non-empty
// (the form leaves it blank to keep the existing token).
func (s *Service) SaveNotify(ctx context.Context, enabled bool, baseURL, topic, priority, token string, onSkipped bool) error {
	values := map[string]string{
		KeyNotifyEnabled: strconv.FormatBool(enabled),
		KeyNtfyBaseURL:   strings.TrimRight(baseURL, "/"),
		KeyNtfyTopic:     topic,
		KeyNtfyPriority:  priority,
		KeyNtfyOnSkipped: strconv.FormatBool(onSkipped),
	}
	for k, v := range values {
		if err := s.store.SetSetting(ctx, k, v); err != nil {
			return err
		}
	}
	if token != "" {
		return s.SetNtfyToken(token)
	}
	return nil
}

// ClearNtfyToken removes the stored token.
func (s *Service) ClearNtfyToken(ctx context.Context) error {
	if err := s.secrets.Delete(NtfySecretName); err != nil {
		return err
	}
	return s.store.SetSetting(ctx, KeyNotifyEnabled, "false")
}

// SaveSchedule stores the scheduler form.
func (s *Service) SaveSchedule(ctx context.Context, enabled bool, cronExpr string) error {
	if err := s.store.SetSetting(ctx, KeyScheduleOn, strconv.FormatBool(enabled)); err != nil {
		return err
	}
	return s.store.SetSetting(ctx, KeyScheduleCron, cronExpr)
}

// LastScheduledRun returns the last in-app scheduled run timestamp.
func (s *Service) LastScheduledRun(ctx context.Context) (string, error) {
	v, err := s.store.GetSetting(ctx, KeyScheduleLastAt)
	if err != nil {
		return "", nil
	}
	return v, nil
}

// SetLastScheduledRun records the last in-app scheduled run timestamp.
func (s *Service) SetLastScheduledRun(ctx context.Context, value string) error {
	return s.store.SetSetting(ctx, KeyScheduleLastAt, value)
}

func parseBool(v string) bool {
	b, err := strconv.ParseBool(v)
	return err == nil && b
}
