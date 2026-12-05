package webui

import (
	"net/http"
	"strings"
	"time"

	"github.com/robfig/cron/v3"

	"acme-webui/internal/settings"
)

type kv struct {
	Key   string
	Value string
}

type settingsView struct {
	basePage
	ScheduleEnabled bool
	Cron            string
	Timezone        string
	Next            time.Time
	Last            string
	InAppError      string
	HostCron        []schedulerEntry
	Runtime         []kv
	RequireIdentity bool
	IdentityHeader  string
	AllowedOrigins  []string
	DataDir         string
	LogPath         string
	Uptime          string
}

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	eff, err := s.settings.Get(ctx)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	st := s.sched.Status()
	view := settingsView{
		basePage:        s.base(r, "Settings", "settings"),
		ScheduleEnabled: eff.ScheduleEnabled,
		Cron:            eff.ScheduleCron,
		Timezone:        eff.ScheduleTimezone,
		Next:            st.Next,
		InAppError:      st.Error,
		RequireIdentity: s.cfg.Auth.RequireIdentity(),
		IdentityHeader:  s.cfg.Auth.IdentityHeader,
		AllowedOrigins:  s.cfg.Auth.AllowedOrigins,
		DataDir:         s.cfg.DataDir,
		LogPath:         s.cfg.ACME.LogFile,
		Uptime:          time.Since(s.started).Round(time.Second).String(),
	}
	if last, _ := s.settings.LastScheduledRun(ctx); last != "" {
		view.Last = last
	}
	for _, e := range s.hostCronFn(time.Now(), time.Local) {
		entry := schedulerEntry{Line: e.Line, Spec: e.Spec, Err: e.Err}
		if !e.Next.IsZero() {
			entry.Next = formatAt(e.Next)
		}
		view.HostCron = append(view.HostCron, entry)
	}
	view.Runtime = []kv{
		{Key: "version", Value: s.version},
		{Key: "listen", Value: s.cfg.Listen},
		{Key: "data dir", Value: s.cfg.DataDir},
		{Key: "acme.sh", Value: s.cfg.ACME.CommandPath()},
		{Key: "acme home", Value: s.cfg.ACME.Home},
		{Key: "acme timeout", Value: s.cfg.ACME.Timeout},
		{Key: "default CA", Value: s.cfg.ACME.DefaultCA},
		{Key: "default key", Value: s.cfg.ACME.DefaultKeyLength},
		{Key: "uptime", Value: view.Uptime},
	}
	s.render(w, r, "settings", http.StatusOK, view)
}

func (s *Server) settingsSave(w http.ResponseWriter, r *http.Request) {
	enabled := r.FormValue("enabled") == "on"
	expr := strings.TrimSpace(r.FormValue("cron"))
	if expr == "" {
		expr = "10 21 * * *"
	}
	parser := cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)
	if _, err := parser.Parse(expr); err != nil {
		s.redirect(w, r, "/settings", "danger", "invalid cron expression: "+err.Error())
		return
	}
	if err := s.settings.SaveSchedule(r.Context(), enabled, expr); err != nil {
		s.redirect(w, r, "/settings", "danger", err.Error())
		return
	}
	s.logger.Info("schedule saved", "enabled", enabled, "cron", expr, "actor", s.identity(r))
	msg := "schedule saved"
	if enabled {
		msg += "; in-app renewal is enabled"
		for _, e := range s.hostCronFn(time.Now(), time.Local) {
			msg = "in-app renewal is enabled while the host crontab also runs acme.sh (" + e.Spec + "): both will run. Remove one of them. " + msg
			break
		}
	}
	s.redirect(w, r, "/settings", "success", msg)
}

func (s *Server) settingsReset(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteSetting(r.Context(), settings.KeyScheduleOn); err != nil {
		s.redirect(w, r, "/settings", "danger", err.Error())
		return
	}
	if err := s.store.DeleteSetting(r.Context(), settings.KeyScheduleCron); err != nil {
		s.redirect(w, r, "/settings", "danger", err.Error())
		return
	}
	s.redirect(w, r, "/settings", "warn", "schedule overrides removed; the YAML file is authoritative again")
}
