package webui

import (
	"net/http"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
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
	ConfigPath      string
	StateDir        string
	LogPath         string
	Uptime          string
}

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request) {
	current := s.cfg.Current()
	st := s.sched.Status()
	view := settingsView{
		basePage:        s.base(r, "Settings", "settings"),
		ScheduleEnabled: current.Schedule.EnabledBool(),
		Cron:            current.Schedule.Cron,
		Timezone:        current.Schedule.Timezone,
		Next:            st.Next,
		InAppError:      st.Error,
		RequireIdentity: current.Auth.RequireIdentity(),
		IdentityHeader:  current.Auth.IdentityHeader,
		AllowedOrigins:  current.Auth.AllowedOrigins,
		ConfigPath:      s.cfg.Path(),
		StateDir:        current.StateDir,
		LogPath:         current.ACME.LogFile,
		Uptime:          time.Since(s.started).Round(time.Second).String(),
	}
	if !st.Last.IsZero() {
		view.Last = st.Last.Format("2006-01-02 15:04:05")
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
		{Key: "listen", Value: current.Listen},
		{Key: "config file", Value: s.cfg.Path()},
		{Key: "state dir", Value: current.StateDir},
		{Key: "acme.sh", Value: current.ACME.CommandPath()},
		{Key: "acme home", Value: current.ACME.Home},
		{Key: "acme timeout", Value: current.ACME.Timeout},
		{Key: "default CA", Value: current.ACME.DefaultCA},
		{Key: "default key", Value: current.ACME.DefaultKeyLength},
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
	if _, err := s.cfg.SaveSchedule(enabled, expr); err != nil {
		s.redirect(w, r, "/settings", "danger", err.Error())
		return
	}
	s.logger.Info("schedule saved", "enabled", enabled, "cron", expr, "actor", s.identity(r))
	msg := "schedule saved to " + s.cfg.Path()
	if enabled {
		msg += "; in-app renewal is enabled"
		for _, e := range s.hostCronFn(time.Now(), time.Local) {
			msg = "in-app renewal is enabled while the host crontab also runs acme.sh (" + e.Spec + "): both will run. Remove one of them. " + msg
			break
		}
	}
	s.redirect(w, r, "/settings", "success", msg)
}
