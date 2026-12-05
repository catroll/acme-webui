package webui

import (
	"net/http"
	"strings"

	"acme-webui/internal/config"
	"acme-webui/internal/history"
)

type notifyView struct {
	basePage
	Enabled       bool
	BaseURL       string
	Topic         string
	Priority      string
	TokenSet      bool
	OnSkipped     bool
	Provider      string
	Notifications []history.Notification
	Configured    bool
	ConfigPath    string
}

func (s *Server) notifyPage(w http.ResponseWriter, r *http.Request) {
	current := s.cfg.Current()
	view := notifyView{
		basePage:   s.base(r, "Notifications", "notify"),
		Enabled:    current.Notify.NotifyEnabled(),
		BaseURL:    current.Notify.Ntfy.BaseURL,
		Topic:      current.Notify.Ntfy.Topic,
		Priority:   current.Notify.Ntfy.Priority,
		OnSkipped:  current.Notify.Ntfy.OnSkippedEnabled(),
		Provider:   current.Notify.Provider,
		TokenSet:   current.Notify.Ntfy.Token != "",
		ConfigPath: s.cfg.Path(),
	}
	view.Configured = current.Notify.Provider != "" && current.Notify.Ntfy.Topic != ""
	view.Notifications, _ = s.hist.Notifications(50)
	s.render(w, r, "notify", http.StatusOK, view)
}

func (s *Server) notifySave(w http.ResponseWriter, r *http.Request) {
	enabled := r.FormValue("enabled") == "on"
	baseURL := strings.TrimRight(strings.TrimSpace(r.FormValue("base_url")), "/")
	topic := strings.TrimSpace(r.FormValue("topic"))
	priority := strings.TrimSpace(r.FormValue("priority"))
	token := strings.TrimSpace(r.FormValue("token"))
	onSkipped := r.FormValue("on_skipped") == "on"

	if enabled {
		if err := validNtfyURL(baseURL); err != nil {
			s.redirect(w, r, "/notify", "danger", err.Error())
			return
		}
		if err := validTopic(topic); err != nil {
			s.redirect(w, r, "/notify", "danger", err.Error())
			return
		}
	}
	if err := validPriority(priority); err != nil {
		s.redirect(w, r, "/notify", "danger", err.Error())
		return
	}
	if strings.ContainsAny(token, "\r\n") {
		s.redirect(w, r, "/notify", "danger", "the access token must be a single line")
		return
	}
	if baseURL == "" {
		baseURL = "https://ntfy.sh"
	}
	enabledPtr := enabled
	onSkippedPtr := onSkipped
	notify := config.Notify{
		Provider: "ntfy",
		Enabled:  &enabledPtr,
		Ntfy: config.Ntfy{
			BaseURL:   baseURL,
			Topic:     topic,
			Priority:  priority,
			Token:     token,
			OnSkipped: &onSkippedPtr,
		},
	}
	if _, err := s.cfg.SaveNotify(notify, token != ""); err != nil {
		s.redirect(w, r, "/notify", "danger", "cannot save: "+err.Error())
		return
	}
	s.logger.Info("notification settings saved", "enabled", enabled, "topic", topic, "token_changed", token != "", "actor", s.identity(r))
	msg := "notification settings saved to " + s.cfg.Path()
	if token != "" {
		msg += " (access token stored in the same 0600 file)"
	}
	s.redirect(w, r, "/notify", "success", msg)
}

func (s *Server) notifyTest(w http.ResponseWriter, r *http.Request) {
	if err := s.notifier.SendTest(r.Context()); err != nil {
		s.redirect(w, r, "/notify", "danger", "test failed: "+err.Error())
		return
	}
	s.redirect(w, r, "/notify", "success", "test message sent")
}

func (s *Server) notifyClearToken(w http.ResponseWriter, r *http.Request) {
	current := s.cfg.Current()
	disabled := false
	onSkipped := current.Notify.Ntfy.OnSkippedEnabled()
	notify := current.Notify
	notify.Enabled = &disabled
	notify.Ntfy.Token = ""
	notify.Ntfy.OnSkipped = &onSkipped
	if _, err := s.cfg.SaveNotify(notify, true); err != nil {
		s.redirect(w, r, "/notify", "danger", err.Error())
		return
	}
	s.logger.Info("ntfy token cleared", "actor", s.identity(r))
	s.redirect(w, r, "/notify", "warn", "access token removed and notifications disabled")
}
