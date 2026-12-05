package webui

import (
	"net/http"
	"strings"

	"acme-webui/internal/store"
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
	Notifications []store.Notification
	Configured    bool
}

func (s *Server) notifyPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	view := notifyView{basePage: s.base(r, "Notifications", "notify")}
	eff, err := s.settings.Get(ctx)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	view.Enabled, view.BaseURL, view.Topic = eff.NotifyEnabled, eff.NtfyBaseURL, eff.NtfyTopic
	view.Priority, view.TokenSet, view.OnSkipped = eff.NtfyPriority, eff.NtfyTokenSet, eff.NtfyOnSkipped
	view.Provider, view.Configured = eff.NotifyProvider, eff.NotifyProvider != "" && eff.NtfyTopic != ""
	view.Notifications, _ = s.store.ListNotifications(ctx, 50)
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
	if err := s.settings.SaveNotify(r.Context(), enabled, baseURL, topic, priority, token, onSkipped); err != nil {
		s.redirect(w, r, "/notify", "danger", "cannot save: "+err.Error())
		return
	}
	s.logger.Info("notification settings saved", "enabled", enabled, "topic", topic, "token_changed", token != "", "actor", s.identity(r))
	msg := "notification settings saved"
	if token != "" {
		msg += " (access token stored in a 0600 file)"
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
	if err := s.settings.ClearNtfyToken(r.Context()); err != nil {
		s.redirect(w, r, "/notify", "danger", err.Error())
		return
	}
	s.logger.Info("ntfy token cleared", "actor", s.identity(r))
	s.redirect(w, r, "/notify", "warn", "access token removed and notifications disabled")
}
