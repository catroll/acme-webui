package jobs

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"acme-webui/internal/acme"
	"acme-webui/internal/config"
	"acme-webui/internal/history"
	"acme-webui/internal/notify"
)

// Notification events.
const (
	EventRenewed = "renewed"
	EventIssued  = "issued"
	EventSkipped = "skipped"
	EventFailed  = "failed"
	EventTest    = "test"
)

// Notifier turns finished jobs into ntfy messages and records every attempt.
type Notifier struct {
	hist   *history.Store
	cfg    *config.Manager
	logger *slog.Logger
	// Client is injectable so tests do not need a network.
	client *http.Client
}

// NewNotifier returns a notifier.
func NewNotifier(hist *history.Store, cfg *config.Manager, logger *slog.Logger) *Notifier {
	return &Notifier{hist: hist, cfg: cfg, logger: logger, client: &http.Client{Timeout: 15 * time.Second}}
}

// Ntfy builds the sender from the current configuration.
func (n *Notifier) Ntfy() (notify.Ntfy, bool) {
	current := n.cfg.Current()
	if current.Notify.Provider != "ntfy" {
		return notify.Ntfy{}, false
	}
	return notify.Ntfy{
		BaseURL: current.Notify.Ntfy.BaseURL,
		Topic:   current.Notify.Ntfy.Topic,
		Token:   current.Notify.Ntfy.Token,
		Client:  n.client,
	}, current.Notify.NotifyEnabled()
}

// JobFinished sends the message for a terminal job state.
func (n *Notifier) JobFinished(ctx context.Context, job history.Job, cert *acme.Cert) {
	// Neither removing a certificate nor testing DNS credentials is a
	// rotation; nothing to push.
	if job.Kind == KindRemove || job.Kind == KindDNSTest {
		return
	}
	event := ""
	priority := "default"
	tags := []string{"white_check_mark"}
	switch job.Status {
	case history.StatusSuccess:
		if job.Kind == KindIssue {
			event = EventIssued
		} else {
			event = EventRenewed
		}
	case history.StatusSkipped:
		event = EventSkipped
		tags = []string{"information_source"}
	case history.StatusFailed:
		event = EventFailed
		priority = "high"
		tags = []string{"warning"}
	default:
		return
	}

	current := n.cfg.Current()
	sender, enabled := n.Ntfy()
	if !enabled {
		if event == EventSkipped {
			return
		}
		n.record(job, event, "disabled", "notification is disabled")
		return
	}
	if event == EventSkipped && !current.Notify.Ntfy.OnSkippedEnabled() {
		return
	}

	title := fmt.Sprintf("acme-webui: %s %s", job.Domain, event)
	msg := notify.Message{Title: title, Body: n.body(job, event, cert), Priority: priority, Tags: tags}
	if err := sender.Send(ctx, msg); err != nil {
		n.logger.Warn("notification failed", "domain", job.Domain, "event", event, "err", err)
		n.record(job, event, "failed", err.Error())
		return
	}
	n.logger.Info("notification sent", "domain", job.Domain, "event", event)
	n.record(job, event, "sent", "")
}

func (n *Notifier) body(job history.Job, event string, cert *acme.Cert) string {
	body := "domain: " + job.Domain + "\n"
	if cert != nil {
		body += "key type: " + cert.KeyLength + "\n"
		if !cert.NotAfter.IsZero() {
			body += fmt.Sprintf("expires: %s (%d days)\n", cert.NotAfter.Local().Format("2006-01-02 15:04"), cert.DaysLeft(time.Now()))
		}
		if !cert.RenewAt.IsZero() && event == EventSkipped {
			body += "next renewal: " + cert.RenewAt.Local().Format("2006-01-02 15:04") + "\n"
		}
	}
	body += "trigger: " + job.Trigger
	if job.Actor != "" {
		body += " (" + job.Actor + ")"
	}
	body += "\n"
	if job.Summary != "" {
		body += "summary: " + job.Summary + "\n"
	}
	body += fmt.Sprintf("job: %d", job.ID)
	return body
}

func (n *Notifier) record(job history.Job, event, status, detail string) {
	err := n.hist.AppendNotification(history.Notification{
		JobID: job.ID, Domain: job.Domain, Event: event,
		Provider: "ntfy", Status: status, Detail: detail,
	})
	if err != nil {
		n.logger.Error("record notification", "err", err)
	}
}

// SendTest delivers a test message and records it.
func (n *Notifier) SendTest(ctx context.Context) error {
	sender, _ := n.Ntfy()
	msg := notify.Message{
		Title: "acme-webui: test notification",
		Body:  "If you can read this, the certificate rotation push works.\nsent: " + time.Now().Format(time.RFC3339) + "\n",
		Tags:  []string{"test_tube"},
	}
	sendErr := sender.Send(ctx, msg)
	status := "sent"
	detail := ""
	if sendErr != nil {
		status = "failed"
		detail = sendErr.Error()
	}
	_ = n.hist.AppendNotification(history.Notification{
		JobID: 0, Domain: "-", Event: EventTest, Provider: "ntfy", Status: status, Detail: detail,
	})
	return sendErr
}
