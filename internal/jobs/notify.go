package jobs

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"acme-webui/internal/acme"
	"acme-webui/internal/notify"
	"acme-webui/internal/settings"
	"acme-webui/internal/store"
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
	store    *store.Store
	settings *settings.Service
	logger   *slog.Logger
	// Client is injectable so tests do not need a network.
	client *http.Client
}

// NewNotifier returns a notifier.
func NewNotifier(st *store.Store, set *settings.Service, logger *slog.Logger) *Notifier {
	return &Notifier{store: st, settings: set, logger: logger, client: &http.Client{Timeout: 15 * time.Second}}
}

// Ntfy builds the ntfy sender from the effective settings.
func (n *Notifier) Ntfy(ctx context.Context) (notify.Ntfy, bool, error) {
	eff, err := n.settings.Get(ctx)
	if err != nil {
		return notify.Ntfy{}, false, err
	}
	if eff.NotifyProvider != "ntfy" {
		return notify.Ntfy{}, false, nil
	}
	return notify.Ntfy{
		BaseURL: eff.NtfyBaseURL,
		Topic:   eff.NtfyTopic,
		Token:   n.settings.NtfyToken(),
		Client:  n.client,
	}, eff.NotifyEnabled, nil
}

// JobFinished sends the message for a terminal job state.
func (n *Notifier) JobFinished(ctx context.Context, job store.Job, cert *acme.Cert) {
	// Removing a certificate from acme.sh is not a rotation; nothing to push.
	if job.Kind == KindRemove {
		return
	}
	event := ""
	priority := "default"
	tags := []string{"white_check_mark"}
	switch job.Status {
	case store.StatusSuccess:
		if job.Kind == KindIssue {
			event = EventIssued
		} else {
			event = EventRenewed
		}
	case store.StatusSkipped:
		event = EventSkipped
		tags = []string{"information_source"}
	case store.StatusFailed:
		event = EventFailed
		priority = "high"
		tags = []string{"warning"}
	default:
		return
	}

	sender, enabled, err := n.Ntfy(ctx)
	if err != nil {
		n.logger.Error("notification settings", "err", err)
		return
	}
	if !enabled {
		if event == EventSkipped {
			return
		}
		n.record(ctx, job, event, "disabled", "notification is disabled")
		return
	}
	eff, _ := n.settings.Get(ctx)
	if event == EventSkipped && !eff.NtfyOnSkipped {
		return
	}

	title := fmt.Sprintf("acme-webui: %s %s", job.Domain, event)
	msg := notify.Message{Title: title, Body: n.body(job, event, cert), Priority: priority, Tags: tags}
	if err := sender.Send(ctx, msg); err != nil {
		n.logger.Warn("notification failed", "domain", job.Domain, "event", event, "err", err)
		n.record(ctx, job, event, "failed", err.Error())
		return
	}
	n.logger.Info("notification sent", "domain", job.Domain, "event", event)
	n.record(ctx, job, event, "sent", "")
}

func (n *Notifier) body(job store.Job, event string, cert *acme.Cert) string {
	var b strings.Builder
	fmt.Fprintf(&b, "domain: %s\n", job.Domain)
	if cert != nil {
		fmt.Fprintf(&b, "key type: %s\n", cert.KeyLength)
		if !cert.NotAfter.IsZero() {
			fmt.Fprintf(&b, "expires: %s (%d days)\n", cert.NotAfter.Local().Format("2006-01-02 15:04"), cert.DaysLeft(time.Now()))
		}
		if !cert.RenewAt.IsZero() && event == EventSkipped {
			fmt.Fprintf(&b, "next renewal: %s\n", cert.RenewAt.Local().Format("2006-01-02 15:04"))
		}
	}
	fmt.Fprintf(&b, "trigger: %s", job.Trigger)
	if job.Actor != "" {
		fmt.Fprintf(&b, " (%s)", job.Actor)
	}
	b.WriteString("\n")
	if job.Summary != "" {
		fmt.Fprintf(&b, "summary: %s\n", job.Summary)
	}
	fmt.Fprintf(&b, "job: %d", job.ID)
	return b.String()
}

func (n *Notifier) record(ctx context.Context, job store.Job, event, status, detail string) {
	err := n.store.AddNotification(ctx, store.Notification{
		JobID: job.ID, Domain: job.Domain, Event: event,
		Provider: "ntfy", Status: status, Detail: detail,
	})
	if err != nil {
		n.logger.Error("record notification", "err", err)
	}
}

// SendTest delivers a test message and records it.
func (n *Notifier) SendTest(ctx context.Context) error {
	sender, _, err := n.Ntfy(ctx)
	if err != nil {
		return err
	}
	msg := notify.Message{
		Title: "acme-webui: test notification",
		Body:  "If you can read this, the certificate rotation push works.\nsent: " + time.Now().Format(time.RFC3339) + "\n",
		Tags:  []string{"test_tube"},
	}
	jobID := int64(0)
	sendErr := sender.Send(ctx, msg)
	status := "sent"
	detail := ""
	if sendErr != nil {
		status = "failed"
		detail = sendErr.Error()
	}
	_ = n.store.AddNotification(ctx, store.Notification{
		JobID: jobID, Domain: "-", Event: EventTest, Provider: "ntfy", Status: status, Detail: detail,
	})
	return sendErr
}
