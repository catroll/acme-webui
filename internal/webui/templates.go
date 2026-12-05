package webui

import (
	"fmt"
	"html/template"
	"io/fs"
	"strings"
	"time"

	"acme-webui/internal/acme"
	"acme-webui/internal/history"
)

var pageNames = []string{
	"dashboard", "certs", "cert_detail", "jobs", "job_detail",
	"dns", "dns_test", "notify", "logs", "settings", "error",
}

func (s *Server) parseTemplates(root fs.FS) error {
	funcs := template.FuncMap{
		"at":        formatAny,
		"date":      func(t time.Time) string { return t.Local().Format("2006-01-02") },
		"ago":       ago,
		"daysLeft":  func(t time.Time) int { return int(time.Until(t).Hours() / 24) },
		"humanSize": acme.HumanSize,
		"shortHash": func(v string) string {
			if len(v) > 12 {
				return v[:12]
			}
			return v
		},
		"truncate":       truncate,
		"expiryClass":    expiryClass,
		"expiryLabel":    expiryLabel,
		"jobStatusClass": jobStatusClass,
		"jobKindLabel":   jobKindLabel,
		"notifyClass":    notifyClass,
		"join":           strings.Join,
		"dict": func(values ...any) map[string]any {
			out := make(map[string]any, len(values)/2)
			for i := 0; i+1 < len(values); i += 2 {
				key, ok := values[i].(string)
				if !ok {
					continue
				}
				out[key] = values[i+1]
			}
			return out
		},
		"nonEmpty": func(v string) bool { return strings.TrimSpace(v) != "" },
		"percent": func(part, total int) int {
			if total == 0 {
				return 0
			}
			return part * 100 / total
		},
	}

	base := template.New("layout").Funcs(funcs)
	layout, err := base.ParseFS(root, "templates/layout.html", "templates/partials.html")
	if err != nil {
		return fmt.Errorf("parse layout: %w", err)
	}

	s.templates = make(map[string]*template.Template, len(pageNames))
	for _, page := range pageNames {
		tpl, err := layout.Clone()
		if err != nil {
			return err
		}
		parsed, err := tpl.ParseFS(root, "templates/pages/"+page+".html")
		if err != nil {
			return fmt.Errorf("parse page %s: %w", page, err)
		}
		s.templates[page] = parsed
	}
	return nil
}

// formatAny formats a time or a *time.Time, so templates can pass the nullable
// timestamps of a job.
func formatAny(v any) string {
	switch t := v.(type) {
	case time.Time:
		return formatAt(t)
	case *time.Time:
		if t == nil {
			return "-"
		}
		return formatAt(*t)
	}
	return "-"
}

func formatAt(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

func truncate(v string, n int) string {
	v = strings.TrimSpace(v)
	if len(v) <= n {
		return v
	}
	return v[:n] + "..."
}

func expiryClass(t time.Time) string {
	if t.IsZero() {
		return "secondary"
	}
	days := int(time.Until(t).Hours() / 24)
	switch {
	case days < 0:
		return "danger"
	case days <= 7:
		return "danger"
	case days <= 21:
		return "warning"
	default:
		return "success"
	}
}

func expiryLabel(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	days := int(time.Until(t).Hours() / 24)
	switch {
	case days < 0:
		return fmt.Sprintf("expired %d days ago", -days)
	case days == 0:
		return "expires today"
	case days == 1:
		return "1 day left"
	default:
		return fmt.Sprintf("%d days left", days)
	}
}

func jobStatusClass(status string) string {
	switch status {
	case history.StatusSuccess:
		return "success"
	case history.StatusFailed:
		return "danger"
	case history.StatusSkipped:
		return "secondary"
	case history.StatusRunning:
		return "info"
	case history.StatusQueued:
		return "warning"
	}
	return "secondary"
}

func jobKindLabel(kind string) string {
	switch kind {
	case "renew-cert":
		return "renew"
	case "renew-all":
		return "renew all"
	case "issue":
		return "issue"
	case "remove":
		return "remove"
	case "dns-test":
		return "dns test"
	}
	return kind
}

func notifyClass(status string) string {
	switch status {
	case "sent":
		return "success"
	case "failed":
		return "danger"
	case "disabled":
		return "secondary"
	}
	return "secondary"
}
