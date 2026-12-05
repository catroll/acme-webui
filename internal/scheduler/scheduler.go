// Package scheduler runs the optional in-app renewal loop.
//
// The host crontab is never modified: the panel either schedules renewals
// itself (schedule.enabled) or reports the crontab entry it found. Running both
// is harmless for acme.sh (the second run sees "not due" and exits 2), but the
// UI says which one is authoritative so the behaviour is not a surprise.
package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/robfig/cron/v3"

	"acme-webui/internal/acme"
	"acme-webui/internal/config"
	"acme-webui/internal/jobs"
	"acme-webui/internal/settings"
)

// Scheduler wakes up periodically and starts a renewal run when due.
type Scheduler struct {
	settings *settings.Service
	runner   *jobs.Runner
	client   *acme.Client
	cfg      *config.Config
	logger   *slog.Logger

	parser cron.Parser

	mu      sync.Mutex
	enabled bool
	spec    string
	loc     *time.Location
	next    time.Time
	last    time.Time
	lastErr string

	stop chan struct{}
	wg   sync.WaitGroup
	once sync.Once
}

// New returns a scheduler.
func New(cfg *config.Config, set *settings.Service, runner *jobs.Runner, client *acme.Client, logger *slog.Logger) *Scheduler {
	return &Scheduler{
		settings: set, runner: runner, client: client, cfg: cfg, logger: logger,
		parser: cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor),
		loc:    time.Local,
		stop:   make(chan struct{}),
	}
}

// Start begins the ticker.
func (s *Scheduler) Start() {
	s.once.Do(func() {
		s.reload(context.Background())
		s.wg.Add(1)
		go s.loop()
	})
}

// Stop ends the ticker.
func (s *Scheduler) Stop() {
	close(s.stop)
	s.wg.Wait()
}

func (s *Scheduler) loop() {
	defer s.wg.Done()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	lastRotate := time.Now().Format("2006-01-02")
	for {
		select {
		case <-s.stop:
			return
		case now := <-ticker.C:
			s.reload(context.Background())
			if s.cfg.ACME.RotateLogEnabled() && now.Format("2006-01-02") != lastRotate {
				lastRotate = now.Format("2006-01-02")
				if rotated, err := acme.RotateLog(s.cfg.ACME.LogFile, s.cfg.ACME.MaxLogSize()); err != nil {
					s.logger.Warn("log rotation failed", "err", err)
				} else if rotated {
					s.logger.Info("acme.sh log rotated", "path", s.cfg.ACME.LogFile)
				}
			}
		}
	}
}

// reload re-reads the effective settings and recomputes the next run when the
// schedule changed.
func (s *Scheduler) reload(ctx context.Context) {
	eff, err := s.settings.Get(ctx)
	if err != nil {
		s.logger.Warn("scheduler: cannot read settings", "err", err)
		return
	}
	loc, err := time.LoadLocation(eff.ScheduleTimezone)
	if err != nil || loc == nil {
		loc = time.Local
	}

	s.mu.Lock()
	changed := eff.ScheduleEnabled != s.enabled || eff.ScheduleCron != s.spec || loc.String() != s.loc.String()
	wasEnabled := s.enabled
	s.enabled = eff.ScheduleEnabled
	s.spec = eff.ScheduleCron
	s.loc = loc
	s.mu.Unlock()

	if changed {
		if err := s.recompute(time.Now()); err != nil {
			s.setErr(err.Error())
			s.logger.Warn("scheduler: invalid cron", "spec", eff.ScheduleCron, "err", err)
			return
		}
		s.setErr("")
		s.logger.Info("scheduler configured", "enabled", eff.ScheduleEnabled, "cron", eff.ScheduleCron,
			"timezone", loc.String(), "next", s.Next().Format(time.RFC3339))
		if !wasEnabled && eff.ScheduleEnabled {
			s.logger.Info("in-app scheduler enabled; the host crontab entry should be removed to avoid duplicate runs")
		}
	}

	// Fire when due.
	if eff.ScheduleEnabled {
		next := s.Next()
		if !next.IsZero() && !time.Now().Before(next) {
			s.fire(ctx)
		}
	}
}

func (s *Scheduler) fire(ctx context.Context) {
	spec := s.spec
	if err := s.recompute(time.Now().Add(time.Second)); err != nil {
		s.setErr(err.Error())
		return
	}
	jobsCreated, err := s.runner.SubmitRenewAll(ctx, jobs.TriggerSchedule, "scheduler", false)
	if err != nil {
		s.setErr("submit: " + err.Error())
		s.logger.Error("scheduled renewal failed to start", "err", err)
		return
	}
	s.mu.Lock()
	s.last = time.Now()
	s.mu.Unlock()
	_ = s.settings.SetLastScheduledRun(ctx, time.Now().UTC().Format(time.RFC3339))
	s.logger.Info("scheduled renewal started", "cron", spec, "jobs", len(jobsCreated))
}

func (s *Scheduler) recompute(from time.Time) error {
	spec := strings.TrimSpace(s.spec)
	if spec == "" {
		return errors.New("empty cron expression")
	}
	sched, err := s.parser.Parse(spec)
	if err != nil {
		return fmt.Errorf("parse cron %q: %w", spec, err)
	}
	s.mu.Lock()
	s.next = sched.Next(from.In(s.loc))
	s.mu.Unlock()
	return nil
}

func (s *Scheduler) setErr(msg string) {
	s.mu.Lock()
	s.lastErr = msg
	s.mu.Unlock()
}

// Next returns the next scheduled run, zero when disabled.
func (s *Scheduler) Next() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled {
		return time.Time{}
	}
	return s.next
}

// Status is a snapshot for the UI.
type Status struct {
	Enabled  bool
	Spec     string
	Timezone string
	Next     time.Time
	Last     time.Time
	Error    string
}

// Status returns the scheduler state.
func (s *Scheduler) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Status{Enabled: s.enabled, Spec: s.spec, Timezone: s.loc.String(), Next: s.next, Last: s.last, Error: s.lastErr}
}

// --- host crontab ---------------------------------------------------------

// HostCronEntry is one crontab line that runs acme.sh --cron.
type HostCronEntry struct {
	Line string
	Spec string
	Next time.Time
	Err  string
}

// HostCronEntries reads the calling user's crontab and returns the acme.sh
// renewal entries. A missing crontab is not an error (no entries).
func HostCronEntries(now time.Time, loc *time.Location) []HostCronEntry {
	out, err := exec.Command("crontab", "-l").Output()
	if err != nil {
		return nil
	}
	parser := cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)
	var entries []HostCronEntry
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.Contains(trimmed, "acme.sh") || !strings.Contains(trimmed, "--cron") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 6 {
			continue
		}
		spec := strings.Join(fields[:5], " ")
		entry := HostCronEntry{Line: trimmed, Spec: spec}
		sched, err := parser.Parse(spec)
		if err != nil {
			entry.Err = err.Error()
		} else {
			entry.Next = sched.Next(now.In(loc))
		}
		entries = append(entries, entry)
	}
	return entries
}
