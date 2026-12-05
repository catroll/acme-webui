// Package jobs runs acme.sh operations in the background and records what
// happened. A single worker serializes invocations: acme.sh is not designed to
// run twice at once, and two renewals of the same domain would race on the
// certificate directory.
package jobs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"acme-webui/internal/acme"
	"acme-webui/internal/secrets"
	"acme-webui/internal/settings"
	"acme-webui/internal/store"
)

// Kind values.
const (
	KindRenewCert = "renew-cert"
	KindRenewAll  = "renew-all"
	KindIssue     = "issue"
	KindRemove    = "remove"
)

// Trigger values.
const (
	TriggerManual   = "manual"
	TriggerSchedule = "schedule"
)

// Request is what the web layer asks for.
type Request struct {
	Kind    string
	Trigger string
	Actor   string
	Domain  string
	ECC     bool
	Force   bool
	Issue   *acme.IssueRequest
}

type task struct {
	job   store.Job
	issue *acme.IssueRequest
}

// Runner owns the queue and the worker.
type Runner struct {
	store    *store.Store
	client   *acme.Client
	secrets  *secrets.Store
	settings *settings.Service
	notifier *Notifier
	logDir   string
	logger   *slog.Logger

	queue chan task
	wg    sync.WaitGroup
	once  sync.Once
	stop  chan struct{}
}

// NewRunner builds a runner. logDir receives one file per job.
func NewRunner(st *store.Store, client *acme.Client, sec *secrets.Store, set *settings.Service, notifier *Notifier, logDir string, logger *slog.Logger) (*Runner, error) {
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		return nil, err
	}
	return &Runner{
		store:    st,
		client:   client,
		secrets:  sec,
		settings: set,
		notifier: notifier,
		logDir:   logDir,
		logger:   logger,
		queue:    make(chan task, 64),
		stop:     make(chan struct{}),
	}, nil
}

// Start launches the worker.
func (r *Runner) Start() {
	r.once.Do(func() {
		r.wg.Add(1)
		go r.loop()
	})
}

// Stop asks the worker to finish the current job and exit. Queued jobs stay
// queued and are marked failed on the next start.
func (r *Runner) Stop() {
	close(r.stop)
	r.wg.Wait()
}

func (r *Runner) loop() {
	defer r.wg.Done()
	for {
		select {
		case <-r.stop:
			return
		case t := <-r.queue:
			r.execute(t)
		}
	}
}

// Submit enqueues one job and returns it.
func (r *Runner) Submit(ctx context.Context, req Request) (store.Job, error) {
	kind := req.Kind
	if kind == "" {
		kind = KindRenewCert
	}
	if (kind == KindRenewCert || kind == KindRemove) && req.Domain == "" {
		return store.Job{}, errors.New(kind + " needs a domain")
	}
	if kind == KindIssue && (req.Issue == nil || req.Issue.Domain == "") {
		return store.Job{}, errors.New("issue needs a request")
	}
	domain := req.Domain
	if kind == KindIssue {
		domain = req.Issue.Domain
	}
	trigger := req.Trigger
	if trigger == "" {
		trigger = TriggerManual
	}
	job, err := r.store.CreateJob(ctx, store.Job{
		Kind: kind, Trigger: trigger, Actor: req.Actor, Domain: domain,
		ECC: req.ECC, Force: req.Force,
	})
	if err != nil {
		return job, err
	}
	select {
	case r.queue <- task{job: job, issue: req.Issue}:
	default:
		_ = r.store.FinishJob(context.Background(), job.ID, store.StatusFailed, -1, "queue is full")
		return job, errors.New("job queue is full, retry later")
	}
	r.logger.Info("job queued", "job", job.ID, "kind", kind, "domain", domain, "trigger", trigger, "actor", req.Actor)
	return job, nil
}

// SubmitRenewAll enqueues one renewal job per certificate and returns the
// created jobs. acme.sh decides per certificate whether it is due; a not-yet-
// due certificate ends as "skipped" instead of being forced.
func (r *Runner) SubmitRenewAll(ctx context.Context, trigger, actor string, force bool) ([]store.Job, error) {
	certs, err := r.client.List(ctx)
	if err != nil {
		return nil, err
	}
	jobs := make([]store.Job, 0, len(certs))
	for _, cert := range certs {
		job, err := r.Submit(ctx, Request{
			Kind: KindRenewCert, Trigger: trigger, Actor: actor,
			Domain: cert.Domain, ECC: cert.ECC, Force: force,
		})
		if err != nil {
			return jobs, err
		}
		jobs = append(jobs, job)
	}
	return jobs, nil
}

func (r *Runner) execute(t task) {
	ctx := context.Background()
	job := t.job
	logPath := filepath.Join(r.logDir, fmt.Sprintf("job-%06d.log", job.ID))

	header := fmt.Sprintf("# acme-webui job %d\n# kind: %s\ntrigger: %s\nactor: %s\ndomain: %s\necc: %t\nforce: %t\nstarted: %s\n\n",
		job.ID, job.Kind, job.Trigger, job.Actor, job.Domain, job.ECC, job.Force, time.Now().Format(time.RFC3339))

	if err := r.store.StartJob(ctx, job.ID, logPath); err != nil {
		r.logger.Error("cannot start job", "job", job.ID, "err", err)
		return
	}

	var result acme.Result
	switch job.Kind {
	case KindIssue:
		req := *t.issue
		req.Env = append(req.Env, r.secrets.Env(req.DNSHook)...)
		result = r.client.Issue(ctx, req)
	case KindRenewCert:
		env := r.secrets.Env("dns_" + r.hookFromConf(ctx, job.Domain, job.ECC))
		if len(env) == 0 {
			env = nil
		}
		result = r.client.Renew(ctx, job.Domain, job.ECC, job.Force, env)
	case KindRemove:
		result = r.client.Remove(ctx, job.Domain, job.ECC)
	default:
		result = acme.Result{Err: fmt.Errorf("unknown job kind %q", job.Kind), ExitCode: -1}
	}

	redacted := secrets.Redact(result.Output, r.secretValues())
	body := header + "$ acme.sh " + strings.Join(result.Args, " ") + "\n\n" + redacted + "\n"
	if result.Err != nil {
		body += "\nerror: " + result.Err.Error() + "\n"
	}
	body += fmt.Sprintf("\nexit: %d\nduration: %s\n", result.ExitCode, result.Duration.Round(time.Millisecond))
	if err := os.WriteFile(logPath, []byte(body), 0o600); err != nil {
		r.logger.Error("cannot write job log", "job", job.ID, "err", err)
	}

	status := store.StatusSuccess
	switch {
	case result.Err != nil || result.ExitCode < 0:
		status = store.StatusFailed
	case result.ExitCode == 0:
		status = store.StatusSuccess
	case result.Skipped:
		status = store.StatusSkipped
	default:
		status = store.StatusFailed
	}

	summary, cert := r.summarize(ctx, job, status, result)
	if err := r.store.FinishJob(ctx, job.ID, status, result.ExitCode, summary); err != nil {
		r.logger.Error("cannot finish job", "job", job.ID, "err", err)
	}

	job.Status = status
	job.ExitCode = result.ExitCode
	job.Summary = summary
	if r.notifier != nil {
		r.notifier.JobFinished(ctx, job, cert)
	}
	r.logger.Info("job finished", "job", job.ID, "kind", job.Kind, "domain", job.Domain,
		"status", status, "exit", result.ExitCode, "duration_ms", result.Duration.Milliseconds())
}

// hookFromConf returns the DNS hook a certificate was issued with, so the
// credentials stored in the panel are applied on renewal too. acme.sh also
// keeps them in account.conf; passing them again is harmless and keeps the
// panel's copy authoritative.
func (r *Runner) hookFromConf(ctx context.Context, domain string, ecc bool) string {
	conf, err := r.client.Conf(domain, ecc)
	if err != nil {
		return ""
	}
	return strings.TrimPrefix(conf["Le_Webroot"], "dns_")
}

func (r *Runner) secretValues() []string {
	var out []string
	providers, err := r.store.ListProviders(context.Background())
	if err == nil {
		for _, p := range providers {
			out = append(out, r.secrets.Values(p.Hook)...)
		}
	}
	out = append(out, r.secrets.Values(settings.NtfySecretName)...)
	return out
}

func (r *Runner) summarize(ctx context.Context, job store.Job, status string, result acme.Result) (string, *acme.Cert) {
	var cert *acme.Cert
	if job.Domain != "" {
		if c, err := r.client.Find(ctx, job.Domain, job.ECC); err == nil {
			cert = &c
		}
	}
	if job.Kind == KindRemove {
		if status == store.StatusSuccess {
			return "removed from acme.sh (files kept on disk)", nil
		}
		return "remove failed", nil
	}
	switch {
	case status == store.StatusSkipped:
		if cert != nil && !cert.RenewAt.IsZero() {
			return "not due; next renewal " + cert.RenewAt.Local().Format("2006-01-02 15:04") + " (" + strconv.Itoa(cert.DaysLeft(time.Now())) + " days of validity left)", cert
		}
		return "not due for renewal", cert
	case status == store.StatusSuccess && cert != nil && !cert.NotAfter.IsZero():
		return "valid until " + cert.NotAfter.Local().Format("2006-01-02") + " (" + strconv.Itoa(cert.DaysLeft(time.Now())) + " days)", cert
	case status == store.StatusSuccess:
		return "completed", cert
	}
	// Failure: surface the last meaningful output line.
	lines := strings.Split(strings.TrimSpace(result.Output), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "[") && strings.Contains(line, "] ") && len(line) < 60 {
			continue
		}
		if len(line) > 300 {
			line = line[:300]
		}
		return "failed: " + line, cert
	}
	if result.Err != nil {
		return "failed: " + result.Err.Error(), cert
	}
	return "failed (exit " + strconv.Itoa(result.ExitCode) + ")", cert
}
