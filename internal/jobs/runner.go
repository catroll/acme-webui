// Package jobs runs acme.sh operations in the background and records what
// happened. A single worker serializes invocations: acme.sh is not designed to
// run twice at once, and two renewals of the same domain would race on the
// certificate directory.
package jobs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"acme-webui/internal/acme"
	"acme-webui/internal/config"
	"acme-webui/internal/history"
)

// Kind values.
const (
	KindRenewCert = "renew-cert"
	KindRenewAll  = "renew-all"
	KindIssue     = "issue"
	KindRemove    = "remove"
	KindDNSTest   = "dns-test"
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
	Hook    string
	ECC     bool
	Force   bool
	Issue   *acme.IssueRequest
}

type task struct {
	job   history.Job
	hook  string
	issue *acme.IssueRequest
}

// Runner owns the queue and the worker.
type Runner struct {
	hist     *history.Store
	client   *acme.Client
	cfg      *config.Manager
	notifier *Notifier
	dir      string
	logger   *slog.Logger

	queue chan task
	wg    sync.WaitGroup
	once  sync.Once
	stop  chan struct{}
}

// NewRunner builds a runner. Job logs go to <history>/logs.
func NewRunner(hist *history.Store, client *acme.Client, cfg *config.Manager, notifier *Notifier, logger *slog.Logger) (*Runner, error) {
	if err := os.MkdirAll(hist.LogDir(), 0o700); err != nil {
		return nil, err
	}
	return &Runner{
		hist: hist, client: client, cfg: cfg, notifier: notifier,
		dir: hist.Dir(), logger: logger,
		queue: make(chan task, 64), stop: make(chan struct{}),
	}, nil
}

// Start launches the worker.
func (r *Runner) Start() {
	r.once.Do(func() {
		r.wg.Add(1)
		go r.loop()
	})
}

// Stop asks the worker to finish the current job and exit.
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
func (r *Runner) Submit(ctx context.Context, req Request) (history.Job, error) {
	kind := req.Kind
	if kind == "" {
		kind = KindRenewCert
	}
	if (kind == KindRenewCert || kind == KindRemove) && req.Domain == "" {
		return history.Job{}, errors.New(kind + " needs a domain")
	}
	if kind == KindIssue && (req.Issue == nil || req.Issue.Domain == "") {
		return history.Job{}, errors.New("issue needs a request")
	}
	if kind == KindDNSTest && (req.Domain == "" || req.Hook == "") {
		return history.Job{}, errors.New("dns-test needs a domain and a hook")
	}
	domain := req.Domain
	if kind == KindIssue {
		domain = req.Issue.Domain
	}
	trigger := req.Trigger
	if trigger == "" {
		trigger = TriggerManual
	}
	job, err := r.hist.Create(history.Job{
		Kind: kind, Trigger: trigger, Actor: req.Actor, Domain: domain,
		Hook: req.Hook, ECC: req.ECC, Force: req.Force,
	})
	if err != nil {
		return job, err
	}
	select {
	case r.queue <- task{job: job, hook: req.Hook, issue: req.Issue}:
	default:
		_, _ = r.hist.Finish(job.ID, history.StatusFailed, -1, "queue is full")
		return job, errors.New("job queue is full, retry later")
	}
	r.logger.Info("job queued", "job", job.ID, "kind", kind, "domain", domain, "trigger", trigger, "actor", req.Actor)
	return job, nil
}

// SubmitRenewAll enqueues one renewal job per certificate and returns them.
func (r *Runner) SubmitRenewAll(ctx context.Context, trigger, actor string, force bool) ([]history.Job, error) {
	certs, err := r.client.List(ctx)
	if err != nil {
		return nil, err
	}
	jobs := make([]history.Job, 0, len(certs))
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
	logPath := r.hist.LogPath(job.ID)

	header := fmt.Sprintf("# acme-webui job %d\n# kind: %s\ntrigger: %s\nactor: %s\ndomain: %s\necc: %t\nforce: %t\nstarted: %s\n\n",
		job.ID, job.Kind, job.Trigger, job.Actor, job.Domain, job.ECC, job.Force, time.Now().Format(time.RFC3339))

	if _, err := r.hist.Start(job.ID, logPath); err != nil {
		r.logger.Error("cannot start job", "job", job.ID, "err", err)
		return
	}

	var result acme.Result
	switch job.Kind {
	case KindIssue:
		req := *t.issue
		if provider, ok := r.cfg.Current().DNSProviderByHook(req.DNSHook); ok {
			req.Env = append(req.Env, provider.CredentialEnv()...)
		}
		result = r.client.Issue(ctx, req)
	case KindRenewCert:
		env := r.providerEnv(job.Domain, job.ECC)
		if len(env) == 0 {
			env = nil
		}
		result = r.client.Renew(ctx, job.Domain, job.ECC, job.Force, env)
	case KindRemove:
		result = r.client.Remove(ctx, job.Domain, job.ECC)
	case KindDNSTest:
		provider, ok := r.cfg.Current().DNSProviderByHook(t.hook)
		if !ok {
			result = acme.Result{Err: fmt.Errorf("provider %s is not configured", t.hook), ExitCode: -1}
			break
		}
		result = r.client.TestDNSHook(ctx, t.hook, job.Domain, newTXTValue(), provider.CredentialEnv(), 120*time.Second)
	default:
		result = acme.Result{Err: fmt.Errorf("unknown job kind %q", job.Kind), ExitCode: -1}
	}

	redacted := redactSecrets(result.Output, r.secretValues())
	body := header + "$ acme.sh " + strings.Join(result.Args, " ") + "\n\n" + redacted + "\n"
	if result.Err != nil {
		body += "\nerror: " + result.Err.Error() + "\n"
	}
	body += fmt.Sprintf("\nexit: %d\nduration: %s\n", result.ExitCode, result.Duration.Round(time.Millisecond))
	if err := os.WriteFile(logPath, []byte(body), 0o600); err != nil {
		r.logger.Error("cannot write job log", "job", job.ID, "err", err)
	}

	status := history.StatusSuccess
	switch {
	case result.Err != nil || result.ExitCode < 0:
		status = history.StatusFailed
	case result.ExitCode == 0:
		status = history.StatusSuccess
	case result.Skipped:
		status = history.StatusSkipped
	default:
		status = history.StatusFailed
	}

	summary, cert := r.summarize(ctx, job, status, result)
	finished, err := r.hist.Finish(job.ID, status, result.ExitCode, summary)
	if err != nil {
		r.logger.Error("cannot finish job", "job", job.ID, "err", err)
	}

	if r.notifier != nil {
		r.notifier.JobFinished(ctx, finished, cert)
	}
	r.logger.Info("job finished", "job", job.ID, "kind", job.Kind, "domain", job.Domain,
		"status", status, "exit", result.ExitCode, "duration_ms", result.Duration.Milliseconds())
}

// providerEnv returns the credentials of the DNS hook a certificate was issued
// with, so the panel's copy is applied on renewal as well.
func (r *Runner) providerEnv(domain string, ecc bool) []string {
	conf, err := r.client.Conf(domain, ecc)
	if err != nil {
		return nil
	}
	hook := strings.TrimPrefix(conf["Le_Webroot"], "dns_")
	provider, ok := r.cfg.Current().DNSProviderByHook("dns_" + hook)
	if !ok {
		return nil
	}
	return provider.CredentialEnv()
}

func (r *Runner) secretValues() []string {
	var out []string
	current := r.cfg.Current()
	for _, p := range current.DNSProviders {
		for _, v := range p.Credentials {
			if len(v) >= 4 {
				out = append(out, v)
			}
		}
	}
	if len(current.Notify.Ntfy.Token) >= 4 {
		out = append(out, current.Notify.Ntfy.Token)
	}
	return out
}

// newTXTValue is the TXT value the DNS test writes: random, so a leftover
// record is obviously a test artifact and cannot collide with a challenge.
func newTXTValue() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "acme-webui-dns-test"
	}
	return "acme-webui-" + hex.EncodeToString(buf)
}

func redactSecrets(s string, values []string) string {
	for _, v := range values {
		if len(v) >= 4 {
			s = strings.ReplaceAll(s, v, "***")
		}
	}
	return s
}

func (r *Runner) summarize(ctx context.Context, job history.Job, status string, result acme.Result) (string, *acme.Cert) {
	var cert *acme.Cert
	if job.Domain != "" {
		if c, err := r.client.Find(ctx, job.Domain, job.ECC); err == nil {
			cert = &c
		}
	}
	if job.Kind == KindRemove {
		if status == history.StatusSuccess {
			return "removed from acme.sh (files kept on disk)", nil
		}
		return "remove failed", nil
	}
	if job.Kind == KindDNSTest && status == history.StatusSuccess {
		return "credentials work: TXT record for " + job.Domain + " written, resolved and removed", nil
	}
	switch {
	case status == history.StatusSkipped:
		if cert != nil && !cert.RenewAt.IsZero() {
			return "not due; next renewal " + cert.RenewAt.Local().Format("2006-01-02 15:04") + " (" + strconv.Itoa(cert.DaysLeft(time.Now())) + " days of validity left)", cert
		}
		return "not due for renewal", cert
	case status == history.StatusSuccess && cert != nil && !cert.NotAfter.IsZero():
		return "valid until " + cert.NotAfter.Local().Format("2006-01-02") + " (" + strconv.Itoa(cert.DaysLeft(time.Now())) + " days)", cert
	case status == history.StatusSuccess:
		return "completed", cert
	}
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
