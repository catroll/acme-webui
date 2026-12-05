package webui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"acme-webui/internal/acme"
	"acme-webui/internal/history"
	"acme-webui/internal/jobs"
	"acme-webui/internal/scheduler"
)

type healthItem struct {
	Name  string
	OK    bool
	Value string
}

type dashboardView struct {
	basePage
	Certs          []acme.Cert
	Expiring       []acme.Cert
	Expired        int
	DueSoon        int
	NextRun        time.Time
	NextRunSource  string
	HostCron       []scheduler.HostCronEntry
	RecentJobs     []history.Job
	Notifications  []history.Notification
	AcmeVersion    string
	LogSize        int64
	LogMod         time.Time
	Health         []healthItem
	NotifyEnabled  bool
	NtfyTopic      string
	IdentityHeader string
	ConfigPath     string
	StateDir       string
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	current := s.cfg.Current()
	view := dashboardView{basePage: s.base(r, "Overview", "dashboard"),
		ConfigPath: s.cfg.Path(), StateDir: current.StateDir}

	certs, err := s.client.List(ctx)
	if err != nil {
		s.renderError(w, r, http.StatusBadGateway, "cannot read the acme.sh certificate list: "+err.Error())
		return
	}
	now := time.Now()
	view.Certs = certs
	for _, c := range certs {
		switch {
		case c.Expired(now):
			view.Expired++
		case c.ExpiringSoon(now, 21):
			view.Expiring = append(view.Expiring, c)
			view.DueSoon++
		}
	}

	view.RecentJobs, _ = s.hist.Recent(8)
	view.Notifications, _ = s.hist.Notifications(5)
	view.AcmeVersion = s.client.Version(ctx)
	view.HostCron = s.hostCronFn(now, time.Local)
	view.IdentityHeader = current.Auth.IdentityHeader

	if st, err := os.Stat(current.ACME.LogFile); err == nil {
		view.LogSize, view.LogMod = st.Size(), st.ModTime()
	}

	if next := s.sched.Next(); !next.IsZero() {
		view.NextRun, view.NextRunSource = next, "in-app scheduler"
	} else {
		for _, entry := range view.HostCron {
			if entry.Err == "" && (view.NextRun.IsZero() || entry.Next.Before(view.NextRun)) {
				view.NextRun, view.NextRunSource = entry.Next, "host crontab"
			}
		}
	}

	view.NotifyEnabled = current.Notify.NotifyEnabled()
	view.NtfyTopic = current.Notify.Ntfy.Topic

	stateOK := false
	if info, err := os.Stat(current.StateDir); err == nil && info.IsDir() {
		stateOK = true
	}
	view.Health = []healthItem{
		{Name: "acme.sh", OK: fileExists(current.ACME.CommandPath()), Value: view.AcmeVersion},
		{Name: "acme home", OK: dirExists(current.ACME.Home), Value: current.ACME.Home},
		{Name: "acme log", OK: view.LogSize > 0, Value: acme.HumanSize(view.LogSize)},
		{Name: "state dir", OK: stateOK, Value: current.StateDir},
		{Name: "config", OK: fileExists(s.cfg.Path()), Value: s.cfg.Path()},
		{Name: "proxy identity", OK: view.IdentityHeader != "" || !current.Auth.RequireIdentity(),
			Value: identityHealth(view.IdentityHeader)},
		{Name: "push", OK: view.NotifyEnabled, Value: notifyHealth(view.NotifyEnabled, view.NtfyTopic)},
		{Name: "scheduler", OK: true, Value: scheduleHealth(view.Schedule)},
	}
	s.render(w, r, "dashboard", http.StatusOK, view)
}

func identityHealth(header string) string {
	if header == "" {
		return "not configured"
	}
	return header
}

func notifyHealth(enabled bool, topic string) string {
	if !enabled {
		return "disabled"
	}
	return "ntfy/" + topic
}

func scheduleHealth(st scheduler.Status) string {
	if st.Enabled {
		return "in-app " + st.Spec
	}
	return "host crontab"
}

// --- certificates ----------------------------------------------------------

type issueForm struct {
	Domain    string
	AltNames  string
	KeyLength string
	Server    string
	Hook      string
}

type certsView struct {
	basePage
	Certs        []acme.Cert
	Hooks        []acme.DNSHook
	Configured   map[string]bool
	AccountCreds map[string]bool
	DefaultKey   string
	DefaultCA    string
	Form         issueForm
}

func (s *Server) certsPage(w http.ResponseWriter, r *http.Request) {
	current := s.cfg.Current()
	s.renderCerts(w, r, http.StatusOK, issueForm{
		KeyLength: current.ACME.DefaultKeyLength,
		Server:    current.ACME.DefaultCA,
	}, "")
}

func (s *Server) renderCerts(w http.ResponseWriter, r *http.Request, status int, form issueForm, message string) {
	ctx := r.Context()
	current := s.cfg.Current()
	view := certsView{basePage: s.base(r, "Certificates", "certs"), Form: form,
		DefaultKey: current.ACME.DefaultKeyLength, DefaultCA: current.ACME.DefaultCA}

	certs, err := s.client.List(ctx)
	if err != nil {
		s.renderError(w, r, http.StatusBadGateway, "cannot read the acme.sh certificate list: "+err.Error())
		return
	}
	view.Certs = certs
	view.Hooks, _ = s.client.DNSHooks()
	view.AccountCreds = s.client.AccountConfCredentials()
	view.Configured = map[string]bool{}
	for _, p := range current.DNSProviders {
		view.Configured[p.Hook] = true
	}
	if message != "" {
		view.FlashKind, view.FlashMsg = "danger", message
	}
	s.render(w, r, "certs", status, view)
}

func (s *Server) certsIssue(w http.ResponseWriter, r *http.Request) {
	form := issueForm{
		Domain:    strings.TrimSpace(r.FormValue("domain")),
		AltNames:  strings.TrimSpace(r.FormValue("alt_names")),
		KeyLength: strings.TrimSpace(r.FormValue("key_length")),
		Server:    strings.TrimSpace(r.FormValue("server")),
		Hook:      strings.TrimSpace(r.FormValue("dns_hook")),
	}
	fail := func(msg string) { s.renderCerts(w, r, http.StatusBadRequest, form, msg) }
	current := s.cfg.Current()

	domain, err := normalizeDomain(form.Domain)
	if err != nil {
		fail(err.Error())
		return
	}
	sans, err := parseAltNames(form.AltNames, domain)
	if err != nil {
		fail(err.Error())
		return
	}
	if form.KeyLength == "" {
		form.KeyLength = current.ACME.DefaultKeyLength
	}
	if err := validKeyLength(form.KeyLength); err != nil {
		fail(err.Error())
		return
	}
	if custom := strings.TrimSpace(r.FormValue("server_custom")); custom != "" {
		form.Server = custom
	}
	if form.Server == "" {
		form.Server = current.ACME.DefaultCA
	}
	if err := validServer(form.Server); err != nil {
		fail(err.Error())
		return
	}
	if form.Hook == "" {
		fail("choose a DNS provider: the ACME challenge is solved through the DNS API")
		return
	}
	if !s.client.HasDNSHook(form.Hook) {
		fail("unknown DNS provider " + form.Hook)
		return
	}
	ecc := strings.HasPrefix(form.KeyLength, "ec-")
	if busy, err := s.busyJob(domain, ecc); err != nil {
		fail("cannot check the job queue: " + err.Error())
		return
	} else if busy {
		fail(domain + " already has a queued or running operation; wait for it to finish")
		return
	}

	req := &acme.IssueRequest{
		Domain:    domain,
		AltNames:  sans,
		KeyLength: form.KeyLength,
		Server:    form.Server,
		DNSHook:   form.Hook,
	}
	if provider, ok := current.DNSProviderByHook(form.Hook); ok {
		req.Env = provider.CredentialEnv()
	}
	job, err := s.runner.Submit(r.Context(), jobs.Request{
		Kind: jobs.KindIssue, Trigger: jobs.TriggerManual, Actor: s.identity(r), Domain: domain,
		ECC: ecc, Issue: req,
	})
	if err != nil {
		fail("cannot start the issue job: " + err.Error())
		return
	}
	s.redirect(w, r, fmt.Sprintf("/jobs/%d", job.ID), "info",
		"issuing "+domain+" through "+form.Hook+"; the job log is on the job page")
}

func (s *Server) certDetail(w http.ResponseWriter, r *http.Request) {
	domain, ecc, ok := s.certParams(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	cert, err := s.client.Find(ctx, domain, ecc)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "certificate not found: "+err.Error())
		return
	}
	current := s.cfg.Current()
	view := struct {
		basePage
		Cert        acme.Cert
		Conf        map[string]string
		Files       []acme.FileInfo
		Jobs        []history.Job
		ActiveJob   *history.Job
		NotifyOn    bool
		NotifyTopic string
	}{
		basePage: s.base(r, domain, "certs"),
		Cert:     cert,
	}
	view.Conf, _ = s.client.Conf(domain, ecc)
	view.Files, _ = s.client.Files(cert)
	view.Jobs, _ = s.hist.JobsForDomain(domain, 20)
	if active, err := s.hist.ActiveForDomain(domain, ecc); err == nil {
		view.ActiveJob = &active
	}
	view.NotifyOn, view.NotifyTopic = current.Notify.NotifyEnabled(), current.Notify.Ntfy.Topic
	s.render(w, r, "cert_detail", http.StatusOK, view)
}

func (s *Server) certRenew(w http.ResponseWriter, r *http.Request) {
	domain, ecc, ok := s.certParams(w, r)
	if !ok {
		return
	}
	force := r.FormValue("force") == "on"
	if busy, err := s.busyJob(domain, ecc); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, err.Error())
		return
	} else if busy {
		s.redirect(w, r, "/certs/"+certPath(domain, ecc), "warn", "an operation is already queued for "+domain)
		return
	}
	job, err := s.runner.Submit(r.Context(), jobs.Request{
		Kind: jobs.KindRenewCert, Trigger: jobs.TriggerManual, Actor: s.identity(r),
		Domain: domain, ECC: ecc, Force: force,
	})
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "cannot start renewal: "+err.Error())
		return
	}
	s.redirect(w, r, fmt.Sprintf("/jobs/%d", job.ID), "info", "renewal of "+domain+" queued")
}

func (s *Server) certRemove(w http.ResponseWriter, r *http.Request) {
	domain, ecc, ok := s.certParams(w, r)
	if !ok {
		return
	}
	if r.FormValue("confirm") != domain {
		s.redirect(w, r, "/certs/"+certPath(domain, ecc), "danger",
			"type the domain name to confirm removal")
		return
	}
	if busy, err := s.busyJob(domain, ecc); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, err.Error())
		return
	} else if busy {
		s.redirect(w, r, "/certs/"+certPath(domain, ecc), "warn", "an operation is already queued for "+domain)
		return
	}
	job, err := s.runner.Submit(r.Context(), jobs.Request{
		Kind: jobs.KindRemove, Trigger: jobs.TriggerManual, Actor: s.identity(r),
		Domain: domain, ECC: ecc,
	})
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "cannot start removal: "+err.Error())
		return
	}
	s.redirect(w, r, fmt.Sprintf("/jobs/%d", job.ID), "warn",
		"removed "+domain+" from acme.sh; certificate files stay on disk")
}

func (s *Server) certFile(w http.ResponseWriter, r *http.Request) {
	domain, ecc, ok := s.certParams(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	path, err := s.client.FilePath(domain, ecc, name)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "file not available: "+err.Error())
		return
	}
	f, err := os.Open(path)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, err.Error())
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+domain+`-`+name+`"`)
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Cache-Control", "no-store")
	s.logger.Info("certificate file downloaded", "domain", domain, "file", name, "actor", s.identity(r))
	http.ServeContent(w, r, name, info.ModTime(), f)
}

// --- shared helpers --------------------------------------------------------

func (s *Server) certParams(w http.ResponseWriter, r *http.Request) (string, bool, bool) {
	domain := strings.ToLower(strings.TrimSpace(r.PathValue("domain")))
	key := r.PathValue("key")
	if _, err := normalizeDomain(domain); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "invalid domain in the URL")
		return "", false, false
	}
	switch key {
	case "ecc":
		return domain, true, true
	case "rsa":
		return domain, false, true
	}
	s.renderError(w, r, http.StatusBadRequest, "key type must be ecc or rsa")
	return "", false, false
}

func certPath(domain string, ecc bool) string {
	if ecc {
		return domain + "/ecc"
	}
	return domain + "/rsa"
}

func (s *Server) busyJob(domain string, ecc bool) (bool, error) {
	_, err := s.hist.ActiveForDomain(domain, ecc)
	if errors.Is(err, history.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// logTail reads the last n lines of a job log (bounded, since a log is small).
func jobLogExcerpt(path string, n int) string {
	lines, _, err := acme.TailLog(path, n, "")
	if err != nil {
		return "log not available: " + err.Error()
	}
	return strings.Join(lines, "\n")
}

// jobLogFile is the path of a job log, resolved inside the log directory.
func (s *Server) jobLogFile(job history.Job) (string, error) {
	if job.LogPath == "" {
		return "", errors.New("this job has no log")
	}
	clean := filepath.Clean(job.LogPath)
	base := filepath.Clean(s.hist.LogDir())
	if !strings.HasPrefix(clean, base+string(os.PathSeparator)) {
		return "", errors.New("log path outside the state directory")
	}
	return clean, nil
}

var _ = context.Background
