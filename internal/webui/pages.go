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
	"acme-webui/internal/config"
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
	HookState    map[string]string
	DefaultKey   string
	DefaultCA    string
	Form         issueForm
}

// Where a certificate's DNS hook gets its credentials from. A hook that is
// still recorded on a certificate but has no credentials is what a migration
// leaves behind, and the renewal then fails with the provider's own error.
const (
	hookStatePanel   = "panel"   // a credential set stored on the DNS API page
	hookStateAccount = "account" // acme.sh account.conf holds the documented keys
	hookStateMissing = "missing" // nothing to authenticate with
	hookStateUnknown = "unknown" // the hook documents no options
)

// dnsHookState reports where a hook's credentials would come from.
func dnsHookState(hook acme.DNSHook, current config.Config, account map[string]bool) string {
	if _, ok := current.DNSProviderByHook(hook.Name); ok {
		return hookStatePanel
	}
	if len(hook.Options) == 0 {
		return hookStateUnknown
	}
	for _, opt := range hook.Options {
		if account[opt.Name] {
			return hookStateAccount
		}
	}
	return hookStateMissing
}

// hookStates maps every known hook to its credential state.
func hookStates(hooks []acme.DNSHook, current config.Config, account map[string]bool) map[string]string {
	out := make(map[string]string, len(hooks))
	for _, h := range hooks {
		out[h.Name] = dnsHookState(h, current, account)
	}
	return out
}

// zoneFor reports which managed zone covers a name, so a wildcard or a
// subdomain matches its parent zone.
func zoneFor(zones []string, name string) (string, bool) {
	name = strings.ToLower(strings.TrimPrefix(name, "*."))
	for _, zone := range zones {
		zone = strings.ToLower(strings.TrimPrefix(zone, "*."))
		if zone == "" {
			continue
		}
		if name == zone || strings.HasSuffix(name, "."+zone) {
			return zone, true
		}
	}
	return "", false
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
	view.HookState = hookStates(view.Hooks, current, view.AccountCreds)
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
		ChangeHooks []acme.DNSHook
		Hook        string
		HookState   map[string]string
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
	hooks, _ := s.client.DNSHooks()
	view.Hook = view.Conf["Le_Webroot"]
	view.HookState = hookStates(hooks, current, s.client.AccountConfCredentials())
	// Only providers that could actually take the certificate over: a hook with
	// no credentials would fail the order, and acme.sh ships over a hundred.
	for _, hook := range hooks {
		state := view.HookState[hook.Name]
		if hook.Name == view.Hook || state == hookStatePanel || state == hookStateAccount {
			view.ChangeHooks = append(view.ChangeHooks, hook)
		}
	}
	view.NotifyOn, view.NotifyTopic = current.Notify.NotifyEnabled(), current.Notify.Ntfy.Topic
	s.render(w, r, "cert_detail", http.StatusOK, view)
}

// certChangeProvider reissues a certificate through a different DNS hook. The
// hook is recorded per certificate in Le_Webroot and only a new order rewrites
// it, so this is an issue with --force, not a renewal. The alternative names
// and the key type of the existing certificate are reused so the reissue
// replaces it instead of adding a second directory.
func (s *Server) certChangeProvider(w http.ResponseWriter, r *http.Request) {
	domain, ecc, ok := s.certParams(w, r)
	if !ok {
		return
	}
	back := "/certs/" + certPath(domain, ecc)
	hookName := strings.TrimSpace(r.FormValue("dns_hook"))
	hooks, err := s.client.DNSHooks()
	if err != nil {
		s.redirect(w, r, back, "danger", "cannot read the acme.sh dnsapi directory: "+err.Error())
		return
	}
	var hook *acme.DNSHook
	for i := range hooks {
		if hooks[i].Name == hookName {
			hook = &hooks[i]
			break
		}
	}
	if hook == nil {
		s.redirect(w, r, back, "danger", "unknown DNS provider "+hookName)
		return
	}

	ctx := r.Context()
	cert, err := s.client.Find(ctx, domain, ecc)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "certificate not found: "+err.Error())
		return
	}
	conf, err := s.client.Conf(domain, ecc)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "cannot read the acme.sh configuration: "+err.Error())
		return
	}
	current := s.cfg.Current()
	from := conf["Le_Webroot"]
	if from == hookName {
		s.redirect(w, r, back, "warn", domain+" already renews through "+hookName)
		return
	}
	if state := dnsHookState(*hook, current, s.client.AccountConfCredentials()); state == hookStateMissing {
		s.redirect(w, r, back, "warn",
			"no credentials are stored for "+hookName+"; save them on the DNS API page first, otherwise the order fails")
		return
	}

	keyLength := conf["Le_Keylength"]
	if keyLength == "" {
		keyLength = cert.KeyLength
	}
	if err := validKeyLength(keyLength); err != nil {
		s.redirect(w, r, back, "danger", "the certificate records an unusable key length: "+keyLength)
		return
	}
	if busy, err := s.busyJob(domain, ecc); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, err.Error())
		return
	} else if busy {
		s.redirect(w, r, back, "warn", "an operation is already queued for "+domain)
		return
	}

	// The order fails at the DNS-01 round if the provider cannot see the zone.
	// Check that first: this is the mistake a half-finished migration leaves
	// behind (certificate of a zone that moved, credentials of the old one).
	if provider, ok := current.DNSProviderByHook(hookName); ok {
		zones, err := s.client.ListZones(ctx, hookName, provider.CredentialEnv())
		switch {
		case errors.Is(err, acme.ErrZoneListUnsupported):
			// Unknown provider API: the order itself has to prove it.
		case err != nil:
			s.redirect(w, r, back, "warn",
				"cannot list the zones "+hookName+" manages: "+err.Error()+"; check the credentials on the DNS API page")
			return
		default:
			names := append([]string{cert.Domain}, cert.SANs...)
			covered := false
			for _, name := range names {
				if _, ok := zoneFor(zones, name); ok {
					covered = true
					break
				}
			}
			if !covered {
				s.redirect(w, r, back, "warn", hookName+" manages no zone for "+cert.Domain+
					"; move the zone to this provider first, or use credentials that cover it")
				return
			}
		}
	}

	req := &acme.IssueRequest{
		Domain:    domain,
		AltNames:  cert.SANs,
		KeyLength: keyLength,
		Server:    serverFromAPI(conf["Le_API"], current.ACME.DefaultCA),
		DNSHook:   hookName,
		Force:     true,
	}
	if provider, ok := current.DNSProviderByHook(hookName); ok {
		req.Env = provider.CredentialEnv()
	}
	job, err := s.runner.Submit(ctx, jobs.Request{
		Kind: jobs.KindIssue, Trigger: jobs.TriggerManual, Actor: s.identity(r),
		Domain: domain, ECC: ecc, Force: true, Issue: req,
	})
	if err != nil {
		s.redirect(w, r, back, "danger", "cannot start the reissue: "+err.Error())
		return
	}
	s.logger.Info("dns provider change queued", "domain", domain, "ecc", ecc,
		"from", from, "to", hookName, "actor", s.identity(r))
	s.redirect(w, r, fmt.Sprintf("/jobs/%d", job.ID), "info",
		"reissuing "+domain+" through "+hookName+" (forced, same names and key); renewals keep the new provider")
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
