package webui

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"acme-webui/internal/acme"
	"acme-webui/internal/config"
	"acme-webui/internal/jobs"
)

type dnsProviderView struct {
	Hook      string
	Title     string
	Site      string
	Note      string
	Keys      []string
	Masked    map[string]string
	HookFound bool
	InAccount bool
}

// detectedProvider is a credential set found in acme.sh's account.conf that
// the panel does not manage yet. acme.sh reads account.conf itself; listing it
// here makes an existing setup visible and offers a one-click import.
type detectedProvider struct {
	Hook  string
	Title string
	Site  string
	Keys  []string
}

type dnsView struct {
	basePage
	Providers   []dnsProviderView
	Detected    []detectedProvider
	Hooks       []acme.DNSHook
	Selected    *acme.DNSHook
	SelectedSet map[string]string
	Account     map[string]bool
	ConfigPath  string
}

func (s *Server) dnsPage(w http.ResponseWriter, r *http.Request) {
	hooks, err := s.client.DNSHooks()
	if err != nil {
		s.renderError(w, r, http.StatusBadGateway, "cannot read the acme.sh dnsapi directory: "+err.Error())
		return
	}
	byName := make(map[string]acme.DNSHook, len(hooks))
	for _, h := range hooks {
		byName[h.Name] = h
	}

	current := s.cfg.Current()
	account := s.client.AccountConfCredentials()
	view := dnsView{basePage: s.base(r, "DNS API", "dns"), Hooks: hooks,
		Account: account, ConfigPath: s.cfg.Path()}
	configured := map[string]bool{}
	for _, p := range current.DNSProviders {
		configured[p.Hook] = true
	}
	for _, p := range current.DNSProviders {
		item := dnsProviderView{Hook: p.Hook, Note: p.Note, Masked: map[string]string{}, InAccount: true}
		if hook, found := byName[p.Hook]; found {
			item.Title, item.Site, item.HookFound = hook.Title, hook.Site, true
		}
		item.Keys = providerKeys(p)
		for _, k := range item.Keys {
			item.Masked[k] = maskValue(p.Credentials[k])
			if !view.Account[k] {
				item.InAccount = false
			}
		}
		view.Providers = append(view.Providers, item)
	}

	view.Detected = detectFromAccountConf(hooks, account, configured)

	if name := r.URL.Query().Get("hook"); name != "" {
		if hook, ok := byName[name]; ok {
			view.Selected = &hook
			view.SelectedSet = map[string]string{}
			if p, ok := current.DNSProviderByHook(name); ok {
				for _, opt := range hook.Options {
					if v := p.Credentials[opt.Name]; v != "" {
						view.SelectedSet[opt.Name] = maskValue(v)
					}
				}
			}
		} else {
			s.renderError(w, r, http.StatusNotFound, "unknown DNS hook "+name)
			return
		}
	}
	s.render(w, r, "dns", http.StatusOK, view)
}

type dnsTestView struct {
	basePage
	Hook       acme.DNSHook
	Keys       []string
	Domains    []string
	FormDomain string
	Error      string
}

func (s *Server) dnsTestPage(w http.ResponseWriter, r *http.Request) {
	s.renderDNSTest(w, r, r.PathValue("hook"), "", "", http.StatusOK)
}

func (s *Server) renderDNSTest(w http.ResponseWriter, r *http.Request, hookName, domain, formError string, status int) {
	hook, err := s.findHook(hookName)
	if err != nil {
		s.renderError(w, r, http.StatusBadGateway, "cannot read dnsapi: "+err.Error())
		return
	}
	if hook == nil {
		s.renderError(w, r, http.StatusNotFound, "unknown DNS provider "+hookName)
		return
	}
	provider, ok := s.cfg.Current().DNSProviderByHook(hook.Name)
	if !ok {
		s.redirect(w, r, "/dns?hook="+hook.Name, "warn",
			"save or import the credentials for "+hook.Name+" before testing them")
		return
	}
	view := dnsTestView{
		basePage:   s.base(r, "Test "+hook.Name, "dns"),
		Hook:       *hook,
		Keys:       providerKeys(provider),
		Domains:    s.domainsForHook(r, hook.Name),
		FormDomain: domain,
		Error:      formError,
	}
	s.render(w, r, "dns_test", status, view)
}

// domainsForHook lists certificates issued with this hook; their zones are the
// best guess for a test domain.
func (s *Server) domainsForHook(r *http.Request, hook string) []string {
	certs, err := s.client.List(r.Context())
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, cert := range certs {
		conf, err := s.client.Conf(cert.Domain, cert.ECC)
		if err != nil || conf["Le_Webroot"] != hook {
			continue
		}
		if !seen[cert.Domain] {
			seen[cert.Domain] = true
			out = append(out, cert.Domain)
		}
	}
	sort.Strings(out)
	return out
}

func (s *Server) dnsTestStart(w http.ResponseWriter, r *http.Request) {
	hookName := r.PathValue("hook")
	hook, err := s.findHook(hookName)
	if err != nil {
		s.renderError(w, r, http.StatusBadGateway, "cannot read dnsapi: "+err.Error())
		return
	}
	if hook == nil {
		s.renderError(w, r, http.StatusNotFound, "unknown DNS provider "+hookName)
		return
	}
	if _, ok := s.cfg.Current().DNSProviderByHook(hook.Name); !ok {
		s.redirect(w, r, "/dns?hook="+hook.Name, "warn",
			"save or import the credentials for "+hook.Name+" before testing them")
		return
	}
	raw := strings.TrimSpace(r.FormValue("domain"))
	domain, err := normalizeDomain(raw)
	if err != nil {
		s.renderDNSTest(w, r, hook.Name, raw, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.HasPrefix(domain, "*.") {
		s.renderDNSTest(w, r, hook.Name, raw,
			"enter a plain domain for the test: the TXT record is written under that name, not a wildcard",
			http.StatusBadRequest)
		return
	}
	job, err := s.runner.Submit(r.Context(), jobs.Request{
		Kind: jobs.KindDNSTest, Trigger: jobs.TriggerManual, Actor: s.identity(r),
		Domain: domain, Hook: hook.Name,
	})
	if err != nil {
		s.renderDNSTest(w, r, hook.Name, raw, "cannot start the test: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.redirect(w, r, fmt.Sprintf("/jobs/%d", job.ID), "info",
		"testing "+hook.Name+" with a TXT record under "+domain)
}

// detectFromAccountConf matches the credential names acme.sh stores in
// account.conf (SAVED_* keys) against each hook's documented options. Hooks
// already present in the panel config are skipped: they are listed above.
func detectFromAccountConf(hooks []acme.DNSHook, account, configured map[string]bool) []detectedProvider {
	var out []detectedProvider
	for _, hook := range hooks {
		if configured[hook.Name] || len(hook.Options) == 0 {
			continue
		}
		var keys []string
		for _, opt := range hook.Options {
			if account[opt.Name] {
				keys = append(keys, opt.Name)
			}
		}
		if len(keys) == 0 {
			continue
		}
		out = append(out, detectedProvider{Hook: hook.Name, Title: hook.Title, Site: hook.Site, Keys: keys})
	}
	return out
}

func providerKeys(p config.DNSProvider) []string {
	keys := make([]string, 0, len(p.Credentials))
	for k := range p.Credentials {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// maskValue never returns a full credential: at most the last four characters.
func maskValue(v string) string {
	if v == "" {
		return ""
	}
	if len(v) <= 4 {
		return "****"
	}
	return "****" + v[len(v)-4:]
}

func (s *Server) findHook(name string) (*acme.DNSHook, error) {
	hooks, err := s.client.DNSHooks()
	if err != nil {
		return nil, err
	}
	for i := range hooks {
		if hooks[i].Name == name {
			return &hooks[i], nil
		}
	}
	return nil, nil
}

func (s *Server) dnsSave(w http.ResponseWriter, r *http.Request) {
	hookName := strings.TrimSpace(r.FormValue("hook"))
	hook, err := s.findHook(hookName)
	if err != nil {
		s.redirect(w, r, "/dns", "danger", "cannot read dnsapi: "+err.Error())
		return
	}
	if hook == nil {
		s.redirect(w, r, "/dns", "danger", "unknown DNS provider "+hookName)
		return
	}

	clearAll := r.FormValue("clear") == "on"
	current := s.cfg.Current()
	provider, existing := current.DNSProviderByHook(hook.Name)
	updated := map[string]string{}
	if existing && !clearAll {
		for k, v := range provider.Credentials {
			updated[k] = v
		}
	}

	documented := map[string]bool{}
	for _, opt := range hook.Options {
		documented[opt.Name] = true
		if v := strings.TrimSpace(r.FormValue("cred_" + opt.Name)); v != "" {
			updated[opt.Name] = v
		} else if clearAll {
			delete(updated, opt.Name)
		}
	}
	// Free-form NAME=value lines for hooks that do not document their options.
	for _, line := range strings.Split(r.FormValue("cred_extra"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			s.redirect(w, r, "/dns", "danger", "credential line must be NAME=value: "+line)
			return
		}
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if name == "" || value == "" {
			continue
		}
		updated[name] = value
	}
	for field, values := range r.Form {
		if !strings.HasPrefix(field, "cred_") || len(values) == 0 {
			continue
		}
		name := strings.TrimPrefix(field, "cred_")
		if documented[name] {
			continue
		}
		if v := strings.TrimSpace(values[0]); v != "" {
			updated[name] = v
		}
	}

	newProvider := config.DNSProvider{
		Hook:        hook.Name,
		Note:        strings.TrimSpace(r.FormValue("note")),
		Credentials: updated,
	}
	// Keep the existing note when the form does not submit one.
	if newProvider.Note == "" && existing {
		newProvider.Note = provider.Note
	}
	if _, err := s.cfg.UpsertDNSProvider(newProvider); err != nil {
		s.redirect(w, r, "/dns", "danger", "cannot save credentials: "+err.Error())
		return
	}
	msg := "saved " + hook.Name + " in " + s.cfg.Path()
	if clearAll {
		msg += " (credentials cleared)"
	}
	s.logger.Info("dns provider saved", "hook", hook.Name, "keys", len(updated), "actor", s.identity(r))
	s.redirect(w, r, "/dns", "success", msg)
}

func (s *Server) dnsDelete(w http.ResponseWriter, r *http.Request) {
	hook := r.PathValue("hook")
	if !s.client.HasDNSHook(hook) {
		s.redirect(w, r, "/dns", "danger", "unknown DNS provider "+hook)
		return
	}
	if _, err := s.cfg.DeleteDNSProvider(hook); err != nil {
		s.redirect(w, r, "/dns", "danger", err.Error())
		return
	}
	s.logger.Info("dns provider deleted", "hook", hook, "actor", s.identity(r))
	s.redirect(w, r, "/dns", "warn", "deleted "+hook+" and its stored credentials")
}

// dnsImport copies the credentials acme.sh already keeps in account.conf into
// the config file, so a provider configured the old way can be managed here.
func (s *Server) dnsImport(w http.ResponseWriter, r *http.Request) {
	hookName := r.PathValue("hook")
	hook, err := s.findHook(hookName)
	if err != nil {
		s.redirect(w, r, "/dns", "danger", err.Error())
		return
	}
	if hook == nil {
		s.redirect(w, r, "/dns", "danger", "unknown DNS provider "+hookName)
		return
	}
	var names []string
	for _, opt := range hook.Options {
		names = append(names, opt.Name)
	}
	values := s.client.AccountConfValues(names)
	if len(values) == 0 {
		s.redirect(w, r, "/dns", "warn", "no credentials for "+hook.Name+" found in acme.sh account.conf")
		return
	}
	current := s.cfg.Current()
	provider, _ := current.DNSProviderByHook(hook.Name)
	if provider.Credentials == nil {
		provider.Credentials = map[string]string{}
	}
	for k, v := range values {
		provider.Credentials[k] = v
	}
	provider.Hook = hook.Name
	if provider.Note == "" {
		provider.Note = "imported from account.conf"
	}
	if _, err := s.cfg.UpsertDNSProvider(provider); err != nil {
		s.redirect(w, r, "/dns", "danger", err.Error())
		return
	}
	s.logger.Info("dns credentials imported", "hook", hook.Name, "keys", len(values), "actor", s.identity(r))
	s.redirect(w, r, "/dns", "success", "imported "+strconv.Itoa(len(values))+" credential(s) for "+hook.Name)
}
