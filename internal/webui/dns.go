package webui

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	"acme-webui/internal/acme"
	"acme-webui/internal/secrets"
	"acme-webui/internal/store"
)

type dnsProviderView struct {
	store.DNSProvider
	Hook        acme.DNSHook
	HookFound   bool
	InAccount   bool
	Masked      map[string]string
	AccountKeys []string
}

type dnsView struct {
	basePage
	Providers   []dnsProviderView
	Hooks       []acme.DNSHook
	Selected    *acme.DNSHook
	SelectedSet map[string]string
	Account     map[string]bool
	Filter      string
	DataDir     string
}

func (s *Server) dnsPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	hooks, err := s.client.DNSHooks()
	if err != nil {
		s.renderError(w, r, http.StatusBadGateway, "cannot read the acme.sh dnsapi directory: "+err.Error())
		return
	}
	byName := make(map[string]acme.DNSHook, len(hooks))
	for _, h := range hooks {
		byName[h.Name] = h
	}

	view := dnsView{basePage: s.base(r, "DNS API", "dns"), Hooks: hooks,
		Account: s.client.AccountConfCredentials(), DataDir: s.cfg.DataDir}
	providers, err := s.store.ListProviders(ctx)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	for _, p := range providers {
		item := dnsProviderView{DNSProvider: p, Masked: map[string]string{}, InAccount: true}
		item.Hook, item.HookFound = byName[p.Hook]
		values, _ := s.secrets.Get(p.Hook)
		for _, k := range p.Keys {
			item.Masked[k] = secrets.Mask(values[k])
			if !view.Account[k] {
				item.InAccount = false
			}
		}
		view.Providers = append(view.Providers, item)
	}

	if name := r.URL.Query().Get("hook"); name != "" {
		if hook, ok := byName[name]; ok {
			view.Selected = &hook
			view.SelectedSet = map[string]string{}
			values, _ := s.secrets.Get(hook.Name)
			for _, opt := range hook.Options {
				if values[opt.Name] != "" {
					view.SelectedSet[opt.Name] = secrets.Mask(values[opt.Name])
				}
			}
		} else {
			s.renderError(w, r, http.StatusNotFound, "unknown DNS hook "+name)
			return
		}
	}
	s.render(w, r, "dns", http.StatusOK, view)
}

func (s *Server) dnsSave(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	hookName := strings.TrimSpace(r.FormValue("hook"))
	hooks, err := s.client.DNSHooks()
	if err != nil {
		s.redirect(w, r, "/dns", "danger", "cannot read dnsapi: "+err.Error())
		return
	}
	var hook acme.DNSHook
	found := false
	for _, h := range hooks {
		if h.Name == hookName {
			hook, found = h, true
			break
		}
	}
	if !found {
		s.redirect(w, r, "/dns", "danger", "unknown DNS provider "+hookName)
		return
	}

	clearAll := r.FormValue("clear") == "on"
	current, err := s.secrets.Get(hook.Name)
	if err != nil {
		s.redirect(w, r, "/dns", "danger", err.Error())
		return
	}
	updated := map[string]string{}
	if !clearAll {
		for k, v := range current {
			updated[k] = v
		}
	}
	names := map[string]bool{}
	for _, opt := range hook.Options {
		names[opt.Name] = true
		if v := strings.TrimSpace(r.FormValue("cred_" + opt.Name)); v != "" {
			updated[opt.Name] = v
		} else if clearAll {
			delete(updated, opt.Name)
		}
	}
	// Accept credential names the script reads but does not document, as long
	// as they look like a name.
	for field, values := range r.Form {
		if !strings.HasPrefix(field, "cred_") {
			continue
		}
		name := strings.TrimPrefix(field, "cred_")
		if names[name] || len(values) == 0 {
			continue
		}
		if v := strings.TrimSpace(values[0]); v != "" {
			updated[name] = v
		}
	}

	// Free-form NAME=value lines for hooks that document no options.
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
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if name == "" || value == "" {
			continue
		}
		updated[name] = value
	}

	if err := s.secrets.Set(hook.Name, updated); err != nil {
		s.redirect(w, r, "/dns", "danger", "cannot store credentials: "+err.Error())
		return
	}
	keys := make([]string, 0, len(updated))
	for k := range updated {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if err := s.store.UpsertProvider(ctx, store.DNSProvider{
		Hook: hook.Name, Title: hook.Title, Site: hook.Site, Keys: keys,
		Note: strings.TrimSpace(r.FormValue("note")),
	}); err != nil {
		s.redirect(w, r, "/dns", "danger", err.Error())
		return
	}
	msg := "saved " + hook.Name
	if clearAll {
		msg += " with no credentials (cleared)"
	}
	s.logger.Info("dns provider saved", "hook", hook.Name, "keys", len(keys), "actor", s.identity(r))
	s.redirect(w, r, "/dns", "success", msg)
}

func (s *Server) dnsDelete(w http.ResponseWriter, r *http.Request) {
	hook := r.PathValue("hook")
	if !s.client.HasDNSHook(hook) {
		s.redirect(w, r, "/dns", "danger", "unknown DNS provider "+hook)
		return
	}
	if err := s.secrets.Delete(hook); err != nil {
		s.redirect(w, r, "/dns", "danger", err.Error())
		return
	}
	if err := s.store.DeleteProvider(r.Context(), hook); err != nil {
		s.redirect(w, r, "/dns", "danger", err.Error())
		return
	}
	s.logger.Info("dns provider deleted", "hook", hook, "actor", s.identity(r))
	s.redirect(w, r, "/dns", "warn", "deleted "+hook+" and its stored credentials")
}

// dnsImport copies the credentials acme.sh already keeps in account.conf into
// the panel store, so a provider configured the old way can be managed here.
func (s *Server) dnsImport(w http.ResponseWriter, r *http.Request) {
	hook := r.PathValue("hook")
	hooks, err := s.client.DNSHooks()
	if err != nil {
		s.redirect(w, r, "/dns", "danger", err.Error())
		return
	}
	var target *acme.DNSHook
	for i := range hooks {
		if hooks[i].Name == hook {
			target = &hooks[i]
			break
		}
	}
	if target == nil {
		s.redirect(w, r, "/dns", "danger", "unknown DNS provider "+hook)
		return
	}
	var names []string
	for _, opt := range target.Options {
		names = append(names, opt.Name)
	}
	values := s.client.AccountConfValues(names)
	if len(values) == 0 {
		s.redirect(w, r, "/dns", "warn", "no credentials for "+hook+" found in acme.sh account.conf")
		return
	}
	current, err := s.secrets.Get(hook)
	if err != nil {
		s.redirect(w, r, "/dns", "danger", err.Error())
		return
	}
	for k, v := range values {
		current[k] = v
	}
	if err := s.secrets.Set(hook, current); err != nil {
		s.redirect(w, r, "/dns", "danger", err.Error())
		return
	}
	keys := make([]string, 0, len(current))
	for k := range current {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if err := s.store.UpsertProvider(r.Context(), store.DNSProvider{
		Hook: hook, Title: target.Title, Site: target.Site, Keys: keys,
	}); err != nil {
		s.redirect(w, r, "/dns", "danger", err.Error())
		return
	}
	s.logger.Info("dns credentials imported", "hook", hook, "keys", len(values), "actor", s.identity(r))
	s.redirect(w, r, "/dns", "success", "imported "+strconv.Itoa(len(values))+" credential(s) for "+hook)
}
