package config

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"go.yaml.in/yaml/v3"
)

// Manager owns the configuration file. Readers call Current() and never block
// on disk; writers go through Update, which rewrites the YAML document while
// keeping comments and unknown keys, validates the result, and only then swaps
// the in-memory copy.
type Manager struct {
	mu       sync.RWMutex
	cfg      Config
	path     string
	explicit bool
	log      *slog.Logger
}

// NewManager returns a manager for an already loaded configuration.
func NewManager(cfg Config, path string, explicit bool, logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 {
		logger.Warn("config file is readable by other users; it can contain DNS credentials and tokens",
			"path", path, "mode", info.Mode().Perm().String())
	}
	return &Manager{cfg: cfg, path: path, explicit: explicit, log: logger}
}

// Current returns the active configuration.
func (m *Manager) Current() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

// Path returns the configuration file path.
func (m *Manager) Path() string { return m.path }

// IsDefaultPath reports whether the file is the built-in location, where a
// missing file is not an error.
func (m *Manager) IsDefaultPath() bool { return !m.explicit }

// Reload re-reads the file, e.g. after an external edit.
func (m *Manager) Reload() error {
	next, err := LoadFile(m.path, m.explicit)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.cfg = next
	m.mu.Unlock()
	return nil
}

// LoadFile loads path with the explicit/default missing-file rule.
func LoadFile(path string, explicit bool) (Config, error) {
	cfg := Default()
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !explicit {
			return cfg, nil
		}
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		cfg.Resolve()
		return cfg, cfg.Validate()
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.Resolve()
	if err := cfg.Validate(); err != nil {
		return cfg, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

// Update applies fn to the configuration document, validates the result and
// writes it atomically. Nothing is written when fn or validation fails.
func (m *Manager) Update(fn func(root *yaml.Node) error) (Config, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	doc, err := m.documentLocked()
	if err != nil {
		return m.cfg, err
	}
	root := doc.Content[0]
	if err := fn(root); err != nil {
		return m.cfg, err
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return m.cfg, err
	}
	if err := enc.Close(); err != nil {
		return m.cfg, err
	}
	raw := buf.Bytes()
	next := Default()
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&next); err != nil {
		return m.cfg, fmt.Errorf("updated config does not parse: %w", err)
	}
	next.Resolve()
	if err := next.Validate(); err != nil {
		return m.cfg, err
	}
	if err := writeConfigFile(m.path, raw); err != nil {
		return m.cfg, err
	}
	m.cfg = next
	m.log.Info("configuration saved", "path", m.path)
	return next, nil
}

// documentLocked reads the YAML document (creating an empty mapping when the
// file does not exist yet).
func (m *Manager) documentLocked() (*yaml.Node, error) {
	doc := &yaml.Node{Kind: yaml.DocumentNode}
	raw, err := os.ReadFile(m.path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		doc.Content = []*yaml.Node{root}
		return doc, nil
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		doc.Content = []*yaml.Node{root}
		return doc, nil
	}
	if err := yaml.Unmarshal(raw, doc); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", m.path, err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("config %s: top level must be a mapping", m.path)
	}
	return doc, nil
}

// SaveSchedule writes schedule.enabled and schedule.cron.
func (m *Manager) SaveSchedule(enabled bool, cronExpr string) (Config, error) {
	return m.Update(func(root *yaml.Node) error {
		sched, err := childMapping(root, "schedule")
		if err != nil {
			return err
		}
		setBool(sched, "enabled", enabled)
		setString(sched, "cron", cronExpr)
		return nil
	})
}

// SaveNotify writes the ntfy settings. writeToken controls the token: when
// false the existing value is left alone (the form shows a blank field).
func (m *Manager) SaveNotify(notify Notify, writeToken bool) (Config, error) {
	return m.Update(func(root *yaml.Node) error {
		n, err := childMapping(root, "notify")
		if err != nil {
			return err
		}
		setString(n, "provider", notify.Provider)
		setBool(n, "enabled", notify.Enabled != nil && *notify.Enabled)
		ntfy, err := childMapping(n, "ntfy")
		if err != nil {
			return err
		}
		setString(ntfy, "base_url", notify.Ntfy.BaseURL)
		setString(ntfy, "topic", notify.Ntfy.Topic)
		setString(ntfy, "priority", notify.Ntfy.Priority)
		setBool(ntfy, "on_skipped", notify.Ntfy.OnSkipped != nil && *notify.Ntfy.OnSkipped)
		if writeToken {
			setString(ntfy, "token", notify.Ntfy.Token)
		}
		return nil
	})
}

// UpsertDNSProvider adds or replaces one provider in dns_providers.
func (m *Manager) UpsertDNSProvider(p DNSProvider) (Config, error) {
	return m.Update(func(root *yaml.Node) error {
		list := append([]DNSProvider(nil), m.cfg.DNSProviders...)
		replaced := false
		for i := range list {
			if list[i].Hook == p.Hook {
				list[i] = p
				replaced = true
			}
		}
		if !replaced {
			list = append(list, p)
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Hook < list[j].Hook })
		return writeDNSProviders(root, list)
	})
}

// DeleteDNSProvider removes one provider and its credentials.
func (m *Manager) DeleteDNSProvider(hook string) (Config, error) {
	return m.Update(func(root *yaml.Node) error {
		list := make([]DNSProvider, 0, len(m.cfg.DNSProviders))
		for _, p := range m.cfg.DNSProviders {
			if p.Hook != hook {
				list = append(list, p)
			}
		}
		return writeDNSProviders(root, list)
	})
}

func writeDNSProviders(root *yaml.Node, list []DNSProvider) error {
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, p := range list {
		item := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		appendString(item, "hook", p.Hook)
		if p.Note != "" {
			appendString(item, "note", p.Note)
		}
		creds := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		keys := make([]string, 0, len(p.Credentials))
		for k := range p.Credentials {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			appendString(creds, k, p.Credentials[k])
		}
		appendNode(item, "credentials", creds)
		seq.Content = append(seq.Content, item)
	}
	setNode(root, "dns_providers", seq)
	return nil
}

// --- YAML node helpers -----------------------------------------------------

// childMapping returns the mapping under a key, creating it when missing.
func childMapping(parent *yaml.Node, key string) (*yaml.Node, error) {
	if parent.Kind != yaml.MappingNode {
		return nil, errors.New("config: expected a mapping")
	}
	if _, value, ok := findKey(parent, key); ok {
		if value.Kind != yaml.MappingNode {
			value.Kind = yaml.MappingNode
			value.Tag = "!!map"
			value.Value = ""
			value.Content = nil
		}
		return value, nil
	}
	child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	appendNode(parent, key, child)
	return child, nil
}

func findKey(mapping *yaml.Node, key string) (int, *yaml.Node, bool) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return i, mapping.Content[i+1], true
		}
	}
	return 0, nil, false
}

func appendNode(mapping *yaml.Node, key string, value *yaml.Node) {
	mapping.Content = append(mapping.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func appendString(mapping *yaml.Node, key, value string) {
	appendNode(mapping, key, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
}

// setNode replaces a value node or appends the key.
func setNode(mapping *yaml.Node, key string, value *yaml.Node) {
	if i, _, ok := findKey(mapping, key); ok {
		value.HeadComment = mapping.Content[i+1].HeadComment
		value.LineComment = mapping.Content[i+1].LineComment
		mapping.Content[i+1] = value
		return
	}
	appendNode(mapping, key, value)
}

func setString(mapping *yaml.Node, key, value string) {
	// Quoted style keeps strings such as "* * * * *" or "true" unambiguous.
	setNode(mapping, key, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value, Style: yaml.DoubleQuotedStyle})
}

func setBool(mapping *yaml.Node, key string, value bool) {
	setNode(mapping, key, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: fmt.Sprintf("%t", value)})
}

// --- file writing ----------------------------------------------------------

func writeConfigFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}
