// Package secrets stores provider credentials outside the database, one
// 0600 file per credential set, and hands them to acme.sh as environment
// variables. Values are never returned over HTTP; the UI only sees names.
package secrets

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

var nameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// Store keeps credential files under Dir.
type Store struct {
	Dir string
	mu  sync.Mutex
}

// New returns a store rooted at data/secrets.
func New(dataDir string) *Store {
	return &Store{Dir: filepath.Join(dataDir, "secrets")}
}

func (s *Store) path(name string) (string, error) {
	if !nameRE.MatchString(name) {
		return "", fmt.Errorf("invalid secret name %q", name)
	}
	return filepath.Join(s.Dir, name+".env"), nil
}

// Set replaces the credential set. Empty values are removed.
func (s *Store) Set(name string, values map[string]string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.path(name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	var b strings.Builder
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := strings.TrimSpace(values[k])
		if v == "" {
			continue
		}
		if !envNameRE.MatchString(k) {
			return fmt.Errorf("invalid credential name %q", k)
		}
		if strings.ContainsAny(v, "\n\r\x00") {
			return fmt.Errorf("credential %s must be a single line", k)
		}
		b.WriteString(k + "=" + v + "\n")
	}
	if b.Len() == 0 {
		return s.deleteLocked(p)
	}
	tmp, err := os.CreateTemp(s.Dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(b.String()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, p)
}

func (s *Store) deleteLocked(p string) error {
	err := os.Remove(p)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Delete removes a credential set.
func (s *Store) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.path(name)
	if err != nil {
		return err
	}
	return s.deleteLocked(p)
}

// Keys returns the stored credential names, sorted.
func (s *Store) Keys(name string) []string {
	values, _ := s.Get(name)
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Get returns the credential set. Missing files yield an empty map.
func (s *Store) Get(name string) (map[string]string, error) {
	p, err := s.path(name)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]string{}, nil
		}
		return nil, err
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out, nil
}

// GetPair returns one stored value by name, or "".
func (s *Store) GetPair(name, key string) string {
	values, err := s.Get(name)
	if err != nil {
		return ""
	}
	return values[key]
}

// Env returns "K=V" entries for an exec environment.
func (s *Store) Env(name string) []string {
	values, err := s.Get(name)
	if err != nil {
		return nil
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+values[k])
	}
	return out
}

// Values returns the stored values, for redacting output before display.
func (s *Store) Values(name string) []string {
	values, err := s.Get(name)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(values))
	for _, v := range values {
		if len(v) >= 4 {
			out = append(out, v)
		}
	}
	return out
}

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Mask renders a secret for display: never the value, only whether it is set.
func Mask(v string) string {
	if v == "" {
		return ""
	}
	if len(v) <= 4 {
		return "****"
	}
	return "****" + v[len(v)-4:]
}

// Redact replaces every occurrence of the given values in s with "***".
func Redact(s string, values []string) string {
	for _, v := range values {
		if len(v) >= 4 {
			s = strings.ReplaceAll(s, v, "***")
		}
	}
	return s
}
