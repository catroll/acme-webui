// Package history keeps the panel's own runtime state on disk without a
// database: one JSON file per job, one log per job, an append-only notification
// log and a small metadata file. Configuration is NOT stored here; it lives in
// the single config file owned by package config.
//
// The store keeps the job index in memory and rewrites one file per change, so
// reading the UI never touches the disk for a list and a crash cannot leave a
// half-written record (writes go through a temporary file and rename).
package history

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Job statuses.
const (
	StatusQueued  = "queued"
	StatusRunning = "running"
	StatusSuccess = "success"
	StatusSkipped = "skipped"
	StatusFailed  = "failed"
)

// Job is one acme.sh operation.
type Job struct {
	ID         int64      `json:"id"`
	Kind       string     `json:"kind"`    // renew-cert | renew-all | issue | remove
	Trigger    string     `json:"trigger"` // manual | schedule
	Actor      string     `json:"actor"`
	Domain     string     `json:"domain"`
	Hook       string     `json:"hook,omitempty"`
	ECC        bool       `json:"ecc"`
	Force      bool       `json:"force"`
	Status     string     `json:"status"`
	ExitCode   int        `json:"exit_code"`
	Summary    string     `json:"summary"`
	LogPath    string     `json:"log_path"`
	CreatedAt  time.Time  `json:"created_at"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

// Finished reports whether the job reached a terminal state.
func (j Job) Finished() bool {
	return j.Status == StatusSuccess || j.Status == StatusSkipped || j.Status == StatusFailed
}

// Notification is one push attempt.
type Notification struct {
	JobID     int64     `json:"job_id"`
	Domain    string    `json:"domain"`
	Event     string    `json:"event"`
	Provider  string    `json:"provider"`
	Status    string    `json:"status"` // sent | failed | disabled
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
}

// Store is the file-backed history.
type Store struct {
	dir    string
	jobs   string
	logs   string
	notes  string
	meta   string
	mu     sync.Mutex
	index  map[int64]*Job
	order  []int64 // ascending by id
	nextID int64
}

// Open loads (and creates) the history directory.
func Open(dir string) (*Store, error) {
	s := &Store{
		dir:   dir,
		jobs:  filepath.Join(dir, "jobs"),
		logs:  filepath.Join(dir, "logs"),
		notes: filepath.Join(dir, "notifications.jsonl"),
		meta:  filepath.Join(dir, "meta.json"),
		index: map[int64]*Job{},
	}
	for _, d := range []string{s.dir, s.jobs, s.logs} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	entries, err := os.ReadDir(s.jobs)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(s.jobs, e.Name()))
		if err != nil {
			return nil, err
		}
		var job Job
		if err := json.Unmarshal(raw, &job); err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if job.ID <= 0 {
			return nil, fmt.Errorf("%s: missing job id", e.Name())
		}
		copy := job
		s.index[job.ID] = &copy
		if job.ID >= s.nextID {
			s.nextID = job.ID + 1
		}
	}
	if s.nextID == 0 {
		s.nextID = 1
	}
	for id := range s.index {
		s.order = append(s.order, id)
	}
	sort.Slice(s.order, func(i, j int) bool { return s.order[i] < s.order[j] })
	return s, nil
}

// Dir returns the history directory.
func (s *Store) Dir() string { return s.dir }

// LogDir is the directory holding per-job logs.
func (s *Store) LogDir() string { return s.logs }

// LogPath is the log file of a job.
func (s *Store) LogPath(id int64) string {
	return filepath.Join(s.logs, fmt.Sprintf("%06d.log", id))
}

// Create stores a new queued job.
func (s *Store) Create(job Job) (Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job.ID = s.nextID
	s.nextID++
	if job.CreatedAt.IsZero() {
		job.CreatedAt = time.Now().UTC()
	}
	if job.Status == "" {
		job.Status = StatusQueued
	}
	copy := job
	if err := s.writeLocked(&copy); err != nil {
		s.nextID--
		return Job{}, err
	}
	s.index[job.ID] = &copy
	s.order = append(s.order, job.ID)
	return copy, nil
}

// Start marks a job running and records its log path.
func (s *Store) Start(id int64, logPath string) (Job, error) {
	return s.update(id, func(j *Job) {
		now := time.Now().UTC()
		j.Status = StatusRunning
		j.StartedAt = &now
		j.LogPath = logPath
	})
}

// Finish records the terminal state.
func (s *Store) Finish(id int64, status string, exitCode int, summary string) (Job, error) {
	return s.update(id, func(j *Job) {
		now := time.Now().UTC()
		j.Status = status
		j.ExitCode = exitCode
		j.Summary = summary
		j.FinishedAt = &now
	})
}

func (s *Store) update(id int64, fn func(*Job)) (Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.index[id]
	if !ok {
		return Job{}, fmt.Errorf("job %d not found", id)
	}
	next := *current
	fn(&next)
	if err := s.writeLocked(&next); err != nil {
		return Job{}, err
	}
	s.index[id] = &next
	return next, nil
}

func (s *Store) writeLocked(job *Job) error {
	raw, err := json.MarshalIndent(job, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(s.jobs, fmt.Sprintf("%010d.json", job.ID))
	tmp, err := os.CreateTemp(s.jobs, ".job-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// Get returns one job.
func (s *Store) Get(id int64) (Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.index[id]
	if !ok {
		return Job{}, ErrNotFound
	}
	return *job, nil
}

// ErrNotFound is returned when a job does not exist.
var ErrNotFound = errors.New("not found")

// List returns matching jobs newest first and the total match count.
func (s *Store) List(kind, status, domain string, limit, offset int) ([]Job, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var matched []Job
	for i := len(s.order) - 1; i >= 0; i-- {
		job := s.index[s.order[i]]
		if job == nil || !matches(job, kind, status, domain) {
			continue
		}
		matched = append(matched, *job)
	}
	total := len(matched)
	if offset >= len(matched) {
		return nil, total, nil
	}
	matched = matched[offset:]
	if len(matched) > limit {
		matched = matched[:limit]
	}
	return matched, total, nil
}

func matches(job *Job, kind, status, domain string) bool {
	if kind != "" && job.Kind != kind {
		return false
	}
	if status != "" && job.Status != status {
		return false
	}
	if domain != "" && !strings.Contains(job.Domain, domain) {
		return false
	}
	return true
}

// Recent returns the newest n jobs.
func (s *Store) Recent(n int) ([]Job, error) {
	jobs, _, err := s.List("", "", "", n, 0)
	return jobs, err
}

// LastOfKind returns the newest job of one kind.
func (s *Store) LastOfKind(kind string) (Job, error) {
	jobs, _, err := s.List(kind, "", "", 1, 0)
	if err != nil {
		return Job{}, err
	}
	if len(jobs) == 0 {
		return Job{}, ErrNotFound
	}
	return jobs[0], nil
}

// JobsForDomain returns the newest jobs for exactly this domain.
func (s *Store) JobsForDomain(domain string, limit int) ([]Job, error) {
	if limit <= 0 {
		limit = 20
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Job
	for i := len(s.order) - 1; i >= 0 && len(out) < limit; i-- {
		job := s.index[s.order[i]]
		if job != nil && job.Domain == domain {
			out = append(out, *job)
		}
	}
	return out, nil
}

// ActiveForDomain returns a queued or running job for exactly this certificate.
func (s *Store) ActiveForDomain(domain string, ecc bool) (Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.order) - 1; i >= 0; i-- {
		job := s.index[s.order[i]]
		if job == nil || job.Domain != domain || job.ECC != ecc {
			continue
		}
		if job.Status == StatusQueued || job.Status == StatusRunning {
			return *job, nil
		}
	}
	return Job{}, ErrNotFound
}

// MarkStale closes jobs left queued or running by a crash.
func (s *Store) MarkStale(reason string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	count := 0
	for id, job := range s.index {
		if job.Status != StatusQueued && job.Status != StatusRunning {
			continue
		}
		next := *job
		next.Status = StatusFailed
		next.Summary = reason
		next.FinishedAt = &now
		if err := s.writeLocked(&next); err != nil {
			return count, err
		}
		s.index[id] = &next
		count++
	}
	return count, nil
}

// AppendNotification adds one notification record.
func (s *Store) AppendNotification(n Notification) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n.CreatedAt.IsZero() {
		n.CreatedAt = time.Now().UTC()
	}
	raw, err := json.Marshal(n)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(s.notes, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(raw, '\n'))
	return err
}

// Notifications returns the newest notification records.
func (s *Store) Notifications(limit int) ([]Notification, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	f, err := os.Open(s.notes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var all []Notification
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var n Notification
		if err := json.Unmarshal([]byte(line), &n); err != nil {
			continue
		}
		all = append(all, n)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(all) > limit {
		all = all[len(all)-limit:]
	}
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	return all, nil
}

// SetMeta stores a small runtime value (last scheduled run, ...).
func (s *Store) SetMeta(key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	meta, err := s.readMetaLocked()
	if err != nil {
		return err
	}
	if meta == nil {
		meta = map[string]string{}
	}
	if value == "" {
		delete(meta, key)
	} else {
		meta[key] = value
	}
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, ".meta-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, s.meta)
}

// Meta returns a stored runtime value.
func (s *Store) Meta(key string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	meta, err := s.readMetaLocked()
	if err != nil {
		return "", err
	}
	return meta[key], nil
}

func (s *Store) readMetaLocked() (map[string]string, error) {
	raw, err := os.ReadFile(s.meta)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]string{}, nil
		}
		return nil, err
	}
	meta := map[string]string{}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, err
	}
	return meta, nil
}

// ParseID converts a UI id.
func ParseID(raw string) (int64, error) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("invalid id")
	}
	return id, nil
}
