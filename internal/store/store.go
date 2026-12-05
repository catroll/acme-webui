// Package store keeps the panel's own state: job history, configured DNS
// providers, notification log and UI-editable settings. Certificates are NOT
// stored here — acme.sh owns those.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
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
	Kind       string     `json:"kind"`    // renew-cert | renew-all | issue
	Trigger    string     `json:"trigger"` // manual | schedule
	Actor      string     `json:"actor"`
	Domain     string     `json:"domain"`
	ECC        bool       `json:"ecc"`
	Force      bool       `json:"force"`
	Status     string     `json:"status"`
	ExitCode   int        `json:"exit_code"`
	Summary    string     `json:"summary"`
	LogPath    string     `json:"log_path"`
	CreatedAt  time.Time  `json:"created_at"`
	StartedAt  *time.Time `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
}

// Finished reports whether the job reached a terminal state.
func (j Job) Finished() bool {
	return j.Status == StatusSuccess || j.Status == StatusSkipped || j.Status == StatusFailed
}

// DNSProvider is a credential set for one acme.sh dnsapi hook.
type DNSProvider struct {
	Hook      string    `json:"hook"`
	Title     string    `json:"title"`
	Site      string    `json:"site"`
	Keys      []string  `json:"keys"` // credential names stored (never values)
	Note      string    `json:"note"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Notification is one push attempt.
type Notification struct {
	ID        int64     `json:"id"`
	JobID     int64     `json:"job_id"`
	Domain    string    `json:"domain"`
	Event     string    `json:"event"`
	Provider  string    `json:"provider"`
	Status    string    `json:"status"` // sent | failed | disabled
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
}

// Store is the SQLite-backed state.
type Store struct {
	db *sql.DB
}

// Open opens (and migrates) the database at path.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(4)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	// The DSN cannot chmod; the database holds job output and settings.
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Ping checks the database is reachable.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func (s *Store) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS jobs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	kind TEXT NOT NULL,
	trigger_kind TEXT NOT NULL,
	actor TEXT NOT NULL DEFAULT '',
	domain TEXT NOT NULL DEFAULT '',
	ecc INTEGER NOT NULL DEFAULT 0,
	force INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL,
	exit_code INTEGER NOT NULL DEFAULT 0,
	summary TEXT NOT NULL DEFAULT '',
	log_path TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	started_at TEXT,
	finished_at TEXT
);
CREATE INDEX IF NOT EXISTS jobs_created_idx ON jobs(created_at DESC);
CREATE INDEX IF NOT EXISTS jobs_domain_idx ON jobs(domain);

CREATE TABLE IF NOT EXISTS dns_providers (
	hook TEXT PRIMARY KEY,
	title TEXT NOT NULL DEFAULT '',
	site TEXT NOT NULL DEFAULT '',
	keys TEXT NOT NULL DEFAULT '',
	note TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	job_id INTEGER NOT NULL DEFAULT 0,
	domain TEXT NOT NULL DEFAULT '',
	event TEXT NOT NULL,
	provider TEXT NOT NULL,
	status TEXT NOT NULL,
	detail TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS notifications_created_idx ON notifications(created_at DESC);
`
	_, err := s.db.Exec(schema)
	return err
}

// Now is the clock used for timestamps (overridable in tests).
var Now = func() time.Time { return time.Now().UTC() }

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseTS(s sql.NullString) *time.Time {
	if !s.Valid || s.String == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, s.String)
	if err != nil {
		return nil
	}
	return &t
}

// CreateJob inserts a queued job and returns it with its id.
func (s *Store) CreateJob(ctx context.Context, j Job) (Job, error) {
	j.CreatedAt = Now()
	j.Status = StatusQueued
	res, err := s.db.ExecContext(ctx, `INSERT INTO jobs
		(kind, trigger_kind, actor, domain, ecc, force, status, exit_code, summary, log_path, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		j.Kind, j.Trigger, j.Actor, j.Domain, b2i(j.ECC), b2i(j.Force), j.Status, 0, "", "", ts(j.CreatedAt))
	if err != nil {
		return j, err
	}
	j.ID, err = res.LastInsertId()
	return j, err
}

// StartJob marks a job running.
func (s *Store) StartJob(ctx context.Context, id int64, logPath string) error {
	now := Now()
	_, err := s.db.ExecContext(ctx, `UPDATE jobs SET status=?, started_at=?, log_path=? WHERE id=?`,
		StatusRunning, ts(now), logPath, id)
	return err
}

// FinishJob records the terminal state.
func (s *Store) FinishJob(ctx context.Context, id int64, status string, exitCode int, summary string) error {
	now := Now()
	_, err := s.db.ExecContext(ctx, `UPDATE jobs SET status=?, exit_code=?, summary=?, finished_at=? WHERE id=?`,
		status, exitCode, summary, ts(now), id)
	return err
}

// AppendSummary extends a job summary (used while a job is running).
func (s *Store) AppendSummary(ctx context.Context, id int64, text string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE jobs SET summary=? WHERE id=?`, text, id)
	return err
}

const jobCols = `id, kind, trigger_kind, actor, domain, ecc, force, status, exit_code, summary, log_path, created_at, started_at, finished_at`

func scanJob(row interface{ Scan(...any) error }) (Job, error) {
	var j Job
	var ecc, force int
	var created string
	var started, finished sql.NullString
	err := row.Scan(&j.ID, &j.Kind, &j.Trigger, &j.Actor, &j.Domain, &ecc, &force, &j.Status,
		&j.ExitCode, &j.Summary, &j.LogPath, &created, &started, &finished)
	if err != nil {
		return j, err
	}
	j.ECC = ecc != 0
	j.Force = force != 0
	j.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	j.StartedAt = parseTS(started)
	j.FinishedAt = parseTS(finished)
	return j, nil
}

// GetJob returns one job.
func (s *Store) GetJob(ctx context.Context, id int64) (Job, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE id=?`, id)
	return scanJob(row)
}

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// ListJobs returns jobs newest first. kind and status filter when non-empty;
// domain filters by substring.
func (s *Store) ListJobs(ctx context.Context, kind, status, domain string, limit, offset int) ([]Job, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `SELECT ` + jobCols + ` FROM jobs WHERE 1=1`
	var args []any
	if kind != "" {
		query += ` AND kind=?`
		args = append(args, kind)
	}
	if status != "" {
		query += ` AND status=?`
		args = append(args, status)
	}
	if domain != "" {
		query += ` AND domain LIKE ?`
		args = append(args, "%"+domain+"%")
	}
	query += ` ORDER BY id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// CountJobs returns the number of matching rows.
func (s *Store) CountJobs(ctx context.Context, kind, status, domain string) (int, error) {
	query := `SELECT COUNT(*) FROM jobs WHERE 1=1`
	var args []any
	if kind != "" {
		query += ` AND kind=?`
		args = append(args, kind)
	}
	if status != "" {
		query += ` AND status=?`
		args = append(args, status)
	}
	if domain != "" {
		query += ` AND domain LIKE ?`
		args = append(args, "%"+domain+"%")
	}
	var n int
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&n)
	return n, err
}

// RecentJobs returns the newest n jobs.
func (s *Store) RecentJobs(ctx context.Context, n int) ([]Job, error) {
	return s.ListJobs(ctx, "", "", "", n, 0)
}

// LastJobOfKind returns the newest job of one kind, or ErrNotFound.
func (s *Store) LastJobOfKind(ctx context.Context, kind string) (Job, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE kind=? ORDER BY id DESC LIMIT 1`, kind)
	j, err := scanJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return j, ErrNotFound
	}
	return j, err
}

// MarkStaleJobsFailed closes jobs left running by a crash, so the history does
// not show a job as running forever.
func (s *Store) MarkStaleJobsFailed(ctx context.Context, reason string) (int64, error) {
	now := Now()
	res, err := s.db.ExecContext(ctx, `UPDATE jobs SET status=?, summary=?, finished_at=? WHERE status IN (?,?)`,
		StatusFailed, reason, ts(now), StatusRunning, StatusQueued)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// --- DNS providers ---------------------------------------------------------

// UpsertProvider stores a provider credential descriptor (names only).
func (s *Store) UpsertProvider(ctx context.Context, p DNSProvider) error {
	p.UpdatedAt = Now()
	_, err := s.db.ExecContext(ctx, `INSERT INTO dns_providers (hook, title, site, keys, note, updated_at)
		VALUES (?,?,?,?,?,?)
		ON CONFLICT(hook) DO UPDATE SET title=excluded.title, site=excluded.site,
		keys=excluded.keys, note=excluded.note, updated_at=excluded.updated_at`,
		p.Hook, p.Title, p.Site, joinKeys(p.Keys), p.Note, ts(p.UpdatedAt))
	return err
}

// ListProviders returns configured providers.
func (s *Store) ListProviders(ctx context.Context) ([]DNSProvider, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT hook, title, site, keys, note, updated_at FROM dns_providers ORDER BY hook`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DNSProvider
	for rows.Next() {
		var p DNSProvider
		var keys, updated string
		if err := rows.Scan(&p.Hook, &p.Title, &p.Site, &keys, &p.Note, &updated); err != nil {
			return nil, err
		}
		p.Keys = splitKeys(keys)
		p.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetProvider returns one provider or ErrNotFound.
func (s *Store) GetProvider(ctx context.Context, hook string) (DNSProvider, error) {
	var p DNSProvider
	var keys, updated string
	err := s.db.QueryRowContext(ctx, `SELECT hook, title, site, keys, note, updated_at FROM dns_providers WHERE hook=?`, hook).
		Scan(&p.Hook, &p.Title, &p.Site, &keys, &p.Note, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	if err != nil {
		return p, err
	}
	p.Keys = splitKeys(keys)
	p.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return p, nil
}

// DeleteProvider removes a provider row.
func (s *Store) DeleteProvider(ctx context.Context, hook string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM dns_providers WHERE hook=?`, hook)
	return err
}

// --- settings --------------------------------------------------------------

// GetSetting returns a stored setting or ErrNotFound.
func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return v, err
}

// SetSetting writes a setting.
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES (?,?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		key, value, ts(Now()))
	return err
}

// DeleteSetting removes an override.
func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key=?`, key)
	return err
}

// AllSettings returns every stored setting.
func (s *Store) AllSettings(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// --- notifications ---------------------------------------------------------

// AddNotification records a push attempt.
func (s *Store) AddNotification(ctx context.Context, n Notification) error {
	if n.CreatedAt.IsZero() {
		n.CreatedAt = Now()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO notifications (job_id, domain, event, provider, status, detail, created_at)
		VALUES (?,?,?,?,?,?,?)`,
		n.JobID, n.Domain, n.Event, n.Provider, n.Status, n.Detail, ts(n.CreatedAt))
	return err
}

// ListNotifications returns the newest notifications.
func (s *Store) ListNotifications(ctx context.Context, limit int) ([]Notification, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, job_id, domain, event, provider, status, detail, created_at
		FROM notifications ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Notification
	for rows.Next() {
		var n Notification
		var created string
		if err := rows.Scan(&n.ID, &n.JobID, &n.Domain, &n.Event, &n.Provider, &n.Status, &n.Detail, &created); err != nil {
			return nil, err
		}
		n.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		out = append(out, n)
	}
	return out, rows.Err()
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func joinKeys(keys []string) string {
	clean := make([]string, 0, len(keys))
	for _, k := range keys {
		if k = strings.TrimSpace(k); k != "" {
			clean = append(clean, k)
		}
	}
	return strings.Join(clean, ",")
}

func splitKeys(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// ActiveJobForDomain returns a queued or running job for exactly this
// certificate, so the UI can refuse to start a second operation on it.
func (s *Store) ActiveJobForDomain(ctx context.Context, domain string, ecc bool) (Job, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+jobCols+` FROM jobs
		WHERE domain=? AND ecc=? AND status IN (?,?) ORDER BY id DESC LIMIT 1`,
		domain, b2i(ecc), StatusQueued, StatusRunning)
	j, err := scanJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return j, ErrNotFound
	}
	return j, err
}

// JobsForDomain returns the newest jobs for exactly this domain.
func (s *Store) JobsForDomain(ctx context.Context, domain string, limit int) ([]Job, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+jobCols+` FROM jobs WHERE domain=? ORDER BY id DESC LIMIT ?`, domain, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}
