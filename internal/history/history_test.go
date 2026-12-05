package history

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCreateUpdateAndPersist(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	job, err := s.Create(Job{Kind: "renew-cert", Trigger: "manual", Actor: "woody", Domain: "a.example"})
	if err != nil {
		t.Fatal(err)
	}
	if job.ID != 1 || job.Status != StatusQueued {
		t.Fatalf("job = %+v", job)
	}
	if _, err := s.Start(job.ID, s.LogPath(job.ID)); err != nil {
		t.Fatal(err)
	}
	finished, err := s.Finish(job.ID, StatusSkipped, 2, "not due")
	if err != nil {
		t.Fatal(err)
	}
	if finished.Status != StatusSkipped || finished.ExitCode != 2 || finished.FinishedAt == nil {
		t.Errorf("finished = %+v", finished)
	}
	if _, err := os.Stat(filepath.Join(dir, "jobs", "0000000001.json")); err != nil {
		t.Errorf("job file missing: %v", err)
	}

	// Reopen: the index and the next id survive a restart.
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	again, err := s2.Get(1)
	if err != nil {
		t.Fatal(err)
	}
	if again.Summary != "not due" || again.Status != StatusSkipped {
		t.Errorf("reloaded = %+v", again)
	}
	next, err := s2.Create(Job{Kind: "issue", Domain: "b.example"})
	if err != nil {
		t.Fatal(err)
	}
	if next.ID != 2 {
		t.Errorf("next id = %d, want 2", next.ID)
	}
}

func TestListFilterAndPaging(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		s.Create(Job{Kind: "renew-cert", Domain: "a.example"})
	}
	s.Create(Job{Kind: "issue", Domain: "b.example"})
	if _, err := s.Finish(1, StatusSuccess, 0, "ok"); err != nil {
		t.Fatal(err)
	}

	jobs, total, err := s.List("", "", "", 3, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != 6 || len(jobs) != 3 || jobs[0].ID != 6 {
		t.Errorf("list = %d/%d first=%d", len(jobs), total, jobs[0].ID)
	}
	page2, _, err := s.List("", "", "", 3, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(page2) != 3 || page2[0].ID != 3 {
		t.Errorf("page2 = %+v", page2)
	}
	issues, total, err := s.List("issue", "", "", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(issues) != 1 || issues[0].Domain != "b.example" {
		t.Errorf("issues = %+v", issues)
	}
	success, total, err := s.List("", StatusSuccess, "", 10, 0)
	if err != nil || total != 1 || len(success) != 1 || success[0].ID != 1 {
		t.Errorf("success = %+v (%v)", success, err)
	}
	byDomain, total, err := s.List("", "", "a.example", 10, 0)
	if err != nil || total != 5 || len(byDomain) != 5 {
		t.Errorf("domain = %d (%v)", total, err)
	}
}

func TestActiveForDomain(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	job, _ := s.Create(Job{Kind: "renew-cert", Domain: "a.example"})
	if _, err := s.ActiveForDomain("a.example", false); err != nil {
		t.Errorf("queued job not found: %v", err)
	}
	if _, err := s.ActiveForDomain("a.example", true); err == nil {
		t.Error("ecc flag must be part of the identity")
	}
	if _, err := s.ActiveForDomain("other.example", false); err == nil {
		t.Error("unexpected active job")
	}
	if _, err := s.Finish(job.ID, StatusSuccess, 0, "ok"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ActiveForDomain("a.example", false); err == nil {
		t.Error("finished job still counted as active")
	}
}

func TestMarkStale(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	queued, _ := s.Create(Job{Kind: "renew-cert", Domain: "a.example"})
	running, _ := s.Create(Job{Kind: "renew-cert", Domain: "b.example"})
	done, _ := s.Create(Job{Kind: "renew-cert", Domain: "c.example"})
	if _, err := s.Start(running.ID, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Finish(done.ID, StatusSuccess, 0, "ok"); err != nil {
		t.Fatal(err)
	}
	n, err := s.MarkStale("interrupted by a restart")
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("closed %d jobs, want 2", n)
	}
	for _, id := range []int64{queued.ID, running.ID} {
		job, _ := s.Get(id)
		if job.Status != StatusFailed || job.Summary != "interrupted by a restart" {
			t.Errorf("job %d = %+v", id, job)
		}
	}
	ok, _ := s.Get(done.ID)
	if ok.Status != StatusSuccess {
		t.Errorf("finished job was touched: %+v", ok)
	}
}

func TestNotifications(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Notifications(10); err != nil || len(got) != 0 {
		t.Fatalf("empty = %v (%v)", got, err)
	}
	base := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 4; i++ {
		err := s.AppendNotification(Notification{
			Domain: "a.example", Event: "renewed", Provider: "ntfy", Status: "sent",
			CreatedAt: base.Add(time.Duration(i) * time.Minute),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.Notifications(3)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d", len(got))
	}
	if !got[0].CreatedAt.Equal(base.Add(3 * time.Minute)) {
		t.Errorf("newest first expected, got %v", got[0].CreatedAt)
	}
	info, err := os.Stat(filepath.Join(s.Dir(), "notifications.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("notifications mode = %v", info.Mode().Perm())
	}
}

func TestMeta(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if v, err := s.Meta("schedule.last_run"); err != nil || v != "" {
		t.Fatalf("meta = %q (%v)", v, err)
	}
	if err := s.SetMeta("schedule.last_run", "2026-12-05T13:00:00Z"); err != nil {
		t.Fatal(err)
	}
	// Reopen reads it back.
	s2, err := Open(s.Dir())
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := s2.Meta("schedule.last_run"); v != "2026-12-05T13:00:00Z" {
		t.Errorf("meta = %q", v)
	}
}

func TestParseID(t *testing.T) {
	if _, err := ParseID("0"); err == nil {
		t.Error("0 accepted")
	}
	if _, err := ParseID("x"); err == nil {
		t.Error("text accepted")
	}
	if id, err := ParseID("42"); err != nil || id != 42 {
		t.Errorf("42 -> %d (%v)", id, err)
	}
}
