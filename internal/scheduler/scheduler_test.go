package scheduler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/robfig/cron/v3"
)

func TestCronParseAndNext(t *testing.T) {
	s := &Scheduler{loc: time.UTC, parser: cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)}
	s.spec = "10 21 * * *"
	if err := s.recompute(time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	next := s.next
	want := time.Date(2026, 12, 5, 21, 10, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Errorf("next = %v, want %v", next, want)
	}

	s.spec = "not a cron"
	if err := s.recompute(time.Now()); err == nil {
		t.Error("invalid cron was accepted")
	}
}

func TestHostCronEntries(t *testing.T) {
	dir := t.TempDir()
	script := `#!/usr/bin/env bash
cat <<'EOF'
# comment
0 4 * * * /usr/bin/backup
10 21 * * * "/home/catroll/.acme.sh"/acme.sh --cron --home "/home/catroll/.acme.sh" > /dev/null
*/15 * * * * /home/catroll/.acme.sh/acme.sh --cron
bad cron here please --cron acme.sh
EOF
`
	if err := os.WriteFile(filepath.Join(dir, "crontab"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	entries := HostCronEntries(time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC), time.UTC)
	if len(entries) != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[2].Err == "" {
		t.Errorf("the malformed entry did not report an error: %+v", entries[2])
	}
	if entries[0].Spec != "10 21 * * *" {
		t.Errorf("first entry %+v", entries[0])
	}
	if entries[0].Err != "" || entries[0].Next.Hour() != 21 || entries[0].Next.Minute() != 10 {
		t.Errorf("next = %v err=%q", entries[0].Next, entries[0].Err)
	}
	if entries[1].Spec != "*/15 * * * *" || entries[1].Next.Minute() != 15 {
		t.Errorf("second entry %+v", entries[1])
	}
	if !strings.Contains(entries[0].Line, "--cron") {
		t.Errorf("line = %q", entries[0].Line)
	}
}

func TestHostCronMissingCrontab(t *testing.T) {
	dir := t.TempDir()
	script := "#!/usr/bin/env bash\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "crontab"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if entries := HostCronEntries(time.Now(), time.UTC); len(entries) != 0 {
		t.Errorf("entries = %+v", entries)
	}
}
