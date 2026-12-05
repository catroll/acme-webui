package acme

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const stubACME = `#!/usr/bin/env bash
_initpath() { return 0; }
__check_txt() { return ${CHECK_RESULT:-0}; }
`

func dnsTestHome(t *testing.T, checkResult string, hookScript string) string {
	t.Helper()
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "dnsapi"), 0o755); err != nil {
		t.Fatal(err)
	}
	acmeSh := strings.ReplaceAll(stubACME, "${CHECK_RESULT:-0}", checkResult)
	if err := os.WriteFile(filepath.Join(home, "acme.sh"), []byte(acmeSh), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "dnsapi", "dns_test.sh"), []byte(hookScript), 0o644); err != nil {
		t.Fatal(err)
	}
	return home
}

func TestTestDNSRecordSuccess(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "marker")
	home := dnsTestHome(t, "0", `#!/usr/bin/env bash
dns_test_add() { echo "add $1 $2"; touch "$MARKER.add"; return 0; }
dns_test_rm() { echo "remove $1"; touch "$MARKER.rm"; return 0; }
`)
	c := NewClient(home, filepath.Join(home, "acme.sh"), "", 10*time.Second)
	res := c.TestDNSRecord(context.Background(), "dns_test", "_acme-challenge.example.com", "token-123", []string{"MARKER=" + marker}, 2*time.Second)
	if res.ExitCode != 0 || res.Err != nil {
		t.Fatalf("exit=%d err=%v output=%s", res.ExitCode, res.Err, res.Output)
	}
	if !strings.Contains(res.Output, "created TXT record _acme-challenge.example.com") ||
		!strings.Contains(res.Output, "verified _acme-challenge.example.com and removed it") {
		t.Errorf("output = %s", res.Output)
	}
	for _, suffix := range []string{".add", ".rm"} {
		if _, err := os.Stat(marker + suffix); err != nil {
			t.Errorf("hook %s was not called: %v", suffix, err)
		}
	}
}

func TestTestDNSRecordAddFails(t *testing.T) {
	home := dnsTestHome(t, "0", `#!/usr/bin/env bash
dns_test_add() {
  echo "dns_test: InvalidAccessKeyId.NotFound"
  _debug2 response '{"Code":"InvalidAccessKeyId.NotFound","Message":"Specified access key is not found."}'
  return 1
}
dns_test_rm() { echo "remove should not run"; return 0; }
`)
	c := NewClient(home, filepath.Join(home, "acme.sh"), "", 10*time.Second)
	res := c.TestDNSRecord(context.Background(), "dns_test", "_acme-challenge.example.com", "token", nil, time.Second)
	if res.ExitCode != 3 {
		t.Fatalf("exit=%d output=%s", res.ExitCode, res.Output)
	}
	if !strings.Contains(res.Output, "could not create") || !strings.Contains(res.Output, "InvalidAccessKeyId") {
		t.Errorf("output = %s", res.Output)
	}
	if !strings.Contains(res.Output, "provider response (last):") ||
		!strings.Contains(res.Output, "Specified access key is not found") {
		t.Errorf("provider response not surfaced: %s", res.Output)
	}
}

func TestTestDNSRecordNeverVisible(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "marker")
	home := dnsTestHome(t, "1", `#!/usr/bin/env bash
dns_test_add() { touch "$MARKER.add"; return 0; }
dns_test_rm() { touch "$MARKER.rm"; return 0; }
`)
	c := NewClient(home, filepath.Join(home, "acme.sh"), "", 30*time.Second)
	res := c.TestDNSRecord(context.Background(), "dns_test", "_acme-challenge.example.com", "token", []string{"MARKER=" + marker}, time.Second)
	if res.ExitCode != 4 {
		t.Fatalf("exit=%d output=%s", res.ExitCode, res.Output)
	}
	if !strings.Contains(res.Output, "did not become visible") {
		t.Errorf("output = %s", res.Output)
	}
	if _, err := os.Stat(marker + ".rm"); err != nil {
		t.Error("the record was not removed after a failed check")
	}
}

func TestTestDNSRecordMissingHook(t *testing.T) {
	home := dnsTestHome(t, "0", "")
	c := NewClient(home, filepath.Join(home, "acme.sh"), "", 10*time.Second)
	res := c.TestDNSRecord(context.Background(), "dns_missing", "_acme-challenge.example.com", "token", nil, time.Second)
	if res.ExitCode != 2 || !strings.Contains(res.Output, "hook script not found") {
		t.Errorf("exit=%d output=%s", res.ExitCode, res.Output)
	}
}
