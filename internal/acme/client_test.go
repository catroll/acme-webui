package acme

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const listSample = `Main_Domain|KeyLength|SAN_Domains|Profile|CA|Created|Renew
d3v.cn|"2048"|*.d3v.cn||LetsEncrypt.org|2026-11-24T13:10:17Z|2026-12-23T13:10:17Z
learning.d3v.cn|"ec-256"|no||LetsEncrypt.org|2026-11-17T13:13:50Z|2026-12-16T13:13:50Z
`

func TestParseList(t *testing.T) {
	certs, err := ParseList(listSample)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 2 {
		t.Fatalf("got %d certs", len(certs))
	}
	rsa := certs[0]
	if rsa.Domain != "d3v.cn" || rsa.KeyLength != "2048" || rsa.ECC {
		t.Errorf("rsa cert = %+v", rsa)
	}
	if len(rsa.SANs) != 1 || rsa.SANs[0] != "*.d3v.cn" {
		t.Errorf("SANS = %v", rsa.SANs)
	}
	if rsa.RenewAt.IsZero() || rsa.RenewAt.Year() != 2026 {
		t.Errorf("renew time = %v", rsa.RenewAt)
	}
	ecc := certs[1]
	if !ecc.ECC || ecc.KeyLength != "ec-256" {
		t.Errorf("ecc cert = %+v", ecc)
	}
	if len(ecc.SANs) != 0 {
		t.Errorf("SANs should be empty for 'no': %v", ecc.SANs)
	}
	if ecc.ID() != "learning.d3v.cn/ecc" {
		t.Errorf("id = %q", ecc.ID())
	}
}

func TestParseListRejectsGarbage(t *testing.T) {
	if _, err := ParseList("not|enough"); err == nil {
		t.Fatal("expected an error")
	}
}

func TestParseConf(t *testing.T) {
	conf := ParseConf(`Le_Domain='d3v.cn'
Le_Alt='*.d3v.cn'
Le_Webroot="dns_ali"

# comment
LE_EMPTY=''
`)
	if conf["Le_Domain"] != "d3v.cn" || conf["Le_Alt"] != "*.d3v.cn" || conf["Le_Webroot"] != "dns_ali" {
		t.Errorf("conf = %v", conf)
	}
	if v, ok := conf["LE_EMPTY"]; !ok || v != "" {
		t.Errorf("empty value = %q (present %v)", v, ok)
	}
}

func TestTailLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "acme.sh.log")
	var b strings.Builder
	for i := 0; i < 100; i++ {
		b.WriteString("[line] entry ")
		b.WriteString(strings.Repeat("x", 20))
		b.WriteString("\n")
	}
	b.WriteString("[line] Renew: 'example.com'\n")
	b.WriteString("[line] dns_ali: InvalidAccessKeyId\n")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	lines, size, err := TailLog(path, 2, "")
	if err != nil {
		t.Fatal(err)
	}
	if size == 0 {
		t.Error("size not reported")
	}
	if len(lines) != 2 || !strings.Contains(lines[1], "InvalidAccessKeyId") {
		t.Errorf("tail = %v", lines)
	}
	filtered, _, err := TailLog(path, 10, "renew:")
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered) != 1 || !strings.Contains(filtered[0], "Renew: 'example.com'") {
		t.Errorf("filtered = %v", filtered)
	}
}

func TestRotateLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "acme.sh.log")
	for round := 0; round < 5; round++ {
		if err := os.WriteFile(path, []byte(strings.Repeat("a", 32)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		rotated, err := RotateLog(path, 16)
		if err != nil {
			t.Fatal(err)
		}
		if !rotated {
			t.Fatal("small log was not rotated")
		}
	}
	for _, name := range []string{"acme.sh.log.1", "acme.sh.log.2", "acme.sh.log.3"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s missing: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "acme.sh.log.4")); err == nil {
		t.Error("more than three archives are kept")
	}
	// A log below the limit is left alone.
	if err := os.WriteFile(path, []byte("tiny\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rotated, err := RotateLog(path, 1<<20)
	if err != nil || rotated {
		t.Errorf("rotated=%v err=%v", rotated, err)
	}
}

func TestDNSHooksOptionsAlt(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "dnsapi"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := `#!/usr/bin/bash
dns_cf_info='CloudFlare
Site: CloudFlare.com
Options:
 CF_Key API Key
 CF_Email Your account email
OptionsAlt:
 CF_Token API Token
 CF_Account_ID Account ID
'
`
	if err := os.WriteFile(filepath.Join(home, "dnsapi", "dns_cf.sh"), []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	hooks, err := NewClient(home, "", "", time.Minute).DNSHooks()
	if err != nil || len(hooks) != 1 {
		t.Fatalf("hooks = %+v (%v)", hooks, err)
	}
	names := make([]string, 0, len(hooks[0].Options))
	for _, opt := range hooks[0].Options {
		names = append(names, opt.Name)
	}
	want := []string{"CF_Key", "CF_Email", "CF_Token", "CF_Account_ID"}
	if len(names) != len(want) {
		t.Fatalf("options = %v, want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Errorf("options = %v, want %v", names, want)
		}
	}
	for _, name := range names {
		if strings.Contains(name, ":") {
			t.Errorf("marker leaked into options: %q", name)
		}
	}
}

func TestDNSHooks(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "dnsapi"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := `#!/usr/bin/bash
dns_ali_info='AlibabaCloud.com
Domains: Aliyun.com
Site: AlibabaCloud.com
Docs: github.com/acmesh-official/acme.sh/wiki/dnsapi#dns_ali
Options:
 Ali_Key API Key
 Ali_Secret API Secret
'
dns_ali_add() { :; }
`
	if err := os.WriteFile(filepath.Join(home, "dnsapi", "dns_ali.sh"), []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "dnsapi", "README.md"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := NewClient(home, "", "", time.Minute)
	hooks, err := c.DNSHooks()
	if err != nil {
		t.Fatal(err)
	}
	if len(hooks) != 1 {
		t.Fatalf("hooks = %+v", hooks)
	}
	hook := hooks[0]
	if hook.Name != "dns_ali" || hook.Title != "AlibabaCloud.com" || hook.Site != "AlibabaCloud.com" {
		t.Errorf("hook = %+v", hook)
	}
	if len(hook.Options) != 2 || hook.Options[0].Name != "Ali_Key" || hook.Options[0].Description != "API Key" {
		t.Errorf("options = %+v", hook.Options)
	}
	if !c.HasDNSHook("dns_ali") || c.HasDNSHook("dns_missing") || c.HasDNSHook("../dns_ali") {
		t.Error("HasDNSHook is not validating names")
	}
}

func TestFilePathAllowList(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "example.com_ecc")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fullchain.cer", "example.com.conf"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := NewClient(home, "", "", time.Minute)
	if _, err := c.FilePath("example.com", true, "fullchain.cer"); err != nil {
		t.Errorf("allowed file refused: %v", err)
	}
	if _, err := c.FilePath("example.com", true, "notes.txt"); err == nil {
		t.Error("an unrelated file was served")
	}
	if _, err := c.FilePath("example.com", true, "../example.com.conf"); err == nil {
		t.Error("path traversal was accepted")
	}
}

func TestAccountConfCredentials(t *testing.T) {
	home := t.TempDir()
	conf := `LOG_FILE='/x/acme.sh.log'
ACCOUNT_EMAIL='a@example.com'
SAVED_Ali_Key='k'
SAVED_Ali_Secret='s'
NOTIFY_HOOK='ntfy'
USER_PATH='/bin:/usr/bin'
`
	if err := os.WriteFile(filepath.Join(home, "account.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	c := NewClient(home, "", "", time.Minute)
	keys := c.AccountConfCredentials()
	for _, want := range []string{"Ali_Key", "Ali_Secret"} {
		if !keys[want] {
			t.Errorf("missing %s in %v", want, keys)
		}
	}
	for _, unwanted := range []string{"ACCOUNT_EMAIL", "NOTIFY_HOOK", "USER_PATH", "LOG_FILE"} {
		if keys[unwanted] {
			t.Errorf("%s should not count as a credential: %v", unwanted, keys)
		}
	}
	values := c.AccountConfValues([]string{"Ali_Key", "Ali_Secret", "Missing"})
	if values["Ali_Key"] != "k" || values["Ali_Secret"] != "s" {
		t.Errorf("values = %v", values)
	}
}

func TestHumanSize(t *testing.T) {
	cases := map[int64]string{10: "10 B", 2048: "2.0 KB", 5 << 20: "5.0 MB"}
	for in, want := range cases {
		if got := HumanSize(in); got != want {
			t.Errorf("HumanSize(%d) = %q, want %q", in, got, want)
		}
	}
}
