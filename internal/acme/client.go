// Package acme wraps the local acme.sh installation.
//
// acme.sh is the single source of truth: certificates, their configuration and
// their renewal schedule all live in its home directory, and every change goes
// through the acme.sh executable. Nothing here parses or rewrites certificate
// state on its own.
package acme

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ExitSkipped is acme.sh's RENEW_SKIP return code: the certificate is not due
// for renewal yet.
const ExitSkipped = 2

// Client drives one acme.sh installation.
type Client struct {
	Home    string
	Command string
	LogFile string
	Timeout time.Duration
	// AliDNSBase and CloudflareBase are overridable for tests.
	AliDNSBase     string
	CloudflareBase string
	// Env is appended to the process environment for every invocation, e.g.
	// DNS provider credentials.
	Env []string

	mu sync.Mutex // serialize invocations: one acme.sh run at a time
}

// Cert is one entry of `acme.sh --list --listraw`, enriched from disk.
type Cert struct {
	Domain     string    `json:"domain"`
	KeyLength  string    `json:"key_length"`
	ECC        bool      `json:"ecc"`
	SANs       []string  `json:"sans"`
	CA         string    `json:"ca"`
	Created    time.Time `json:"created"`
	RenewAt    time.Time `json:"renew_at"`
	CreatedRaw string    `json:"created_raw"`
	RenewRaw   string    `json:"renew_raw"`

	// From the certificate itself.
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Issuer    string    `json:"issuer"`
	Serial    string    `json:"serial"`
	Names     []string  `json:"names"`
	// DNSHook is the acme.sh hook recorded in Le_Webroot, e.g. dns_cf. It is
	// what renewals keep using, so it is the provider a certificate actually
	// depends on.
	DNSHook string `json:"dns_hook,omitempty"`
	// Dir is the certificate directory inside the acme.sh home.
	Dir string `json:"-"`
	// DetailError records why the certificate could not be parsed; the list
	// still shows the acme.sh view in that case.
	DetailError string `json:"detail_error,omitempty"`
}

// DaysLeft returns whole days until NotAfter (negative when expired).
func (c Cert) DaysLeft(now time.Time) int {
	if c.NotAfter.IsZero() {
		return 0
	}
	return int(c.NotAfter.Sub(now).Hours() / 24)
}

// Expired reports whether NotAfter is in the past.
func (c Cert) Expired(now time.Time) bool {
	return !c.NotAfter.IsZero() && now.After(c.NotAfter)
}

// ExpiringSoon reports whether the certificate expires within days.
func (c Cert) ExpiringSoon(now time.Time, days int) bool {
	return !c.NotAfter.IsZero() && !c.Expired(now) && c.DaysLeft(now) <= days
}

// Key returns the directory suffix component: "ecc" or "".
func (c Cert) Key() string {
	if c.ECC {
		return "ecc"
	}
	return ""
}

// ID is a stable identifier used in URLs: domain plus key type.
func (c Cert) ID() string {
	if c.ECC {
		return c.Domain + "/ecc"
	}
	return c.Domain
}

// FileInfo describes one file in a certificate directory.
type FileInfo struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
}

// IssueRequest is a new-certificate form.
type IssueRequest struct {
	Domain    string
	AltNames  []string
	KeyLength string
	Server    string
	DNSHook   string
	// Force re-issues even when acme.sh would report the domains unchanged.
	// Changing the DNS hook needs it: the hook is recorded per certificate and
	// only a new order rewrites Le_Webroot.
	Force bool
	// Env carries provider credentials for this run.
	Env []string
}

// Result is the outcome of one acme.sh invocation.
type Result struct {
	Args     []string
	Output   string
	ExitCode int
	Err      error
	Duration time.Duration
	// Skipped is set when acme.sh reported "not due" (exit code 2).
	Skipped bool
}

// NewClient returns a client for an acme.sh home.
func NewClient(home, command, logFile string, timeout time.Duration) *Client {
	if command == "" {
		command = filepath.Join(home, "acme.sh")
	}
	return &Client{
		Home: home, Command: command, LogFile: logFile, Timeout: timeout,
		AliDNSBase:     "https://alidns.aliyuncs.com/",
		CloudflareBase: "https://api.cloudflare.com/client/v4",
	}
}

// baseArgs are the read-only invocation arguments. No --log here on purpose:
// acme.sh persists --log into account.conf, and reading a certificate list must
// not rewrite the user's configuration.
func (c *Client) baseArgs() []string {
	return []string{"--home", c.Home}
}

// mutateArgs add --log for commands that change certificate state, so a panel
// run lands in the same log the Logs page shows.
func (c *Client) mutateArgs() []string {
	args := c.baseArgs()
	if c.LogFile != "" {
		args = append(args, "--log", c.LogFile)
	}
	return args
}

// Run executes acme.sh with the given arguments. Output is combined stdout and
// stderr; a non-zero exit code is returned in Result, not as an error, so call
// sites can distinguish a skip from a transport failure.
func (c *Client) Run(ctx context.Context, extraEnv []string, args ...string) Result {
	return c.run(ctx, c.baseArgs(), extraEnv, args...)
}

// RunMutating is Run with --log added.
func (c *Client) RunMutating(ctx context.Context, extraEnv []string, args ...string) Result {
	return c.run(ctx, c.mutateArgs(), extraEnv, args...)
}

func (c *Client) run(ctx context.Context, base, extraEnv []string, args ...string) Result {
	c.mu.Lock()
	defer c.mu.Unlock()

	full := append(base, args...)
	r := Result{Args: full}
	start := time.Now()
	defer func() { r.Duration = time.Since(start) }()

	runCtx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, c.Command, full...)
	cmd.Env = append(os.Environ(), c.Env...)
	cmd.Env = append(cmd.Env, extraEnv...)
	// acme.sh is shell, and the user's locale would otherwise put localized
	// timestamps into the log and error messages we surface.
	cmd.Env = append(cmd.Env, "LC_ALL=C", "LANG=C")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	cmd.WaitDelay = 5 * time.Second

	err := cmd.Run()
	r.Output = out.String()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			r.ExitCode = exitErr.ExitCode()
			r.Skipped = r.ExitCode == ExitSkipped
			r.Err = nil
		} else {
			r.ExitCode = -1
			r.Err = err
			r.Output += "\n" + err.Error()
		}
	}
	return r
}

// List returns every certificate acme.sh knows about.
func (c *Client) List(ctx context.Context) ([]Cert, error) {
	res := c.Run(ctx, nil, "--list", "--listraw")
	if res.Err != nil {
		return nil, res.Err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("acme.sh --list failed (exit %d): %s", res.ExitCode, firstLines(res.Output, 5))
	}
	certs, err := ParseList(res.Output)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	for i := range certs {
		c.Enrich(&certs[i], now)
	}
	sort.Slice(certs, func(i, j int) bool {
		if certs[i].Domain != certs[j].Domain {
			return certs[i].Domain < certs[j].Domain
		}
		return certs[i].KeyLength < certs[j].KeyLength
	})
	return certs, nil
}

// Find locates one certificate by domain and key type.
func (c *Client) Find(ctx context.Context, domain string, ecc bool) (Cert, error) {
	all, err := c.List(ctx)
	if err != nil {
		return Cert{}, err
	}
	for _, cert := range all {
		if cert.Domain == domain && cert.ECC == ecc {
			return cert, nil
		}
	}
	return Cert{}, fmt.Errorf("certificate %s not found", domain)
}

// ParseList parses `acme.sh --list --listraw` output.
func ParseList(output string) ([]Cert, error) {
	var certs []Cert
	lines := strings.Split(strings.TrimSpace(output), "\n")
	for i, line := range lines {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "|")
		if i == 0 && len(fields) > 0 && fields[0] == "Main_Domain" {
			continue
		}
		if len(fields) != 7 {
			return nil, fmt.Errorf("unexpected acme.sh --list line: %q", line)
		}
		cert := Cert{
			Domain:     fields[0],
			KeyLength:  strings.Trim(fields[1], `"`),
			CA:         fields[4],
			CreatedRaw: fields[5],
			RenewRaw:   fields[6],
		}
		cert.ECC = strings.HasPrefix(cert.KeyLength, "ec-")
		if san := strings.TrimSpace(fields[2]); san != "" && san != "no" {
			for _, s := range strings.Split(san, ",") {
				if s = strings.TrimSpace(s); s != "" {
					cert.SANs = append(cert.SANs, s)
				}
			}
		}
		cert.Created = parseACMEListTime(cert.CreatedRaw)
		cert.RenewAt = parseACMEListTime(cert.RenewRaw)
		certs = append(certs, cert)
	}
	return certs, nil
}

func parseACMEListTime(raw string) time.Time {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05Z"} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t
		}
	}
	return time.Time{}
}

// Enrich adds the certificate directory, the parsed X.509 details and the
// acme.sh per-domain configuration.
func (c *Client) Enrich(cert *Cert, now time.Time) {
	cert.Dir = c.CertDir(cert.Domain, cert.ECC)
	if conf, err := c.Conf(cert.Domain, cert.ECC); err == nil {
		cert.DNSHook = conf["Le_Webroot"]
	}
	pemPath := filepath.Join(cert.Dir, "fullchain.cer")
	if data, err := os.ReadFile(pemPath); err == nil {
		if parsed, err := ParseLeafLet(data); err == nil {
			cert.NotBefore = parsed.NotBefore
			cert.NotAfter = parsed.NotAfter
			cert.Issuer = parsed.Issuer.String()
			cert.Serial = parsed.SerialNumber.Text(16)
			cert.Names = parsed.DNSNames
			if len(cert.Names) == 0 {
				cert.Names = []string{parsed.Subject.CommonName}
			}
		} else {
			cert.DetailError = err.Error()
		}
	} else {
		cert.DetailError = err.Error()
	}
	_ = now
}

// CertDir is the on-disk directory for one certificate.
func (c *Client) CertDir(domain string, ecc bool) string {
	dir := filepath.Join(c.Home, domain)
	if ecc {
		dir = filepath.Join(c.Home, domain+"_ecc")
	}
	return dir
}

// ParseLeafLet parses the first certificate in a PEM bundle.
func ParseLeafLet(data []byte) (*x509.Certificate, error) {
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, errors.New("no certificate found in PEM bundle")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		return cert, nil
	}
}

// Conf returns the acme.sh per-domain configuration (Le_* key/value pairs).
func (c *Client) Conf(domain string, ecc bool) (map[string]string, error) {
	path := filepath.Join(c.CertDir(domain, ecc), domain+".conf")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseConf(string(raw)), nil
}

// ParseConf parses the shell-style key='value' config acme.sh writes.
func ParseConf(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '\'' || value[0] == '"') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		out[strings.TrimSpace(key)] = value
	}
	return out
}

// Files lists the entries of a certificate directory, newest names first.
func (c *Client) Files(cert Cert) ([]FileInfo, error) {
	entries, err := os.ReadDir(cert.Dir)
	if err != nil {
		return nil, err
	}
	var files []FileInfo
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, FileInfo{Name: e.Name(), Size: info.Size(), ModTime: info.ModTime()})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	return files, nil
}

// FilePath validates a download name inside the certificate directory. The
// allow-list is the files acme.sh itself writes; anything else is refused,
// which also rules out path traversal.
func (c *Client) FilePath(domain string, ecc bool, name string) (string, error) {
	if name != filepath.Base(name) || strings.Contains(name, "..") {
		return "", errors.New("invalid file name")
	}
	allowed := map[string]bool{
		"fullchain.cer":      true,
		"ca.cer":             true,
		domain + ".cer":      true,
		domain + ".key":      true,
		domain + ".csr":      true,
		domain + ".csr.conf": true,
		domain + ".conf":     true,
	}
	if !allowed[name] {
		return "", errors.New("file is not part of the certificate")
	}
	dir := c.CertDir(domain, ecc)
	p := filepath.Join(dir, name)
	if _, err := os.Stat(p); err != nil {
		return "", err
	}
	return p, nil
}

// Issue starts a new certificate order.
func (c *Client) Issue(ctx context.Context, req IssueRequest) Result {
	args := []string{"--issue", "--dns", req.DNSHook, "-d", req.Domain}
	for _, san := range req.AltNames {
		args = append(args, "-d", san)
	}
	if req.KeyLength != "" {
		args = append(args, "--keylength", req.KeyLength)
	}
	if req.Server != "" {
		args = append(args, "--server", req.Server)
	}
	if req.Force {
		args = append(args, "--force")
	}
	return c.RunMutating(ctx, req.Env, args...)
}

// Renew renews one certificate. acme.sh itself decides whether it is due; force
// skips the "next renewal time" guard.
func (c *Client) Renew(ctx context.Context, domain string, ecc, force bool, env []string) Result {
	args := []string{"--renew", "-d", domain}
	if ecc {
		args = append(args, "--ecc")
	}
	if force {
		args = append(args, "--force")
	}
	return c.RunMutating(ctx, env, args...)
}

// Remove forgets a certificate (the files stay on disk; acme.sh renames the
// config to .removed).
func (c *Client) Remove(ctx context.Context, domain string, ecc bool) Result {
	args := []string{"--remove", "-d", domain}
	if ecc {
		args = append(args, "--ecc")
	}
	return c.RunMutating(ctx, nil, args...)
}

// Version returns the acme.sh version banner.
func (c *Client) Version(ctx context.Context) string {
	res := c.Run(ctx, nil, "--version")
	if res.Err != nil || res.ExitCode != 0 {
		return "unknown"
	}
	lines := strings.Split(strings.TrimSpace(res.Output), "\n")
	if len(lines) > 1 {
		return strings.TrimSpace(lines[len(lines)-1])
	}
	return strings.TrimSpace(res.Output)
}

// --- DNS hooks -------------------------------------------------------------

// DNSOption is one credential a DNS hook documents in its info block.
type DNSOption struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// DNSHook is a dnsapi script shipped with acme.sh.
type DNSHook struct {
	Name    string      `json:"name"` // e.g. dns_ali
	Title   string      `json:"title"`
	Site    string      `json:"site"`
	Docs    string      `json:"docs"`
	Options []DNSOption `json:"options"`
}

var infoBlock = regexp.MustCompile(`(?s)dns_([A-Za-z0-9_]+)_info='(.*?)'\n`)

// DNSHooks discovers the hooks under <home>/dnsapi. Results are cached for five
// minutes; the directory only changes when acme.sh is upgraded.
func (c *Client) DNSHooks() ([]DNSHook, error) {
	dir := filepath.Join(c.Home, "dnsapi")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	hooks := make([]DNSHook, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, "dns_") || !strings.HasSuffix(name, ".sh") {
			continue
		}
		hook := DNSHook{Name: strings.TrimSuffix(name, ".sh")}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err == nil {
			if m := infoBlock.FindSubmatch(raw); m != nil && hmatch(hook.Name, string(m[1])) {
				hook = parseInfo(hook.Name, string(m[2]))
			}
		}
		if hook.Title == "" {
			hook.Title = hook.Name
		}
		hooks = append(hooks, hook)
	}
	sort.Slice(hooks, func(i, j int) bool { return hooks[i].Name < hooks[j].Name })
	return hooks, nil
}

func hmatch(want, got string) bool {
	return want == "dns_"+got
}

func parseInfo(name, block string) DNSHook {
	hook := DNSHook{Name: name}
	for _, line := range strings.Split(block, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		switch {
		case hook.Title == "":
			hook.Title = line
		case strings.HasPrefix(line, "Site:"):
			hook.Site = strings.TrimSpace(strings.TrimPrefix(line, "Site:"))
		case strings.HasPrefix(line, "Domains:"):
			// Extra info line in acme.sh's info block; not a credential.
		case strings.HasPrefix(line, "Docs:"):
			hook.Docs = strings.TrimSpace(strings.TrimPrefix(line, "Docs:"))
		case strings.HasPrefix(line, "Options:"), strings.HasPrefix(line, "OptionsAlt:"):
			// Both the primary and the alternative credential set of a hook.
		default:
			fields := strings.SplitN(line, " ", 2)
			opt := DNSOption{Name: fields[0]}
			if len(fields) > 1 {
				opt.Description = strings.TrimSpace(fields[1])
			}
			hook.Options = append(hook.Options, opt)
		}
	}
	return hook
}

// HasDNSHook reports whether a hook script exists.
func (c *Client) HasDNSHook(name string) bool {
	if name == "" || name != path.Base(name) || !strings.HasPrefix(name, "dns_") {
		return false
	}
	info, err := os.Stat(filepath.Join(c.Home, "dnsapi", name+".sh"))
	return err == nil && info.Mode().IsRegular()
}

// AccountConfCredentials lists the credential keys acme.sh already stores in
// account.conf ("SAVED_Ali_Key" -> "Ali_Key"). Values are never returned.
func (c *Client) AccountConfCredentials() map[string]bool {
	out := map[string]bool{}
	raw, err := os.ReadFile(filepath.Join(c.Home, "account.conf"))
	if err != nil {
		return out
	}
	for key := range ParseConf(string(raw)) {
		if strings.HasPrefix(key, "SAVED_") {
			out[strings.TrimPrefix(key, "SAVED_")] = true
			continue
		}
		if strings.ContainsAny(key, "_-") && !isNonSecretAccountKey(key) {
			out[key] = true
		}
	}
	return out
}

func isNonSecretAccountKey(key string) bool {
	switch key {
	case "ACCOUNT_EMAIL", "UPGRADE_HASH", "USER_PATH", "DEFAULT_ACME_SERVER", "LOG_FILE", "LOG_LEVEL",
		"NO_TIMESTAMP", "AUTO_UPGRADE", "NOTIFY_HOOK", "NOTIFY_LEVEL", "NOTIFY_MODE", "NOTIFY_SOURCE",
		"SYS_LOG", "ACCOUNT_KEY_PATH", "CERT_HOME", "ACCOUNT_CONF_PATH", "CERT_KEY_PATH":
		return true
	}
	return strings.HasSuffix(key, "_PATH") || strings.HasSuffix(key, "_EMAIL")
}

// AccountConfValues returns the credential values acme.sh stores in
// account.conf for the given names (SAVED_<name> or <name>). Used once by the
// import action; the values are written to the panel's 0600 secret store.
func (c *Client) AccountConfValues(names []string) map[string]string {
	out := map[string]string{}
	raw, err := os.ReadFile(filepath.Join(c.Home, "account.conf"))
	if err != nil {
		return out
	}
	values := ParseConf(string(raw))
	for _, name := range names {
		if v := values["SAVED_"+name]; v != "" {
			out[name] = v
			continue
		}
		if v := values[name]; v != "" {
			out[name] = v
		}
	}
	return out
}

// --- DNS provider test -----------------------------------------------------

// dnsTestScript writes one TXT record through a dnsapi hook, waits for it to be
// visible through DNS-over-HTTPS (the same check acme.sh uses before issuing),
// and removes it again. It sources acme.sh for its helper functions; the
// credentials arrive in the environment from the caller.
const dnsTestScript = `home=$1; hook=$2; record=$3; token=$4; wait_seconds=${5:-120}
export _SCRIPT_HOME="$home"
export LE_WORKING_DIR="$home"
saved=("$@")
set --
. "$home/acme.sh" >/dev/null 2>&1
set -- "${saved[@]}"
_initpath >/dev/null 2>&1
hook_file="$home/dnsapi/$hook.sh"
if [ ! -f "$hook_file" ]; then
  echo "FAILED: hook script not found: $hook_file"
  exit 2
fi
. "$hook_file" >/dev/null 2>&1
# Surface the provider's own error when a hook swallows it (acme.sh's
# "get root" loop reports failures only through _debug2). Only response
# bodies are captured - never request headers.
_provider_response="$(mktemp)"
_debug2() {
  if [ "$1" = "response" ] && [ -n "${2:-}" ]; then
    printf '%s\n' "$2" | cut -c1-1000 >>"$_provider_response"
  fi
  return 0
}
add="${hook}_add"
rm="${hook}_rm"
if ! type "$add" >/dev/null 2>&1; then
  echo "FAILED: $hook does not define $add"
  exit 2
fi
if ! type "$rm" >/dev/null 2>&1; then
  echo "FAILED: $hook does not define $rm"
  exit 2
fi
if ! "$add" "$record" "$token"; then
  echo "FAILED: $hook could not create $record"
  if [ -s "$_provider_response" ]; then
    echo "provider response (last): $(tail -n 1 "$_provider_response")"
  fi
  rm -f "$_provider_response"
  exit 3
fi
rm -f "$_provider_response"
echo "created TXT record $record"
ok=0
end=$(( $(date +%s) + wait_seconds ))
while [ "$(date +%s)" -lt "$end" ]; do
  if __check_txt "$record" "$record" "$token" >/dev/null 2>&1; then
    ok=1
    break
  fi
  echo "waiting for $record to resolve over DNS-over-HTTPS..."
  sleep 5
done
"$rm" "$record" "$token" >/dev/null 2>&1
if [ "$ok" -eq 1 ]; then
  echo "verified $record and removed it"
  exit 0
fi
echo "FAILED: $record did not become visible within ${wait_seconds}s (removal attempted)"
exit 4
`

// TestDNSHook checks one provider's credentials by creating a TXT record,
// waiting until it resolves publicly, and deleting it. It never talks to the
// ACME server.
func (c *Client) TestDNSRecord(ctx context.Context, hook, record, token string, extraEnv []string, wait time.Duration) Result {
	c.mu.Lock()
	defer c.mu.Unlock()

	r := Result{}
	start := time.Now()
	defer func() { r.Duration = time.Since(start) }()

	runCtx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	args := []string{"-c", dnsTestScript, "dns-test", c.Home, hook, record, token, strconv.Itoa(int(wait.Seconds()))}
	cmd := exec.CommandContext(runCtx, "bash", args...)
	cmd.Env = append(os.Environ(), c.Env...)
	cmd.Env = append(cmd.Env, extraEnv...)
	cmd.Env = append(cmd.Env, "LC_ALL=C", "LANG=C")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	cmd.WaitDelay = 5 * time.Second

	r.Args = []string{"dns-test", c.Home, hook, record}
	err := cmd.Run()
	r.Output = out.String()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			r.ExitCode = exitErr.ExitCode()
		} else {
			r.ExitCode = -1
			r.Err = err
			r.Output += "\n" + err.Error()
		}
	}
	return r
}

// --- Log file --------------------------------------------------------------

// TailLog returns the last lines of a text file, optionally filtered by a
// case-insensitive substring. It reads backwards in chunks so a large acme.sh
// log does not have to be loaded whole.
func TailLog(path string, lines int, filter string) ([]string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	const chunk = 64 << 10
	var buf []byte
	offset := info.Size()
	needle := strings.ToLower(strings.TrimSpace(filter))
	for offset > 0 && len(buf) < 8<<20 {
		readSize := int64(chunk)
		if offset < readSize {
			readSize = offset
		}
		offset -= readSize
		part := make([]byte, readSize)
		if _, err := f.ReadAt(part, offset); err != nil {
			return nil, info.Size(), err
		}
		buf = append(part, buf...)
		if needle == "" && bytes.Count(buf, []byte("\n")) > lines+1 {
			break
		}
		if needle != "" && len(buf) > 4<<20 {
			break
		}
	}
	if filter == "" && lines > 0 {
		raw := strings.Split(strings.TrimRight(string(buf), "\n"), "\n")
		if len(raw) > lines {
			raw = raw[len(raw)-lines:]
		}
		return raw, info.Size(), nil
	}
	raw := strings.Split(strings.TrimRight(string(buf), "\n"), "\n")
	var out []string
	for i := len(raw) - 1; i >= 0 && len(out) < lines; i-- {
		if needle == "" || strings.Contains(strings.ToLower(raw[i]), needle) {
			out = append(out, raw[i])
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, info.Size(), nil
}

// RotateLog renames the log to .1 (shifting .1 -> .2 -> .3) when it is larger
// than max bytes. acme.sh opens the file per write, so this is safe.
func RotateLog(path string, max int64) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if info.Size() < max {
		return false, nil
	}
	for i := 3; i >= 1; i-- {
		src := path
		if i > 1 {
			src = fmt.Sprintf("%s.%d", path, i-1)
		}
		dst := fmt.Sprintf("%s.%d", path, i)
		if _, err := os.Stat(src); err != nil {
			continue
		}
		_ = os.Rename(src, dst)
	}
	return true, nil
}

func firstLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, " | ")
}

// ParseDays converts a size in bytes to a human string.
func HumanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + " B"
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}
