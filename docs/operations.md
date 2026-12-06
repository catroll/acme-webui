# acme-webui - operations

Reference deployment notes. The panel has no database: one YAML configuration
file holds everything you can change from the UI, and job history is kept as
files under the state directory.

Read the security and cost review (section 7) before exposing the panel.

## 1. What runs where

| | Normal user (systemd --user) | root (system systemd) |
|---|---|---|
| Binary | `~/.local/bin/acme-webui` | `/usr/local/bin/acme-webui` |
| Config | `~/.config/acme-webui/config.yaml` (or `$XDG_CONFIG_HOME`) | `/etc/acme-webui/config.yaml` |
| State | `~/.local/state/acme-webui/` (or `$XDG_STATE_HOME`) | `/var/lib/acme-webui/` |
| Unit | `~/.config/systemd/user/acme-webui.service` | `/etc/systemd/system/acme-webui.service` |
| Service manager | `systemctl --user` | `systemctl` |
| acme.sh | `~/.acme.sh` of that user | `/root/.acme.sh` |

The state directory contains `jobs/` (one JSON file per job), `logs/` (one log
per job), `notifications.jsonl` and `meta.json` (last scheduled run). Nothing
else is stored by the panel: certificates and their configuration stay in the
acme.sh home and are never copied.

The default paths are chosen by the binary from its effective uid (`euid`), and
`scripts/install.sh` picks the matching unit. `-config` and
`ACME_WEBUI_CONFIG` override the config path; `state_dir` and
`ACME_WEBUI_STATE_DIR` override the state directory.

## 2. Install

```sh
./scripts/install.sh                       # current user, systemd --user
sudo ./scripts/install.sh                  # root, system-wide service
./scripts/install.sh --bin ./acme-webui    # skip the build, install a binary
./scripts/install.sh --dry-run             # print every action, change nothing
sudo ./scripts/install.sh --uninstall      # stop, disable and remove the unit
```

The installer:

1. builds `bin/acme-webui` unless `--bin` is given;
2. installs the binary and creates the state directory (0700);
3. copies `acme-webui.example.yaml` to the config path only when it is missing
   (mode 0600) and never overwrites an existing config;
4. renders `deploy/acme-webui.user.service` or `deploy/acme-webui.system.service`
   with the real paths, backing up a differing installed unit;
5. enables acme.sh's own log for the configured `acme.home` (backup + proof, see
   `scripts/enable-acme-log.sh`);
6. `daemon-reload`, `enable`, `restart` and a health check against `listen`.

Both units mount the system and the home directory read-only and leave only the
state directory and the acme.sh home writable. The root unit runs as root
because it drives root's acme.sh installation.

## 3. The configuration file

There is exactly one file, and the UI edits it in place: comments, key order and
keys the panel does not manage are preserved. Because it can contain DNS
credentials and an ntfy token it is written with mode 0600, and the service
warns at startup if it is readable by other users.

```sh
$EDITOR ~/.config/acme-webui/config.yaml    # user install
sudo $EDITOR /etc/acme-webui/config.yaml    # root install
acme-webui -check -config ...               # validate without starting
```

Changes made by hand are picked up on restart (the running process keeps the
loaded copy). Changes made in the UI take effect immediately.

## 4. Exposure

The panel has no login of its own: it listens on `127.0.0.1:8796` and trusts the
identity header set by an authenticating reverse proxy. `forward_auth` against
tinyauth is what the reference deployment on this host uses; the Caddy block is
in `deploy/caddy/acme-webui.caddy.in` and is installed by
`scripts/install-caddy-snippet.sh` (`render`, `diff`, `install`, `uninstall`).

The public URL must be listed in `auth.allowed_origins`:

```yaml
auth:
  require_identity_header: true
  allowed_origins:
    - https://acme.example.com
```

`scripts/install-caddy-snippet.sh install` writes through
`sudo -n eqr-ops caddy-config-put` on this host (it validates, backs up and only
then reloads); on another host, put the same block in your own Caddyfile.

## 5. Configuration reference

`acme-webui.example.yaml` carries the same keys with comments and examples.

| Key | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8796` | HTTP listen address |
| `state_dir` | user `~/.local/state/acme-webui`, root `/var/lib/acme-webui` | job history and logs |
| `acme.home` | `~/.acme.sh` | acme.sh installation to drive; `~` is expanded |
| `acme.command` | `<home>/acme.sh` | executable override |
| `acme.log_file` | `<home>/acme.sh.log` | log shown/downloaded/rotated; `~` is expanded |
| `acme.timeout` | `10m` | limit for one acme.sh invocation (min 10s) |
| `acme.default_ca` | `letsencrypt` | pre-selected `--server` (alias or directory URL) |
| `acme.default_key_length` | `ec-256` | pre-selected `--keylength` |
| `acme.max_log_bytes` | `5242880` | rotate above this size |
| `acme.rotate_log` | `true` | daily rotation |
| `schedule.enabled` | `false` | let the panel run renewals |
| `schedule.cron` | `10 21 * * *` | five-field cron, interpreted in `schedule.timezone` |
| `schedule.timezone` | `Asia/Shanghai` | IANA name or `Local` |
| `auth.identity_header` | `Remote-User` | header shown as the actor; empty disables |
| `auth.require_identity_header` | `false` | reject requests without the header |
| `auth.allowed_origins` | `[]` | origin allow-list for unsafe methods; the public URL must be here |
| `notify.provider` | `` (off) | only `ntfy` |
| `notify.enabled` | `false` | push switch; falls back to "provider and topic set" |
| `notify.ntfy.base_url` | `https://ntfy.sh` | ntfy server, no topic |
| `notify.ntfy.topic` | `` | 1-64 chars of `A-Z a-z 0-9 _ -` |
| `notify.ntfy.token` | `` | access token for a protected topic |
| `notify.ntfy.priority` | `default` | default priority for pushes |
| `notify.ntfy.on_skipped` | `false` | also push "not due, skipped" results |
| `dns_providers` | `[]` | list of `{hook, note, credentials}` managed on the DNS API page |
| `log.level` | `info` | `debug`, `info`, `warn`, `error` |
| `log.format` | `json` | `json` or `text` |

Environment variables: `ACME_WEBUI_CONFIG`, `ACME_WEBUI_LISTEN`,
`ACME_WEBUI_STATE_DIR`, `ACME_WEBUI_ACME_HOME`, `ACME_WEBUI_ACME_LOG`,
`ACME_WEBUI_NTFY_URL`, `ACME_WEBUI_NTFY_TOPIC`, `ACME_WEBUI_NTFY_TOKEN`,
`ACME_WEBUI_LOG_LEVEL`, `ACME_WEBUI_SCHEDULE_ENABLED`.

## 6. Behaviour details

**Jobs.** Every `--issue`, `--renew` and `--remove` becomes a JSON record under
`state/jobs/` and a log under `state/logs/`. A single background worker
serializes acme.sh runs. The panel refuses to start an operation for a
certificate that already has a queued or running job. A job left running by a
crash is marked failed on the next start.

**Exit code 2 is not an error.** acme.sh returns 2 when a certificate is not yet
due; the job is recorded as `skipped` with the next renewal date in its summary.

**Renewal schedule.** The panel never edits the host crontab. It reports the
`acme.sh --cron` entries it finds and their next run. If you enable the in-app
scheduler (`schedule.enabled`), the panel runs `--renew` per certificate at that
cron; keep only one owner, or run both knowingly (the second run reports "not
due"). The last in-app run is kept in `state/meta.json`.

**Rotation push.** Sent on a successful issue/renewal and on failure; "skipped"
only when `on_skipped` is on. Failures use priority `high`. Every attempt is
appended to `state/notifications.jsonl` with `sent`, `failed` or `disabled`, so
a silent channel is distinguishable from a disabled one. Only ntfy is
implemented; the provider registry is a one-method interface if another is ever
added.

**DNS credentials.** Stored in `dns_providers` in the config file, passed to
acme.sh as environment variables on issue and renewal. acme.sh may also keep its
own copy in `account.conf` (it saves what it is given); both are fine, and the
config file wins for jobs started here. The UI only shows a masked tail; an
empty field keeps the current value, the `clear` checkbox removes all values.
**Import** copies matching `SAVED_*` values from `account.conf` into the config
file. The DNS API page also lists the credential sets it finds in
`account.conf` that the panel does not manage yet, showing which credential
names are present (never the values) with a one-click Import, so an existing
acme.sh setup is visible instead of silently absent from the panel. A provider
whose credentials exist in neither place still appears in the issue form;
acme.sh will fail the challenge and the job log says why.

**Moving a certificate to another provider.** The hook is recorded per
certificate in `Le_Webroot`, and a renewal reuses it, so moving a certificate
(for example after its zone changed DNS host) is a forced reissue rather than a
renewal. The certificate page's **DNS provider** card shows the hook the
certificate renews through, its credential state, and a **Change provider**
select. The panel reissues with `--dns <hook> --force` and reuses the stored
alternative names, key type and CA, so the same certificate directory is
replaced instead of a second one appearing. A provider with no credentials is
refused before an order is created; the same hook is refused as a no-op.

**Migration state.** Both the certificate list and the DNS API page show, per
certificate, which hook it will renew through and whether that hook has
credentials - the panel's own set, or the keys acme.sh keeps in `account.conf`.
A hook that certificates still point at but that has no credentials is flagged,
because those renewals fail. "Credentials stored" means present, not valid: use
**Test** to prove they still authenticate.

**Testing a provider.** Every managed provider has a one-click **Test** button.
The test lists the zones the credentials can see (Aliyun `DescribeDomains`,
Cloudflare `/zones`), which alone proves the credentials authenticate and have
the right permission. It then picks a zone - preferring one that already carries
a certificate from this panel - writes a random record
`_acme-challenge.acme-webui-<random>.<zone>`, waits until the TXT value resolves
through DNS-over-HTTPS (the same check acme.sh runs before issuing), and removes
it. The record sits under the `_acme-challenge` label - the name ACME actually
queries - with a random host below it, so a challenge name that is CNAMEd
elsewhere or shadowed by a delegation fails the test instead of passing it. No
domain has to be typed and no ACME traffic is generated. Hooks without a zone
listing API fall back to a domain from a certificate using them; if there is
none, the test explains that it cannot run. If the process is interrupted
between writing and removing, the `_acme-challenge.acme-webui-<random>` record is
left behind and can be deleted by hand. The job log carries the provider's own
error when the test fails.

**Logs.** The acme.sh log page supports tail (100-5000 lines), case-insensitive
filter, download, and rotation to `.1/.2/.3`. Only files named like the live log
are downloadable from that directory. Job logs are redacted: every stored
credential value is replaced by `***` before the log is written.

## 7. Security and cost review

### Trust boundaries

1. **Browser -> proxy.** The reverse proxy is the only authenticator.
2. **Proxy -> panel.** Loopback. The proxy strips client-supplied `Remote-*`
   headers and injects the identity after authentication. The panel uses that
   header for display and the job actor; it does not make authorization
   decisions with it beyond `require_identity_header`.
3. **Panel -> acme.sh.** Arguments are passed with `exec.Command` (no shell), so
   domain, hook, key and server values cannot inject a command. Domains are
   validated against a DNS-name regex, key lengths and CA aliases against
   allow-lists, the DNS hook must be an existing `dnsapi/*.sh`, file downloads
   use allow-lists, and credential names must match `[A-Za-z_][A-Za-z0-9_]*`.
4. **Panel -> files.** The configuration file holds DNS credentials and the ntfy
   token; it is written 0600 and never rendered in full. The systemd unit leaves
   only the state directory and the acme.sh home writable. In root mode the
   process is root: a bug in the panel, or in acme.sh, is a root bug, which is
   why the default install is per-user.

### Controls implemented

- **CSRF:** every page carries a random token in an `HttpOnly`, `SameSite=Lax`
  cookie and in a hidden field of every form; a mutation must present both and
  they must match. A cross-site page cannot read the cookie, and `SameSite=Lax`
  keeps it off cross-site POSTs. When an `Origin` header is present it must also
  match `auth.allowed_origins` or the request host, as defence in depth. The
  earlier Origin-only check rejected legitimate same-origin posts from browsers
  that omit `Origin` (Safari does on same-origin form POSTs), because
  `Referrer-Policy: no-referrer` also removed the `Referer` fallback; the token
  no longer depends on either header. The cookie carries no identity.
- **Fail closed:** `require_identity_header: true` turns "the proxy lost its
  auth wiring" into 403 instead of an open panel.
- **Headers:** `nosniff`, `DENY` framing, `no-referrer`, a self-only CSP
  (`script-src 'self'`), `no-store` on HTML.
- **Secrets:** config 0600 (UMask 0077 in both units), credentials and token
  never echoed to HTML, masked as `****<last4>`, redacted from job logs.
- **Input limits:** unsafe bodies capped at 1 MiB; tail reads capped; log
  download restricted to log names; job log paths must stay under the state
  directory.
- **Audit:** one JSON request log line per request (method, path, status,
  duration, IP, actor), plus the job and notification records.
- **DNS test:** the hook script is fixed and shipped with the panel; the zone is
  chosen from the provider's own zone list (or a certificate domain when the
  hook has no list API) and the record name is built in Go, never by shell
  interpolation; credentials arrive through the environment and the TXT value is
  random.
- **Crash safety:** job files are written atomically; stale jobs are closed on
  restart.

### Residual risk

- **No login of its own.** Anyone who can reach the listen address (any local
  account, or anything that can forward that port) has full control, including
  private-key download. Loopback plus proxy auth is the boundary;
  `require_identity_header` proves a header arrived, not that the proxy sent it.
- **One authorization level.** Every authenticated proxy user can issue and
  remove certificates. Proxy groups are not consulted. **Decision
  (2026-12-05):** the panel is for one operator on a trusted host; tinyauth
  groups stay out of the panel and the force-renew button stays as is. Revisit
  only if a second operator appears.
- **No per-user quota.** The worker serializes runs and refuses a second
  operation on the same certificate, but a logged-in user can still repeatedly
  force-renew and consume Let's Encrypt rate limits (5 duplicate certs/week, 5
  failed validations/hour, 300 new orders/3h per account).
- **Root mode** puts the panel, acme.sh and the private keys in one root-owned
  trust domain. Use it only where the certificates are root's.
- **Push payloads** contain domain names and expiry dates, not keys. A public
  ntfy topic is guessable: use a random topic or a self-hosted server with a
  token.

### Cost

- No paid API. Let's Encrypt, the DNS provider APIs and ntfy are free at this
  volume; the real budget is DNS/Let's Encrypt rate limits above.
- ntfy: one request per event (issue success, renewal success, failure; plus
  skipped when enabled) - a handful per month at the current 15 certificates.
- A DNS test is one provider zone-list read plus two record writes (add, remove)
  and DNS-over-HTTPS lookups; no ACME traffic, no Let's Encrypt rate limit.
- Disk: one JSON file (about 500 bytes) and one log (a few KB) per job, a JSONL
  notification log and the acme.sh log (rotated at 5 MiB, three copies). At 15
  certificates/day that is ~5,500 jobs and ~50 MB per year, so no automatic
  pruning was added. To prune a year of history (stop the service first, since
  the job index lives in memory):

  ```sh
  systemctl --user stop acme-webui
  find ~/.local/state/acme-webui/jobs -name '*.json' -mtime +365 -delete
  find ~/.local/state/acme-webui/logs -name '*.log' -mtime +365 -delete
  systemctl --user start acme-webui
  ```
- Memory: both units cap at 512 MiB; steady state is a few MB.

## 8. Verification

Run on 2026-12-05.

```sh
make check        # gofmt, ASCII check, go vet, go test ./...
```

- Config tests cover uid-based default paths, `~` expansion, unknown keys,
  validation and the YAML editor: comments and unrelated keys survive a save,
  nested sections are created, the file is written 0600, an invalid update does
  not touch the disk, and DNS provider add/replace/delete round-trips.
- History tests cover create/start/finish, filters and paging, restart
  persistence, stale-job recovery, notifications and metadata.
- Web UI tests drive the real handler against a fake `acme.sh` and a fake ntfy
  server: page rendering, form validation keeping input, cross-origin rejection,
  identity requirement, issue -> job -> redacted log -> push, skip/failure
  paths, remove, DNS credentials in the config file (mask/keep/clear/import),
  log tail/filter/download, schedule save, notify test, healthz.
- Browser checks over the Chrome DevTools Protocol confirmed Bootstrap is
  applied, no horizontal overflow at 1440 px, the provider filter narrows 169
  options, a cancelled confirm prevents submission, a queued job page polls its
  status endpoint, and there are no console errors.
- The DNS test is covered by unit tests for the zone listers (Cloudflare pages
  and auth header, Aliyun signature and error mapping, unsupported hooks), the
  shell harness (success, provider error, record never visible, missing hook)
  and the web UI (one-click flow, listing failure, unsupported hook, no push);
  it was not run against a real DNS provider during the build, because that
  writes to a live zone.
- CSRF protection was checked live through loopback: a POST without the token
  returned 403, the same POST with the token and no `Origin` header (the Safari
  case) returned 303 and wrote the provider, and the delete with the token
  returned 303 with the config back to an empty list.
- The installer was run in user mode on the reference host (twice, to check
  idempotency): config left untouched on the second run, service active,
  loopback `GET /` 403 without the identity header and 200 with it, the proxy
  answered 302 to the login page, and a not-due renewal under the unit recorded
  `skipped` (exit 2) with its JSON record and log under the state directory.
- Editing through the live UI was checked against the real config file: saving
  DNS credentials, deleting them, saving the schedule and saving the push
  settings all rewrote the file in place with mode 0600 while every comment
  stayed; the masked tail was the only credential material on the page.
- Root mode was rendered with `--root --dry-run` (config `/etc/acme-webui`,
  state `/var/lib/acme-webui`, system unit) and both unit templates pass
  `systemd-analyze verify`; a real root install was not performed on this host
  because it has no root acme.sh installation.

## 9. Troubleshooting

| Symptom | Check |
|---|---|
| 403 "no authenticated identity" | the proxy has no `forward_auth` for this host, or `auth.identity_header` does not match what it injects |
| 403 "invalid or missing CSRF token" | reload the page (an old form predates the cookie) or enable cookies for the panel; a scripted POST needs the `csrf` field and the `acme_webui_csrf` cookie from a page load |
| 403 "cross-origin request" | an `Origin` header was present but is not in `auth.allowed_origins`; add the public URL |
| `config ...: field ... not found` | a typo in the config file fails at startup by design; fix or remove the key |
| `permission denied` on the config | it must be mode 0600 and owned by the service user |
| 'acme.sh --list failed' | `acme.home`/`acme.command` wrong, or the unit cannot execute acme.sh |
| Issue job fails with DNS errors | the hook name is right but its credentials are missing/wrong; see the job log and the DNS API page |
| Renewal says `skipped` forever | that is acme.sh's "not due" answer; check `Le_NextRenewTime` on the certificate page |
| No push arrives | Notifications page history: `disabled` means the switch or topic is empty, `failed` carries the ntfy response |
| Logs page says file not found | `scripts/enable-acme-log.sh enable` (or run the installer again) |
| DNS test: `could not create` and no provider message | the job log now ends with the provider's last response; a policy or permission error is visible there |
| Ali: `InvalidAccessKeyId.AccessPolicyDenied` | the key is valid but its RAM policy denies Alidns: check `AliyunDNSFullAccess`, a source-IP condition (the public IP of a home line changes), or a disabled RAM user; the same applies to `acme.sh` itself |
| CF: "You didn't specify a Cloudflare api key and email" | `dns_cf` needs either `CF_Token` (+ `CF_Account_ID`) or `CF_Key` + `CF_Email`; a token pasted into `CF_Key` is ignored |
| Service restarts in a loop | `journalctl --user -u acme-webui` (user) or `journalctl -u acme-webui` (root) |
| Unit fails with `226/NAMESPACE` | a `ReadWritePaths` path is missing; re-run the installer |

## 10. Maintenance

```sh
make check                 # before every change
make build                 # after pulling
./scripts/install.sh       # re-render the unit, restart the service
```

Bootstrap is vendored (`web/static/vendor/`, 5.3.9): refresh it with a plain
download from jsDelivr and run `make check` again. After a `go.mod` change run
`scripts/generate-third-party-notices.sh`. The panel has no runtime
dependencies beyond the binary, the config file and `~/.acme.sh`.
