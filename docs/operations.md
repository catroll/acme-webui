# acme-webui - operations

This is the operations reference, written against the reference deployment on
the author's host; adapt paths and domains when deploying elsewhere. Read the
security and cost review (section 7) before exposing the panel anywhere.

## 1. What runs where

| Component | Path |
|---|---|
| Binary | `bin/acme-webui` (built by `make build`) |
| Config | `acme-webui.yaml` (not committed; `acme-webui.example.yaml` is) |
| State (service) | `~/.local/state/acme-webui/` - `acme-webui.db`, `logs/job-*.log`, `secrets/*.env` (systemd `StateDirectory`, mode 0700) |
| State (`make run`) | `./.data/...` from `data_dir` in the config |
| Service | `~/.config/systemd/user/acme-webui.service`, rendered from `deploy/acme-webui.service` with the checkout path |
| Certificates | `~/.acme.sh` - read and driven, never copied |
| acme.sh log | `~/.acme.sh/acme.sh.log` (shown, filtered, rotated by the panel) |
| Edge | `/etc/caddy/Caddyfile`, block installed by `scripts/install-caddy-snippet.sh`; public URL `https://acme.eqr.hosts.d3v.cn` |

The process listens on `127.0.0.1:8796` and has no login of its own. It is a
systemd `--user` unit: it runs while `catroll` has a login session, like the
other user services on this machine.

## 2. Install

```sh
make install          # or: scripts/install.sh [--no-start] [--with-caddy]
```

The installer, in order:

1. builds `bin/acme-webui` (with `-X main.version=$(git describe ...)`);
2. copies `acme-webui.example.yaml` to `acme-webui.yaml` only when the file is
   missing - an existing config is never overwritten;
3. runs `scripts/enable-acme-log.sh`, which appends `LOG_FILE=...` to
   `~/.acme.sh/account.conf` after keeping a timestamped backup, then proves it
   by running one acme.sh read;
4. renders `deploy/acme-webui.service` (replacing `@PROJECT_DIR@` with this
   checkout's path) into `~/.config/systemd/user/` - a differing installed copy
   is backed up as `.bak.<timestamp>` - then `daemon-reload`, `enable` and
   `restart`;
5. waits for `GET /healthz` and prints the unit status.

The unit declares `StateDirectory=acme-webui`, so systemd creates
`~/.local/state/acme-webui` (0700) before the sandbox starts and sets
`ACME_WEBUI_DATA_DIR` to it. That directory must not live inside the checkout:
the unit mounts the checkout read-only, and a missing writable path makes
systemd fail the unit with `226/NAMESPACE` instead of starting it.

Check and roll back:

```sh
scripts/enable-acme-log.sh check          # exits 1 when LOG_FILE is not set
systemctl --user status acme-webui
journalctl --user -u acme-webui -n 50
make uninstall                            # stops+removes the unit, keeps config and data
```

**Why the acme.sh log is enabled:** acme.sh only writes a log when `LOG_FILE`
is set. Cron runs do not pass `--log`, so without this the Logs page would show
nothing about host-cron renewals. The panel itself passes `--log` only on
mutating calls (`--issue`, `--renew`, `--remove`); read calls (`--list`,
`--info`, `--version`) never rewrite `account.conf`.

## 3. Exposure (Caddy + tinyauth)

The panel assumes the reverse proxy has already authenticated the caller, like
every other `.eqr.hosts.d3v.cn` service on this host: `forward_auth` against
`127.0.0.1:3000` (tinyauth) sets `Remote-User` and friends.

```sh
scripts/install-caddy-snippet.sh render    # print the block
scripts/install-caddy-snippet.sh diff      # compare with the live Caddyfile
scripts/install-caddy-snippet.sh install   # validate, back up, install, reload
scripts/install-caddy-snippet.sh uninstall # remove the block, reload
```

The write goes through `sudo -n eqr-ops caddy-config-put`, which validates the
new file, keeps a backup and only then reloads Caddy. The block is delimited by
`# >>> acme-webui` / `# <<< acme-webui`, so re-running install replaces it
instead of duplicating it. The source of the block is
`deploy/caddy/acme-webui.caddy.in`; the tests can drive the script against a
plain file with `CADDYFILE=/tmp/Caddyfile`.

The exact host must also be in `auth.allowed_origins` in `acme-webui.yaml`:

```yaml
auth:
  require_identity_header: true
  allowed_origins:
    - https://acme.eqr.hosts.d3v.cn
```

`require_identity_header: true` makes a broken proxy configuration return 403
instead of opening the panel; keep it enabled in production.

## 4. Configuration reference

`acme-webui.yaml` is loaded from `-config PATH`, `$ACME_WEBUI_CONFIG`, or
`./acme-webui.yaml`. The installed unit passes the config path and overrides
`data_dir` with `$ACME_WEBUI_DATA_DIR` (the systemd state directory). Precedence: built-in defaults < YAML < environment
variables < CLI flags. Unknown keys are a startup error (`KnownFields`).
`acme-webui.example.yaml` carries the same keys with comments.

| Key | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8796` | HTTP listen address |
| `data_dir` | `.data` | SQLite, job logs, credential files (created 0700); `~` is expanded |
| `acme.home` | `$HOME/.acme.sh` | acme.sh installation to drive; a leading `~` is expanded |
| `acme.command` | `<home>/acme.sh` | executable override; `~` is expanded |
| `acme.log_file` | `<home>/acme.sh.log` | log shown/downloaded/rotated; `~` is expanded |
| `acme.timeout` | `10m` | limit for one acme.sh invocation (min 10s) |
| `acme.default_ca` | `letsencrypt` | pre-selected `--server` (`letsencrypt`, `letsencrypt_test`, `zerossl`, `google`, `sslcom`, `actalis`, or a directory URL) |
| `acme.default_key_length` | `ec-256` | pre-selected `--keylength` |
| `acme.max_log_bytes` | `5242880` | rotate above this size |
| `acme.rotate_log` | `true` | daily rotation (00:00, first tick after midnight) |
| `schedule.enabled` | `false` | let the panel run renewals |
| `schedule.cron` | `10 21 * * *` | five-field cron, evaluated in `schedule.timezone` |
| `schedule.timezone` | `Asia/Shanghai` | IANA name or `Local` |
| `auth.identity_header` | `Remote-User` | header shown as the actor; empty disables |
| `auth.require_identity_header` | `false` | reject requests without the header |
| `auth.allowed_origins` | `[]` | origin allow-list for unsafe methods; the public URL must be here |
| `notify.provider` | `` (off) | only `ntfy` |
| `notify.ntfy.base_url` | `https://ntfy.sh` | ntfy server, no topic |
| `notify.ntfy.topic` | `` | 1-64 chars of `A-Z a-z 0-9 _ -` |
| `notify.ntfy.token` | `` | access token; the Notifications page stores it in `.data/secrets/ntfy.env` instead |
| `notify.ntfy.priority` | `default` | default priority for pushes |
| `notify.ntfy.on_skipped` | `false` | also push "not due, skipped" results |
| `log.level` | `info` | `debug`, `info`, `warn`, `error` |
| `log.format` | `json` | `json` or `text` |

Environment variables: `ACME_WEBUI_CONFIG`, `ACME_WEBUI_LISTEN`,
`ACME_WEBUI_DATA_DIR`, `ACME_WEBUI_ACME_HOME`, `ACME_WEBUI_ACME_LOG`,
`ACME_WEBUI_NTFY_URL`, `ACME_WEBUI_NTFY_TOPIC`, `ACME_WEBUI_NTFY_TOKEN`,
`ACME_WEBUI_LOG_LEVEL`, `ACME_WEBUI_SCHEDULE_ENABLED`.

Settings edited in the UI (schedule, ntfy endpoint/topic/token) are stored in
SQLite and override the YAML for exactly those keys. **Reset to YAML** on the
Settings page removes the schedule override.

## 5. Behaviour details

**Jobs.** Every `--issue`, `--renew` and `--remove` becomes a row in `jobs` and
a file in `.data/logs/`. A single background worker serializes acme.sh runs.
The panel refuses to start an operation for a certificate that already has a
queued or running job. A job left running by a crash is marked failed on the
next start.

**Exit code 2 is not an error.** acme.sh returns 2 when a certificate is not yet
due; the job is recorded as `skipped` with the next renewal date in its summary.

**Renewal schedule.** The panel never edits the host crontab. It reports the
`acme.sh --cron` entries it finds and their next run. If you enable the in-app
scheduler (`schedule.enabled`), the panel runs `--renew` per certificate at that
cron; keep only one owner or run both knowingly (the second run reports "not
due"). Enabling it while a crontab entry exists produces an explicit warning.

**Rotation push.** Sent on a successful issue/renewal and on failure; "skipped"
only when `on_skipped` is on. Failures use priority `high`. Every attempt is
recorded in `notifications` with `sent`, `failed` or `disabled`, so a silent
channel is distinguishable from a disabled one. Only ntfy is implemented; the
provider registry is a one-method interface if another is ever added.

**DNS credentials.** Stored as `.data/secrets/<hook>.env` (0600) and passed to
acme.sh as environment variables on issue and renewal. acme.sh may also keep
its own copy in `account.conf` (it saves what it is given); both are fine, and
the panel's copy is used for jobs it starts. The UI only shows a masked tail;
an empty field keeps the current value, the `clear` checkbox removes all values.
**Import** copies matching `SAVED_*` values from `account.conf` into the panel
store. A provider whose credentials exist in neither place still appears in the
issue form - acme.sh will fail the challenge and the job log says why.

**Paths under systemd.** The service's state directory is
`~/.local/state/acme-webui`; the config is still read from the checkout, and
`~/.acme.sh` is the only other writable path. A local `make run` writes `./.data`
instead and needs no unit.

**Logs.** The acme.sh log page supports tail (100-5000 lines), case-insensitive
filter, download, and rotation to `.1/.2/.3`. Only files named like the live log
are downloadable from that directory. Job logs are stored per job and redacted:
every stored credential value is replaced by `***` before the log is written.

## 6. Verification

Run on 2026-12-05.

```sh
make check                                   # gofmt check, ASCII check, go vet, go test ./...
```

- `make ascii-check` proves every first-party file is ASCII; the vendored
  Bootstrap CSS and the copied third-party license texts under `licenses/` are
  exempt because they must stay verbatim.
- Unit/integration tests (`internal/.../*_test.go`) drive the real HTTP handler
  against a fake `acme.sh` and a fake ntfy server: page rendering, form
  validation keeping input, cross-origin rejection, identity requirement, issue
  -> job -> redacted log -> push, skip/failure paths, remove, DNS credential
  storage/masking/clear/import, log tail/filter/download, schedule save/reset,
  healthz.
- Browser checks over the Chrome DevTools Protocol (headless Chromium):
  Bootstrap applied (`position: sticky`, flex navbar), no horizontal overflow at
  1440 px, provider filter narrows 169 options to matching ones, a cancelled
  `confirm()` prevents submission, a queued job page polls
  `/jobs/<id>/status` (server log showed repeated requests), no console errors.
- Live read-only run against the real `~/.acme.sh`: all pages 200, 15
  certificates listed, certificate detail shows the parsed X.509 dates, file
  download serves the PEM, `GET /healthz` returns `{"status":"ok",...}`.
- Installed under systemd: loopback `GET /` is 403 without `Remote-User` and
  200 with it; a `POST .../renew` for a not-due certificate ran under the unit,
  wrote its log, and came back `skipped` with exit code 2, proving the sandbox
  can execute acme.sh and write `~/.acme.sh`.
- Edge: `https://acme.eqr.hosts.d3v.cn/` returns 302 to the tinyauth login for
  an unauthenticated client, and the app answers `/healthz` on loopback. Because
  `forward_auth` covers every path, external monitoring must call `healthz` over
  loopback (or through an authenticated route), not the public URL.
- No certificate was issued or renewed during verification: that would hit
  Let's Encrypt and the DNS provider, which needs an explicit request.

## 7. Security and cost review

### Trust boundaries

1. **Browser -> Caddy.** Caddy (tinyauth) is the only authenticator.
2. **Caddy -> panel.** Loopback. `forward_auth` injects `Remote-User` after
   stripping any client-supplied `Remote-*` header. The panel uses that header
   for display and the job actor only; it does not make authorization decisions
   with it beyond `require_identity_header`.
3. **Panel -> acme.sh.** Arguments are passed with `exec.Command` (no shell), so
   domain/hook/key/server values cannot inject a command. Domains are validated
   against a DNS-name regex, key lengths and CA aliases against allow-lists, the
   DNS hook must be an existing `dnsapi/*.sh`, file downloads use allow-lists,
   and provider credential names must match `[A-Za-z_][A-Za-z0-9_]*`.
4. **Panel -> ~/.acme.sh.** The process runs as the service user and can read
   private keys and write `account.conf`. The systemd unit makes everything else
   read-only (`ProtectSystem=strict`, `ProtectHome=read-only`, only `.data` and
   `~/.acme.sh` writable) and never runs privileged.

### Controls implemented

- **CSRF:** every unsafe method requires an `Origin` (or, failing that,
  `Referer`) matching `auth.allowed_origins` or the request host; a missing or
  foreign origin is 403. Cookies are `HttpOnly`/`SameSite=Lax` and only carry a
  flash message.
- **Fail closed:** `require_identity_header: true` turns "proxy lost its auth
  wiring" into 403 instead of an open panel.
- **Headers:** `nosniff`, `DENY` framing, `no-referrer`, a self-only CSP
  (`script-src 'self'`), `no-store` on HTML.
- **Secrets:** credential files 0600 (`UMask=0077` in the unit), never echoed to
  HTML or JSON, masked as `****<last4>`, redacted from job logs. The ntfy token
  is also accepted from the environment and never rendered.
- **Input limits:** unsafe bodies capped at 1 MiB; tail reads capped; log
  download restricted to log names; job log path must stay under `.data/logs`.
- **Audit:** one JSON request log line per request (method, path, status,
  duration, IP, actor), plus the job and notification tables.
- **Crash safety:** stale jobs closed on restart; the SQLite file and secrets are
  inside the unit's writable paths.

### Residual risk (accepted, documented)

- **No login of its own.** Anyone who can reach `127.0.0.1:8796` (any local
  account, or anything that can bind/forward that port) has full control,
  including private-key download. Loopback binding plus proxy auth is the
  boundary; `require_identity_header` does not prove the header came from the
  proxy, it only proves *a* header arrived.
- **One authorization level.** Every authenticated proxy user can issue and
  remove certificates. tinyauth groups are not consulted.
- **No per-user quota.** The worker serializes runs and refuses a second
  operation on the same certificate, but a logged-in user can still repeatedly
  force-renew and consume Let's Encrypt rate limits. Mitigation: do not expose
  `force` casually, and watch the job history; Let's Encrypt limits (5 duplicate
  certs/week, 5 failed validations/hour, 300 new orders/3h per account) are the
  natural brake.
- **Push payloads** contain domain names and expiry dates, not keys. A public
  ntfy topic is guessable: use a random topic or a self-hosted server with a
  token.
- **acme.sh log** may contain domains and error text (no keys); it is readable by
  the user, as before.

### Cost

- No paid API. Let's Encrypt, the DNS provider APIs and ntfy are free at this
  volume; the only real budget is DNS/Let's Encrypt rate limits above.
- ntfy: one request per event (issue success, renewal success, failure; plus
  skipped when enabled) - a handful per month at the current 15 certificates.
- Disk: SQLite grows by one row per job plus a job log; logs are small (a renewal
  log is a few KB), and the acme.sh log is rotated at 5 MiB with three copies.
  No automatic job-history pruning: at ~15 certificates/day it stays in the
  single-digit MB range for years; if it ever matters, delete rows older than a
  year.
- Memory: the unit caps at 512 MiB; steady state is a few MB.

## 8. Troubleshooting

| Symptom | Check |
|---|---|
| 403 "no authenticated identity" | Caddy has no `forward_auth` for this host, or `auth.identity_header` does not match what it injects |
| 403 "cross-origin request" | the public URL is missing from `auth.allowed_origins`, or you POSTed with curl without an `Origin` header |
| `acme.sh --list failed` | `acme.home`/`acme.command` wrong, or the unit cannot execute acme.sh |
| Issue job fails with DNS errors | the hook name is right but its credentials are missing/wrong; see the job log and the DNS API page |
| Renewal says `skipped` forever | that is acme.sh's "not due" answer; check `Le_NextRenewTime` on the certificate page |
| No push arrives | Notifications page history: `disabled` means the switch or topic is empty, `failed` carries the ntfy response |
| Logs page says file not found | `scripts/enable-acme-log.sh enable` |
| Unit exits with `226/NAMESPACE` | a `ReadWritePaths`/`StateDirectory` path is missing; re-run `make install` |
| Service restarts in a loop | `journalctl --user -u acme-webui`; a bad config key fails at startup by design |

## 9. Maintenance

```sh
make check                 # before every change
make build                 # after pulling
make install               # re-render the unit, restart the service
scripts/install-caddy-snippet.sh install   # after editing the Caddy block
```

Bootstrap is vendored (`web/static/vendor/`, 5.3.9, sha256 in the commit
message): refresh it with a plain download from jsDelivr and run `make check`
again. The panel has no runtime dependencies beyond the binary, the config and
`~/.acme.sh`.
