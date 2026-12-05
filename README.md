# acme-webui

A small web panel for an [acme.sh](https://github.com/acmesh-official/acme.sh)
installation: see the certificates, issue a new one through the DNS API, follow
what renewal did, and get a push when a certificate rotates.

acme.sh is excellent at issuing and renewing certificates and shows almost
nothing of that when you are not on the shell. This panel is the missing read
view: it drives the same acme.sh installation, reads its state instead of
copying it, and keeps the history acme.sh does not.

## What it does

| Area | What you get |
|---|---|
| Certificates | List with expiry and next renewal, per-certificate detail (SANs, issuer, files, acme.sh config), issue through any `dnsapi` provider, renew, force-renew, remove, download the certificate/key |
| Jobs | Every acme.sh invocation recorded with trigger, actor, exit code, summary and full log; manual renewal runs one job per certificate; failed or interrupted jobs are visible instead of silent |
| Rotation push | ntfy message on a successful issue/renewal and on failure; optional "skipped, not due" messages; a history of every push, including ones that were disabled or failed |
| DNS API | Credentials for the acme.sh DNS providers, stored in 0600 files, passed as environment variables, masked in the UI; import rows that already live in acme.sh's `account.conf` |
| Logs | The acme.sh log with tail/filter/download and rotation, plus one log per job with credentials redacted |

A certificate that acme.sh renews from its own cron appears in the certificate
list and the acme.sh log; a renewal the panel starts also appears in Jobs. The
panel can also own the schedule itself, but it never edits the host crontab -
you pick one owner and the UI tells you which one is active.

## Tech stack

- Go, standard library `net/http` (explicit owner requirement; routing uses the
  1.22 method+pattern mux), `log/slog` JSON logs, YAML configuration.
- SQLite through `modernc.org/sqlite` (pure Go, no cgo) for job history,
  provider descriptors, settings and push history.
- Bootstrap 5.3.9, vendored into the binary; the panel loads no CDN.
- Server-rendered `html/template` pages with a few lines of vanilla JS
  (confirmation prompts, provider filter, job polling).
- systemd `--user` unit; the process binds loopback and expects the reverse
  proxy to authenticate.

## Quick start

```sh
cp acme-webui.example.yaml acme-webui.yaml   # edit listen/notify/auth
make build
make run                                     # http://127.0.0.1:8796
```

To install it as a user service on this machine:

```sh
make install                                 # builds, enables the unit, starts it
scripts/install-caddy-snippet.sh diff         # shows the Caddy change
scripts/install-caddy-snippet.sh install      # validates, backs up, reloads Caddy
```

`make help` lists every target.

## Documentation

- [Operations](docs/operations.md) - configuration reference, install and
  exposure, security and cost review, verification, troubleshooting.
- acme.sh itself: <https://github.com/acmesh-official/acme.sh/wiki>

## Security in one paragraph

The panel has no login of its own: it listens on `127.0.0.1`, trusts the
identity header set by the reverse proxy, refuses mutations whose `Origin` is
not in its allow-list, and can fail closed when the identity header is missing
(enable `auth.require_identity_header`). It can read certificate private keys
and write to `~/.acme.sh`, so it must never be exposed directly on a public
address. Details, residual risk and the cost review are in
[operations](docs/operations.md#security-and-cost-review).

## License

Apache License 2.0, see [LICENSE](LICENSE). The binary bundles third-party Go
modules and the Bootstrap assets; their notices and full license texts are in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
