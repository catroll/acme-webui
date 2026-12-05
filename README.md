# acme-webui

A small web panel for [acme.sh](https://github.com/acmesh-official/acme.sh):
see the certificates, issue a new one, follow what renewal did, and get a push
when a certificate rotates. It drives the acme.sh installation that is already
there and keeps its own configuration in a single YAML file - no database.

![Overview](docs/screenshots/dashboard.png)

## Features

- **Certificates** - list with expiry and next renewal, per-certificate detail
  (SANs, issuer, files, acme.sh configuration), issue through any `dnsapi`
  provider, renew, force-renew, remove, download the certificate and key.
- **Jobs** - every acme.sh invocation recorded with trigger, exit code, summary
  and log. One worker serializes runs, and a renewal that is not due yet is
  `skipped`, not an error.
- **Rotation push** - ntfy message when a certificate is issued, renewed or
  fails, optional "skipped" messages, and a history of every push.
- **DNS API** - credentials for the acme.sh DNS providers, kept in the 0600
  configuration file, masked in the UI, importable from `account.conf`, and
  testable in one click: list the zones the key can see, write a random TXT
  record, wait until it resolves, remove it.
- **Logs** - the acme.sh log with tail, filter, download and rotation, plus one
  redacted log per job.

| Certificates | DNS API |
| --- | --- |
| ![Certificates](docs/screenshots/certs.png) | ![DNS API](docs/screenshots/dns.png) |

## Install

```sh
# normal user: ~/.config/acme-webui/config.yaml, systemd --user service
./scripts/install.sh

# root: /etc/acme-webui/config.yaml, system-wide service
sudo ./scripts/install.sh
```

The panel listens on loopback and expects an authenticating reverse proxy in
front of it. Configuration reference, exposure, security notes and
troubleshooting are in [docs/operations.md](docs/operations.md).

## License

Apache License 2.0 - see [LICENSE](LICENSE). The binary bundles third-party Go
modules and Bootstrap; their licenses are in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
