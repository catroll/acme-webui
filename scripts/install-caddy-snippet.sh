#!/usr/bin/env bash
#
# Install (or remove) the acme-webui site block in the host Caddyfile.
#
# The block is delimited by "# >>> acme-webui" / "# <<< acme-webui", so running
# install replaces it instead of appending a second copy. The Caddyfile is
# root-owned here; the write goes through eqr-ops caddy-config-put, which
# validates the new file, keeps a backup and reloads only on success.
#
# Usage: scripts/install-caddy-snippet.sh <render|diff|install|uninstall> [options]
#
#   --caddyfile PATH   target file (default: the live /etc/caddy/Caddyfile)
#   --no-reload        write the file but do not reload Caddy
#
# Environment:
#   CADDYFILE    when set, read/write this file directly instead of eqr-ops
#                (used by the tests; needs no root)
#
# The source of the block is deploy/caddy/acme-webui.caddy.in.
set -euo pipefail

PROJECT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
SNIPPET="$PROJECT_DIR/deploy/caddy/acme-webui.caddy.in"
BEGIN_MARK='# >>> acme-webui'
END_MARK='# <<< acme-webui'
ACTION=""
RELOAD=1

die() { echo "error: $*" >&2; exit 1; }
log() { echo "==> $*"; }

usage() {
	sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
	case "$1" in
	render | diff | install | uninstall) ACTION=$1 ;;
	--caddyfile)
		shift
		CADDYFILE=${1:?--caddyfile needs a path}
		;;
	--no-reload) RELOAD=0 ;;
	-h | --help)
		usage
		exit 0
		;;
	*) die "unknown argument $1" ;;
	esac
	shift
done
[ -n "$ACTION" ] || { usage; exit 2; }

[ -f "$SNIPPET" ] || die "missing $SNIPPET"

render_block() {
	printf '%s\n' "$BEGIN_MARK"
	printf '%s\n' "# Managed by scripts/install-caddy-snippet.sh; edit"
	printf '%s\n' "# deploy/caddy/acme-webui.caddy.in and re-run the script."
	cat "$SNIPPET"
	printf '%s\n' "$END_MARK"
}

# strip_block prints a Caddyfile with the managed block removed.
strip_block() {
	# Drop the managed block and trailing blank lines, so re-running install
	# does not accumulate empty lines at the end of the file.
	awk -v begin="$BEGIN_MARK" -v end="$END_MARK" '
		$0 == begin { skip = 1; next }
		$0 == end { skip = 0; next }
		!skip { line[++n] = $0 }
		END {
			while (n > 0 && line[n] ~ /^[[:space:]]*$/) n--
			for (i = 1; i <= n; i++) print line[i]
		}
	'
}

current_file() {
	if [ -n "${CADDYFILE:-}" ]; then
		cat "$CADDYFILE"
	else
		sudo -n eqr-ops caddy-config-get 2>/dev/null || die "cannot read the Caddyfile (sudo -n eqr-ops caddy-config-get failed)"
	fi
}

compose() {
	current_file | strip_block >/tmp/acme-webui-caddy.$$
	printf '\n' >>/tmp/acme-webui-caddy.$$
	render_block >>/tmp/acme-webui-caddy.$$
	cat /tmp/acme-webui-caddy.$$
	rm -f /tmp/acme-webui-caddy.$$
}

# apply_file writes stdin to the Caddyfile. eqr-ops (as of 2026-12) prints
# "tmp: unbound variable" from its EXIT trap after a successful install; the
# compare below tells a real failure from that noise.
apply_file() {
	tmp=$(mktemp)
	cat >"$tmp"
	if [ -n "${CADDYFILE:-}" ]; then
		cp -p "$CADDYFILE" "$CADDYFILE.bak.$(date +%Y%m%d-%H%M%S)"
		cat "$tmp" >"$CADDYFILE"
		rm -f "$tmp"
		return 0
	fi
	if sudo -n eqr-ops caddy-config-put <"$tmp"; then
		rm -f "$tmp"
		return 0
	fi
	live=$(sudo -n eqr-ops caddy-config-get 2>/dev/null || true)
	if [ "$live" = "$(cat "$tmp")" ]; then
		log "warning: eqr-ops exited non-zero but the Caddyfile matches; continuing"
		rm -f "$tmp"
		return 0
	fi
	rm -f "$tmp"
	return 1
}

reload_caddy() {
	[ "$RELOAD" = 1 ] || { log "reload skipped"; return 0; }
	if [ -n "${CADDYFILE:-}" ]; then
		log "test file mode: reload skipped"
		return 0
	fi
	sudo -n eqr-ops caddy-reload
}

case "$ACTION" in
render)
	render_block
	;;
diff)
	tmp=$(mktemp)
	compose >"$tmp"
	if [ -n "${CADDYFILE:-}" ]; then
		diff -u "$CADDYFILE" "$tmp" || true
	else
		sudo -n eqr-ops caddy-config-get >"$tmp.live" 2>/dev/null || die "cannot read the Caddyfile"
		diff -u "$tmp.live" "$tmp" || true
		rm -f "$tmp.live"
	fi
	rm -f "$tmp"
	;;
install)
	compose | apply_file
	log "site block installed"
	reload_caddy
	;;
uninstall)
	current_file | strip_block | apply_file
	log "site block removed"
	reload_caddy
	;;
esac
