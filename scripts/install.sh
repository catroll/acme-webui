#!/usr/bin/env bash
#
# Build and install acme-webui as a systemd --user service.
#
# What it does, in order:
#   1. build bin/acme-webui
#   2. create acme-webui.yaml from the example when it is missing (never
#      overwrites an existing config)
#   3. enable acme.sh's own log so the Logs page has something to show
#   4. render deploy/acme-webui.service with this checkout's path, install it as
#      a user unit (backing up a differing installed copy) and start it
#
# The service keeps its state in the systemd state directory
# (~/.local/state/acme-webui); a local `make run` uses ./.data from the config.
#
# It does NOT touch /etc/caddy. Exposure is a separate, explicit step:
#   scripts/install-caddy-snippet.sh render|diff|install
#
# Usage: scripts/install.sh [--no-start] [--with-caddy]
set -euo pipefail

PROJECT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
CONFIG="$PROJECT_DIR/acme-webui.yaml"
EXAMPLE="$PROJECT_DIR/acme-webui.example.yaml"
BIN="$PROJECT_DIR/bin/acme-webui"
UNIT_SRC="$PROJECT_DIR/deploy/acme-webui.service"
SYSTEMD_USER_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
UNIT_DST="$SYSTEMD_USER_DIR/acme-webui.service"
UNIT_RENDERED=$(mktemp)
trap 'rm -f "$UNIT_RENDERED"' EXIT
START=1
WITH_CADDY=0

for arg in "$@"; do
	case "$arg" in
	--no-start) START=0 ;;
	--with-caddy) WITH_CADDY=1 ;;
	-h | --help)
		sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
		exit 0
		;;
	*) echo "error: unknown argument $arg" >&2; exit 2 ;;
	esac
done

log() { echo "==> $*"; }
render_unit() { sed "s|@PROJECT_DIR@|$PROJECT_DIR|g" "$UNIT_SRC"; }
die() { echo "error: $*" >&2; exit 1; }

# --- 1. build --------------------------------------------------------------
log "building $BIN"
mkdir -p "$PROJECT_DIR/bin"
VERSION=$(git -C "$PROJECT_DIR" describe --tags --always --dirty 2>/dev/null || echo dev)
(
	cd "$PROJECT_DIR"
	source scripts/goenv.sh
	go build -trimpath -ldflags "-X main.version=$VERSION" -o "$BIN" .
)

# --- 2. config -------------------------------------------------------------
if [ -f "$CONFIG" ]; then
	log "config exists: $CONFIG (left untouched)"
else
	cp "$EXAMPLE" "$CONFIG"
	log "created $CONFIG from the example - set notify.ntfy.topic and auth.allowed_origins"
fi

# --- 3. acme.sh log --------------------------------------------------------
if [ -x "$PROJECT_DIR/scripts/enable-acme-log.sh" ]; then
	bash "$PROJECT_DIR/scripts/enable-acme-log.sh" enable || log "warning: could not enable the acme.sh log"
else
	chmod +x "$PROJECT_DIR/scripts/enable-acme-log.sh" 2>/dev/null || true
	bash "$PROJECT_DIR/scripts/enable-acme-log.sh" enable || true
fi

# --- 4. user unit ----------------------------------------------------------
mkdir -p "$SYSTEMD_USER_DIR"
render_unit >"$UNIT_RENDERED"
if [ -f "$UNIT_DST" ] && ! cmp -s "$UNIT_RENDERED" "$UNIT_DST"; then
	backup="$UNIT_DST.bak.$(date +%Y%m%d-%H%M%S)"
	cp -p "$UNIT_DST" "$backup"
	log "installed unit differed; backup: $backup"
fi
install -m 0644 "$UNIT_RENDERED" "$UNIT_DST"
rm -f "$UNIT_RENDERED"
log "unit installed: $UNIT_DST"

systemctl --user daemon-reload
if [ "$START" = 1 ]; then
	# enable is idempotent; restart (not "enable --now") so an already running
	# service picks up the binary that was just rebuilt.
	systemctl --user enable acme-webui.service
	systemctl --user restart acme-webui.service
	log "service enabled and restarted"
	sleep 1
	systemctl --user --no-pager --lines=8 status acme-webui.service || true
else
	log "skipped start (--no-start); run: systemctl --user enable --now acme-webui.service"
fi

# --- health ----------------------------------------------------------------
listen=$(grep -E '^listen:' "$CONFIG" | head -n1 | sed -E 's/^listen:[[:space:]]*//; s/["'\'']//g')
listen=${listen:-127.0.0.1:8796}
if command -v curl >/dev/null 2>&1; then
	for _ in $(seq 1 20); do
		if curl -fsS "http://$listen/healthz" >/dev/null 2>&1; then
			log "health: ok (http://$listen/healthz)"
			break
		fi
		sleep 0.5
	done
fi

if [ "$WITH_CADDY" = 1 ]; then
	bash "$PROJECT_DIR/scripts/install-caddy-snippet.sh" install
else
	log "next: expose it through Caddy with"
	echo "      scripts/install-caddy-snippet.sh diff"
	echo "      scripts/install-caddy-snippet.sh install"
fi
