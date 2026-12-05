#!/usr/bin/env bash
#
# Install acme-webui on Linux.
#
# The mode follows the caller:
#   normal user: binary in ~/.local/bin, config in ~/.config/acme-webui/config.yaml,
#                state in ~/.local/state/acme-webui, systemd --user service
#   root:        binary in /usr/local/bin, config in /etc/acme-webui/config.yaml,
#                state in /var/lib/acme-webui, system-wide systemd service
#
# Usage:
#   sudo ./scripts/install.sh                 # root install (system service)
#   ./scripts/install.sh                      # user install (systemd --user)
#   ./scripts/install.sh --bin ./acme-webui   # install a prebuilt binary
#   ./scripts/install.sh --dry-run            # print what would happen
#   sudo ./scripts/install.sh --uninstall     # stop and remove the unit
#
# Options:
#   --root | --user   force a mode (default: auto-detect by uid)
#   --bin PATH        install this binary instead of building from source
#   --no-start        install but do not enable/start the service
#   --dry-run         print commands, change nothing
#   --uninstall       stop, disable and remove the unit (keeps config and state)
#   -h, --help        show this help
#
# The configuration file is never overwritten once it exists, and the service
# unit is only replaced after keeping a timestamped backup of a differing copy.
set -euo pipefail

PROJECT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
EXAMPLE="$PROJECT_DIR/acme-webui.example.yaml"

MODE=""
BIN_SRC=""
START=1
DRY_RUN=0
UNINSTALL=0

log() { echo "==> $*"; }
warn() { echo "warning: $*" >&2; }
die() { echo "error: $*" >&2; exit 1; }

usage() {
	sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
	case "$1" in
	--root) MODE=root ;;
	--user) MODE=user ;;
	--bin) shift; BIN_SRC=${1:?--bin needs a path} ;;
	--no-start) START=0 ;;
	--dry-run) DRY_RUN=1 ;;
	--uninstall) UNINSTALL=1 ;;
	-h | --help) usage; exit 0 ;;
	*) die "unknown argument $1 (try --help)" ;;
	esac
	shift
done

if [ -z "$MODE" ]; then
	if [ "$(id -u)" = 0 ]; then MODE=root; else MODE=user; fi
fi
if [ "$MODE" = root ] && [ "$(id -u)" != 0 ] && [ "$DRY_RUN" = 0 ]; then
	die "root mode needs root; run with sudo, or pass --user"
fi

# run executes a command unless --dry-run is set.
run() {
	if [ "$DRY_RUN" = 1 ]; then
		printf '  [dry-run] %s\n' "$*"
		return 0
	fi
	"$@"
}

if [ "$MODE" = root ]; then
	HOME_DIR=$(getent passwd root | cut -d: -f6)
	[ -n "$HOME_DIR" ] || HOME_DIR=/root
	BIN_DIR=/usr/local/bin
	CONFIG_DIR=/etc/acme-webui
	CONFIG="$CONFIG_DIR/config.yaml"
	STATE_DIR=/var/lib/acme-webui
	UNIT_DIR=/etc/systemd/system
	UNIT_SRC="$PROJECT_DIR/deploy/acme-webui.system.service"
	SYSTEMCTL=(systemctl)
else
	HOME_DIR=${HOME:?HOME is not set}
	BIN_DIR="$HOME_DIR/.local/bin"
	CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME_DIR/.config}/acme-webui"
	CONFIG="$CONFIG_DIR/config.yaml"
	STATE_DIR="${XDG_STATE_HOME:-$HOME_DIR/.local/state}/acme-webui"
	UNIT_DIR="${XDG_CONFIG_HOME:-$HOME_DIR/.config}/systemd/user"
	UNIT_SRC="$PROJECT_DIR/deploy/acme-webui.user.service"
	SYSTEMCTL=(systemctl --user)
fi
BIN="$BIN_DIR/acme-webui"
UNIT="$UNIT_DIR/acme-webui.service"

log "mode: $MODE (config $CONFIG, state $STATE_DIR)"

# --- uninstall -------------------------------------------------------------
if [ "$UNINSTALL" = 1 ]; then
	if [ -f "$UNIT" ]; then
		run "${SYSTEMCTL[@]}" disable --now acme-webui.service || true
		run rm -f "$UNIT"
		run "${SYSTEMCTL[@]}" daemon-reload
		log "removed $UNIT"
	else
		warn "no unit at $UNIT"
	fi
	log "kept the configuration ($CONFIG) and the state ($STATE_DIR)"
	exit 0
fi

# --- build -----------------------------------------------------------------
if [ -z "$BIN_SRC" ]; then
	command -v go >/dev/null 2>&1 || die "go is not installed; pass --bin with a prebuilt binary"
	log "building the binary"
	VERSION=$(git -C "$PROJECT_DIR" describe --tags --always --dirty 2>/dev/null || echo dev)
	if [ "$DRY_RUN" = 1 ]; then
		echo "  [dry-run] (cd $PROJECT_DIR && source scripts/goenv.sh && go build -trimpath -ldflags -X main.version=$VERSION -o bin/acme-webui .)"
	else
		(
			cd "$PROJECT_DIR"
			source scripts/goenv.sh
			go build -trimpath -ldflags "-X main.version=$VERSION" -o bin/acme-webui .
		)
	fi
	BIN_SRC="$PROJECT_DIR/bin/acme-webui"
fi
[ -f "$BIN_SRC" ] || die "binary not found: $BIN_SRC"

# --- config ----------------------------------------------------------------
if [ ! -f "$CONFIG" ]; then
	run mkdir -p "$CONFIG_DIR"
	run install -m 0600 "$EXAMPLE" "$CONFIG"
	log "created $CONFIG - set auth.allowed_origins and notify.ntfy.topic before exposing it"
else
	log "config exists, left untouched: $CONFIG"
	if [ "$(stat -c %a "$CONFIG")" != "600" ]; then
		warn "$CONFIG is not mode 0600; it can contain DNS credentials and an ntfy token"
	fi
fi

# The unit needs the acme.sh home; read it from the config (default ~/.acme.sh).
ACME_HOME=$(awk '
	/^acme:[[:space:]]*$/ { in_acme = 1; next }
	/^[^[:space:]#]/ { in_acme = 0 }
	in_acme && /^[[:space:]]+home:/ { sub(/^[[:space:]]+home:[[:space:]]*/, ""); gsub(/["'\'']/, ""); print; exit }
' "$CONFIG" 2>/dev/null || true)
[ -n "$ACME_HOME" ] || ACME_HOME="~/.acme.sh"
case "$ACME_HOME" in
"~") ACME_HOME="$HOME_DIR" ;;
"~/"*) ACME_HOME="$HOME_DIR/${ACME_HOME#\~/}" ;;
esac
LISTEN=$(sed -n 's/^listen:[[:space:]]*//p' "$CONFIG" 2>/dev/null | head -n1 | tr -d '"'"'"'')
[ -n "$LISTEN" ] || LISTEN=127.0.0.1:8796

# --- binary and state ------------------------------------------------------
run install -d -m 0755 "$BIN_DIR"
run install -m 0755 "$BIN_SRC" "$BIN"
log "installed $BIN"

run install -d -m 0700 "$STATE_DIR"
log "state dir: $STATE_DIR"

# --- systemd unit ----------------------------------------------------------
render_unit() {
	sed \
		-e "s|@PROJECT_DIR@|$PROJECT_DIR|g" \
		-e "s|@BIN@|$BIN|g" \
		-e "s|@CONFIG@|$CONFIG|g" \
		-e "s|@CONFIG_DIR@|$(dirname "$CONFIG")|g" \
		-e "s|@STATE_DIR@|$STATE_DIR|g" \
		-e "s|@ACME_HOME@|$ACME_HOME|g" \
		-e "s|@HOME@|$HOME_DIR|g" \
		"$UNIT_SRC"
}

run install -d -m 0755 "$UNIT_DIR"
RENDERED=$(mktemp)
trap 'rm -f "$RENDERED"' EXIT
render_unit >"$RENDERED"
if [ -f "$UNIT" ] && ! cmp -s "$RENDERED" "$UNIT"; then
	backup="$UNIT.bak.$(date +%Y%m%d-%H%M%S)"
	run cp -p "$UNIT" "$backup"
	log "installed unit differed; backup: $backup"
fi
run install -m 0644 "$RENDERED" "$UNIT"
log "unit installed: $UNIT"

# --- acme.sh log -----------------------------------------------------------
if [ -x "$ACME_HOME/acme.sh" ]; then
	if [ "$DRY_RUN" = 1 ]; then
		echo "  [dry-run] ACME_HOME=$ACME_HOME scripts/enable-acme-log.sh enable"
	else
		ACME_HOME="$ACME_HOME" bash "$PROJECT_DIR/scripts/enable-acme-log.sh" enable ||
			warn "could not enable the acme.sh log; the Logs page will be empty"
	fi
else
	warn "no acme.sh at $ACME_HOME; set acme.home in $CONFIG and run scripts/enable-acme-log.sh later"
fi

# --- start -----------------------------------------------------------------
run "${SYSTEMCTL[@]}" daemon-reload
if [ "$START" = 1 ]; then
	# enable is idempotent; restart (not "enable --now") so a rebuilt binary is
	# actually the one serving.
	run "${SYSTEMCTL[@]}" enable acme-webui.service
	run "${SYSTEMCTL[@]}" restart acme-webui.service
	log "service enabled and restarted"
	if [ "$DRY_RUN" = 0 ]; then
		"${SYSTEMCTL[@]}" --no-pager --lines=5 status acme-webui.service || true
	fi
else
	log "not started (--no-start); run: ${SYSTEMCTL[*]} enable --now acme-webui.service"
fi

# --- health ----------------------------------------------------------------
if [ "$DRY_RUN" = 0 ] && [ "$START" = 1 ] && command -v curl >/dev/null 2>&1; then
	healthy=0
	for _ in $(seq 1 20); do
		body=$(curl -fsS "http://$LISTEN/healthz" 2>/dev/null || true)
		case "$body" in
		*'"status":"ok"'*)
			log "health: ok (http://$LISTEN/healthz)"
			healthy=1
			break
			;;
		esac
		sleep 0.5
	done
	[ "$healthy" = 1 ] || warn "health check failed; inspect: ${SYSTEMCTL[*]} status acme-webui"
fi

cat <<EOF

acme-webui is installed.
  config   $CONFIG   (mode 0600; the UI edits it in place)
  state    $STATE_DIR
  service  acme-webui.service (${SYSTEMCTL[*]})

Next:
  1. Put an authenticating reverse proxy in front of http://$LISTEN.
     For this host's Caddy and tinyauth setup:
       scripts/install-caddy-snippet.sh diff
       scripts/install-caddy-snippet.sh install
  2. Set notify.ntfy.topic (Notifications page) to receive rotation pushes.
  3. Keep exactly one renewal owner: the host crontab, or schedule.enabled.
EOF
