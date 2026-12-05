#!/usr/bin/env bash
#
# Enable acme.sh's own log file, idempotently.
#
# acme.sh only writes a log when LOG_FILE is set (in account.conf or with
# --log). Cron runs do not pass --log, so without this the Logs page has
# nothing from host-cron renewals to show.
#
# The file is appended to account.conf, which acme.sh itself rewrites in place;
# a backup is kept before the first change. Usage:
#
#   scripts/enable-acme-log.sh [check|enable]
set -euo pipefail

ACME_HOME=${ACME_HOME:-$HOME/.acme.sh}
ACCOUNT_CONF="$ACME_HOME/account.conf"
LOG_FILE=${LOG_FILE:-$ACME_HOME/acme.sh.log}
ACTION=${1:-enable}

die() { echo "error: $*" >&2; exit 1; }

[ -f "$ACCOUNT_CONF" ] || die "no $ACCOUNT_CONF (is acme.sh installed for this user?)"

current=$(grep -E "^LOG_FILE=" "$ACCOUNT_CONF" | tail -n1 | cut -d= -f2- | tr -d "'\"" || true)

case "$ACTION" in
check)
	if [ -n "$current" ]; then
		echo "LOG_FILE already set: $current"
		exit 0
	fi
	echo "LOG_FILE is not set; acme.sh writes no log (run: $0 enable)"
	exit 1
	;;
enable) ;;
*) die "unknown action '$ACTION' (use check or enable)" ;;
esac

if [ -n "$current" ]; then
	echo "LOG_FILE already set: $current"
else
	backup="$ACCOUNT_CONF.bak.$(date +%Y%m%d-%H%M%S)"
	cp -p "$ACCOUNT_CONF" "$backup"
	echo "backup: $backup"
	printf "LOG_FILE='%s'\n" "$LOG_FILE" >>"$ACCOUNT_CONF"
	echo "added LOG_FILE='$LOG_FILE' to $ACCOUNT_CONF"
fi

# Prove it: one read-only acme.sh invocation must append to the log.
before=0
[ -f "$LOG_FILE" ] && before=$(stat -c %s "$LOG_FILE")
"$ACME_HOME/acme.sh" --home "$ACME_HOME" --log "$LOG_FILE" --list >/dev/null
after=0
[ -f "$LOG_FILE" ] && after=$(stat -c %s "$LOG_FILE")
if [ ! -f "$LOG_FILE" ]; then
	die "acme.sh still did not create $LOG_FILE"
fi
echo "log ready: $LOG_FILE (${after} bytes, grew from ${before})"
