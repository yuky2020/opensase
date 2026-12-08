#!/bin/sh
# Entrypoint for OpenSASE Suricata IPS/IDS sidecars (ADR-0046).
# Downloads ET Open rules via suricata-update at start and refreshes them daily,
# sending SIGUSR2 to Suricata for live rule reload.
set -eu

RULE_DIR="${SURICATA_RULE_DIR:-/var/lib/suricata/rules}"
LOCAL_RULES="${SURICATA_LOCAL_RULES:-/etc/suricata/local.rules}"
UPDATE_INTERVAL="${SURICATA_UPDATE_INTERVAL:-86400}"
EVE_SOCK="${SURICATA_EVE_SOCKET:-/run/opensase-ips/eve.sock}"

mkdir -p "$RULE_DIR"
if [ -f "$LOCAL_RULES" ]; then
  cp "$LOCAL_RULES" "$RULE_DIR/local.rules"
elif [ ! -f "$RULE_DIR/local.rules" ]; then
  : > "$RULE_DIR/local.rules"
fi

# Fetch ET Open rules at startup. If offline and cached rules exist, continue with them.
if ! suricata-update --no-test; then
  echo "opensase-suricata: initial suricata-update failed; continuing with existing rules if present" >&2
  [ -f "$RULE_DIR/suricata.rules" ] || : > "$RULE_DIR/suricata.rules"
fi

# Wait briefly for the Edge to create its EVE Unix stream listener.
i=0
while [ ! -S "$EVE_SOCK" ] && [ "$i" -lt 30 ]; do
  sleep 1
  i=$((i + 1))
done

suricata -c /etc/suricata/suricata.yaml --include /etc/suricata/opensase.yaml "$@" &
SURICATA_PID=$!

# Daily ET Open refresh with live rule reload (SIGUSR2).
(
  while kill -0 "$SURICATA_PID" 2>/dev/null; do
    sleep "$UPDATE_INTERVAL" &
    wait $! 2>/dev/null || break
    if [ -f "$LOCAL_RULES" ]; then
      cp "$LOCAL_RULES" "$RULE_DIR/local.rules"
    fi
    if suricata-update --no-test; then
      kill -USR2 "$SURICATA_PID" 2>/dev/null || true
    fi
  done
) &
UPDATER_PID=$!

trap 'kill -TERM "$SURICATA_PID" "$UPDATER_PID" 2>/dev/null || true; wait "$SURICATA_PID" 2>/dev/null || true; exit 0' INT TERM

wait "$SURICATA_PID"
RC=$?
kill "$UPDATER_PID" 2>/dev/null || true
exit "$RC"
