# shellcheck shell=sh
# Section 19 of e2e.sh, which sources this file: an administrator's update request reaches the
# desktop service (opensased) and its answers come back (ADR-0065). The container has the marker
# of a .deb package but no updater service, so the installation itself must fail and say so;
# scripts/test-linux-packages.sh covers the packages.

UPD_C=osa-e2e-desktop
upd_exec() { docker exec "$UPD_C" "$@"; }
# upd_wait SECONDS JQ_FILTER: waits until the Control Plane's record of the device matches.
upd_wait() {
  i=0
  while :; do
    upd_dev="$(ctl client-updates devices -tenant "$TENANT" -json 2>/dev/null | jq -c --arg old "$UPD_OLD" '.[] | select(.deviceId as $id | ($old | split(" ") | index($id)) == null)' 2>/dev/null | tail -1)"
    printf '%s' "$upd_dev" | jq -e "$2" >/dev/null 2>&1 && return 0
    i=$((i + 2))
    [ "$i" -ge "$1" ] && return 1
    sleep 2
  done
}

log "client updates: starting the desktop service"
UPD_BIN="$(mktemp -d)"
UPD_V="-X github.com/yuky2020/opensase/pkg/version.Version=1.1.0"
if (cd ../.. && CGO_ENABLED=0 go build -ldflags "-s -w $UPD_V" -o "$UPD_BIN/" ./cmd/opensased ./cmd/opensase); then
  # The device under test is the one that is not in this list.
  UPD_OLD="$(ctl client-updates devices -tenant "$TENANT" -json 2>/dev/null | jq -r '[.[].deviceId] | join(" ")' 2>/dev/null || true)"
  docker rm -f "$UPD_C" >/dev/null 2>&1 || true
  docker compose --profile e2e run -d --no-deps --name "$UPD_C" --entrypoint sleep client 1800 >/dev/null
  docker cp -q "$UPD_BIN/opensased" "$UPD_C:/usr/bin/opensased"
  docker cp -q "$UPD_BIN/opensase" "$UPD_C:/usr/bin/opensase"
  upd_exec sh -c 'mkdir -p /usr/lib/opensase /run/opensase /var/lib/opensase && printf "deb\n" >/usr/lib/opensase/package-format
    cat /etc/ssl/certs/ca-certificates.crt /etc/opensase/root.crt >/tmp/ca.pem
    SSL_CERT_FILE=/tmp/ca.pem nohup /usr/bin/opensased >/tmp/opensased.log 2>&1 &'
  sleep 2
  if upd_exec opensase enroll -control https://controlplane:9443 -key-file /run/secrets/provisioning_key -name e2e-desktop >/dev/null &&
    upd_exec opensase connect >/dev/null; then
    ok "client updates: desktop service enrolled and connected"
  else
    ko "client updates: desktop service did not connect"
  fi
  if upd_wait 60 '.status.canInstall == true and .status.phase == "idle" and .clientVersion == "1.1.0"'; then
    ok "client updates: the device says that it can install updates"
  else
    ko "client updates: unexpected first report: $upd_dev"
  fi
  UPD_ID="$(printf '%s' "$upd_dev" | jq -r '.deviceId // ""')"
  if ctl client-updates request -tenant "$TENANT" -device "$UPD_ID" -version 99.0.0 >/dev/null; then
    ok "client updates: request accepted"
  else
    ko "client updates: request refused"
  fi
  # The new snapshot wakes the client. It refreshes /v1/edges at most once a minute, after a random
  # delay of up to 30 s, and the service looks at the result once a minute.
  if upd_wait 180 '.request.version == "99.0.0" and .status.phase == "waiting" and .status.requestId == .request.id and (.status.installBy // "" | sub("\\.[0-9]+"; "") | fromdateiso8601? // 0) > (now + 23 * 3600)'; then
    ok "client updates: the device received the request and waits for 24 hours at most"
  else
    ko "client updates: the device did not answer the request: $upd_dev"
  fi
  upd_exec curl -sS -m 10 -X POST --unix-socket /run/opensase/opensased.sock http://localhost/v1/update/install >/dev/null || true
  if upd_wait 100 '.status.phase == "failed" and (.status.error | length) > 0'; then
    ok "client updates: a failed installation is reported with its reason"
  else
    ko "client updates: failure not reported: $upd_dev"
  fi
  # The installer restarts the service: the kill switch must stay on until it is back. A stand-in
  # for the updater service only says that it is installing.
  cat >"$UPD_BIN/rc-service" <<'EOF'
#!/bin/sh
[ "$2" = start ] || exit 0
mkdir -p /var/lib/opensase-update
sed 's/.*"id":"\([0-9a-f]*\)".*/{"id":"\1","phase":"installing"}/' /var/lib/opensase/install-request.json >/var/lib/opensase-update/state.json
EOF
  chmod 755 "$UPD_BIN/rc-service"
  docker cp -q "$UPD_BIN/rc-service" "$UPD_C:/sbin/rc-service"
  upd_exec curl -sS -m 10 -X POST --unix-socket /run/opensase/opensased.sock http://localhost/v1/update/install >/dev/null || true
  if upd_wait 30 '.status.phase == "installing"'; then ok "client updates: installation reported"; else ko "client updates: installation not reported: $upd_dev"; fi
  upd_exec sh -c 'kill -TERM "$(pidof opensased)"; for _ in 1 2 3 4 5 6 7 8 9 10; do pidof opensased >/dev/null || break; sleep 1; done'
  upd_tables="$(upd_exec nft list tables 2>/dev/null || true)"
  if has "$upd_tables" opensase_killswitch_update && ! upd_exec ip link show "$TUN" >/dev/null 2>&1 && ! upd_exec nc -z -w 3 1.1.1.1 443 >/dev/null 2>&1; then
    ok "client updates: with the service stopped, the kill switch still blocks"
  else
    ko "client updates: no kill switch while the service is stopped: $upd_tables"
  fi
  upd_exec sh -c 'SSL_CERT_FILE=/tmp/ca.pem nohup /usr/bin/opensased >>/tmp/opensased.log 2>&1 &'
  i=0
  until site_code upd_exec >/dev/null; do
    i=$((i + 1))
    [ "$i" -ge 10 ] && break
    sleep 2
  done
  upd_tables="$(upd_exec nft list tables 2>/dev/null || true)"
  if [ "$i" -lt 10 ] && ! has "$upd_tables" opensase_killswitch_update && has "$upd_tables" 'opensase_killswitch$'; then
    ok "client updates: the restarted service connects and takes over the kill switch"
  else
    ko "client updates: no connection after the restart, or the old table is left: $upd_tables"
  fi
  if upd_wait 60 '.status.phase == "failed"'; then
    ok "client updates: an installation that did not change the version is reported as failed"
  else
    ko "client updates: outcome after the restart: $upd_dev"
  fi
  UPD_REQ="$(printf '%s' "$upd_dev" | jq -r '.request.id // ""')"
  ctl client-updates cancel -tenant "$TENANT" -id "$UPD_REQ" >/dev/null || ko "client updates: request not cancelled"
  if upd_wait 60 '.request == null'; then ok "client updates: request cancelled"; else ko "client updates: request still open: $upd_dev"; fi
  if [ "$FAIL" -gt 0 ]; then upd_exec tail -30 /tmp/opensased.log >&2 || true; fi
  docker rm -f "$UPD_C" >/dev/null 2>&1 || true
else
  ko "client updates: building the desktop service failed"
fi
rm -rf "$UPD_BIN"
