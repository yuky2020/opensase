#!/usr/bin/env bash
# End-to-end test for the Edge backbone across two Edges (ADR-0050).
set -euo pipefail
cd "$(dirname "$0")"

TENANT="${TENANT:-acme}"
TUN="${CLIENT_TUN:-osase0}"
EDGE1_V4="172.31.250.2"
EDGE1_V6="fd7a:5a5e:ff::2"
PASS=0
FAIL=0
CLIENT_EDGE1_BLOCKED=0

log() { printf '\033[1;34m==>\033[0m %s\n' "$*" >&2; }
ok() { PASS=$((PASS + 1)); printf '\033[1;32mPASS\033[0m %s\n' "$*"; }
ko() { FAIL=$((FAIL + 1)); printf '\033[1;31mFAIL\033[0m %s\n' "$*"; }
ctl() { docker compose run --rm --no-deps -T ctl "$@"; }
cexec() { docker compose --profile e2e exec -T client "$@"; }
gexec() { docker compose --profile e2e exec -T gateway "$@"; }
wexec() { docker compose --profile e2e exec -T workload "$@"; }

get_client_edge() {
  docker compose --profile e2e logs --tail 30 client 2>/dev/null | grep -o '"edge":"[^"]*"' | tail -1 | cut -d'"' -f4 || true
}

get_gateway_edge() {
  docker compose --profile e2e logs gateway 2>/dev/null | grep -o '"edge":"[^"]*"' | tail -1 | cut -d'"' -f4 || true
}

get_tunnel_ip() {
  cexec ip -4 -o addr show "$TUN" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 || true
}

export COMPOSE_FILE="docker-compose.yml:docker-compose.failover.yml"

# Preserve maintainer / existing dev state.
BACKUP_DIR=""
if [ -d pki ] || [ -d data ] || [ -d edge-state ] || [ -d edge2-state ] || [ -d connector-state ] || [ -f .env ]; then
  BACKUP_DIR="$(mktemp -d -t opensase-backbone-backup.XXXXXX)"
  for item in pki data connector-state edge-state edge2-state .env provisioning.key connector.key; do
    if [ -e "$item" ]; then
      cp -a "$item" "$BACKUP_DIR/"
    fi
  done
fi

restore_state() {
  local exit_code=$?
  if [ "$exit_code" -ne 0 ] || [ "$FAIL" -ne 0 ]; then
    log "test failed, dumping compose logs"
    docker compose --profile e2e logs --tail 200 || true
  fi
  if [ "$CLIENT_EDGE1_BLOCKED" -eq 1 ]; then
    log "removing client iptables rules blocking edge-1"
    cexec iptables -D OUTPUT -d "$EDGE1_V4" -j DROP >/dev/null 2>&1 || true
    cexec ip6tables -D OUTPUT -d "$EDGE1_V6" -j DROP >/dev/null 2>&1 || true
    cexec iptables -D INPUT -s "$EDGE1_V4" -j DROP >/dev/null 2>&1 || true
    cexec ip6tables -D INPUT -s "$EDGE1_V6" -j DROP >/dev/null 2>&1 || true
  fi
  rm -f .backbone-policy.json .backbone-policy-no-icmp.json
  log "cleaning up test stack"
  docker compose --profile e2e down -v || true
  if [ -n "$BACKUP_DIR" ] && [ -d "$BACKUP_DIR" ]; then
    log "restoring pre-test state"
    for item in pki data connector-state edge-state edge2-state .env provisioning.key connector.key; do
      rm -rf "$item"
      if [ -e "$BACKUP_DIR/$item" ]; then
        cp -a "$BACKUP_DIR/$item" ./
      fi
    done
    rm -rf "$BACKUP_DIR"
  fi
  exit "$exit_code"
}
trap restore_state EXIT INT TERM

# Preserve offline category fixture or URL settings if set by runner / maintainer.
if [ -n "$BACKUP_DIR" ] && [ -f "$BACKUP_DIR/data/categories.tar.gz" ]; then
  mkdir -p data
  cp "$BACKUP_DIR/data/categories.tar.gz" data/categories.tar.gz
fi
if [ -n "$BACKUP_DIR" ] && [ -f "$BACKUP_DIR/.env" ] && grep -q '^CATEGORIES_URL=' "$BACKUP_DIR/.env"; then
  printf 'CATEGORIES_URL=\n' >.env
fi

# 1. Bootstrap with both Edges (backbone enabled by docker-compose.failover.yml) and start e2e services.
log "bootstrapping dev stack with edge-1 and edge-2 (backbone enabled)"
./bootstrap.sh

docker compose up -d controlplane edge edge2
ctl edge add -id edge-2 >/dev/null 2>&1 || true

log "building and starting client, gateway and workload"
docker compose --profile e2e build client
docker compose --profile e2e rm -sf client gateway workload >/dev/null 2>&1 || true
docker volume rm opensase_clientstate >/dev/null 2>&1 || true
docker volume rm opensase_gatewaystate >/dev/null 2>&1 || true
docker compose --profile e2e up -d client gateway workload

log "waiting for the client tunnel address on $TUN"
i=0
until cexec ip -4 addr show "$TUN" 2>/dev/null | grep 'inet 100\.' >/dev/null; do
  i=$((i + 1))
  if [ "$i" -ge 60 ]; then
    ko "client tunnel did not come up within 60s"
    exit 1
  fi
  sleep 1
done
ok "client tunnel up: $(cexec ip -4 -o addr show "$TUN" | awk '{print $4}')"
cexec sh -c 'grep -q "^nameserver 100.64.0.1" /etc/resolv.conf || echo "nameserver 100.64.0.1" >/etc/resolv.conf' || true

log "waiting for the gateway tunnel"
i=0
until docker compose --profile e2e logs gateway 2>/dev/null | grep -F 'workload gateway active' >/dev/null; do
  i=$((i + 1))
  if [ "$i" -ge 60 ]; then
    ko "gateway did not become active within 60s"
    exit 1
  fi
  sleep 1
done
ok "gateway tunnel up and forwarding 10.30.0.0/24"

wexec sh -c 'ip route replace default via 10.30.0.2 && echo "nameserver 1.1.1.1" >/etc/resolv.conf'

# 2. Both devices must start on edge-1.
log "verifying client and gateway are on edge-1"
client_edge=""
for _ in $(seq 1 20); do
  client_edge="$(get_client_edge)"
  if [ "$client_edge" = "edge-1" ]; then
    break
  fi
  sleep 1
done
if [ "$client_edge" = "edge-1" ]; then
  ok "client connected to edge-1"
else
  ko "client connected to '$client_edge', expected edge-1"
  exit 1
fi

gw_edge=""
for _ in $(seq 1 20); do
  gw_edge="$(get_gateway_edge)"
  if [ "$gw_edge" = "edge-1" ]; then
    break
  fi
  sleep 1
done
if [ "$gw_edge" = "edge-1" ]; then
  ok "gateway connected to edge-1"
else
  ko "gateway connected to '$gw_edge', expected edge-1"
  exit 1
fi

# 3. Backbone up: edge-entrypoint.sh does not wire -ops-listen, so check the PSK log on both Edges.
log "waiting up to 60s for backbone PSK installation on edge-1 and edge-2"
bb_up=false
for _ in $(seq 1 60); do
  if docker compose logs edge 2>/dev/null | grep -F 'backbone psk installed' >/dev/null &&
     docker compose logs edge2 2>/dev/null | grep -F 'backbone psk installed' >/dev/null; then
    bb_up=true
    break
  fi
  sleep 1
done
if [ "$bb_up" = true ]; then
  ok "backbone: PSK installed on edge-1 and edge-2"
else
  ko "backbone: PSK not installed on both Edges within 60s"
  exit 1
fi

# 4. Create and claim routed site vpc, start workload listener, and apply mesh policy.
log "configuring routed site vpc and mesh policy"
gw_dev="$(docker compose --profile e2e logs gateway 2>/dev/null | grep -o '"deviceId":"[^"]*"' | tail -1 | cut -d'"' -f4 || true)"
if [ -z "$gw_dev" ]; then
  gw_dev="$(ctl devices -tenant "$TENANT" 2>/dev/null | awk '$3 == "e2e-gateway" && $5 == "false" {id=$1} END {print id}' || true)"
fi
if [ -z "$gw_dev" ]; then
  ko "failed to get gateway device ID"
  exit 1
fi

docker compose --profile e2e exec -d -T workload sh -c 'nc -lk 8081 >/dev/null 2>&1' >/dev/null 2>&1 || true

old_vpc="$(ctl site list -tenant "$TENANT" -json 2>/dev/null | jq -r '.[] | select(.name == "vpc") | .id' 2>/dev/null | head -1 || true)"
if [ -n "$old_vpc" ]; then
  ctl site rm -tenant "$TENANT" -id "$old_vpc" >/dev/null 2>&1 || true
fi

ctl device-routes set -tenant "$TENANT" -device "$gw_dev" >/dev/null
if ! ctl site add -tenant "$TENANT" -name vpc -subnets 10.30.0.0/24,10.31.0.0/24 -mode routed -connectors "$gw_dev" >/dev/null; then
  ko "failed to create routed site vpc"
  exit 1
fi
if ! gexec opensase-client site-active -state /var/lib/opensase-client -site vpc >/dev/null; then
  ko "gateway failed to claim site vpc"
  exit 1
fi
ok "routed site vpc created and claimed by gateway ($gw_dev)"

jq '.mesh = {rules: [{id: "bb-icmp", from: {all: true}, to: {all: true}, protocol: "icmp"}, {id: "bb-site", from: {all: true}, to: {sites: ["vpc"]}, protocol: "tcp", ports: [{from: 8081}]}]}' \
  policy.example.json >.backbone-policy.json
ctl policy set -tenant "$TENANT" -f /work/.backbone-policy.json >/dev/null
ok "mesh policy applied (bb-icmp, bb-site)"

# 5. Same-Edge baseline: client pings gateway and reaches workload in site vpc on edge-1.
gw_ip4="$(gexec ip -4 -o addr show "$TUN" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 || true)"
if [ -z "$gw_ip4" ]; then
  ko "baseline: gateway has no tunnel IPv4 address on $TUN"
  exit 1
fi
client_ip4="$(get_tunnel_ip)"
if [ -z "$client_ip4" ]; then
  ko "baseline: client has no tunnel IPv4 address on $TUN"
  exit 1
fi

log "same-Edge baseline: client ($client_ip4) -> gateway ($gw_ip4) and 10.30.0.10:8081"
baseline_ping=false
deadline=$(( $(date +%s) + 40 ))
while :; do
  if cexec ping -c 2 -W 2 "$gw_ip4" >/dev/null 2>&1; then
    baseline_ping=true
    break
  fi
  if [ "$(date +%s)" -ge "$deadline" ]; then
    break
  fi
  sleep 2
done
if [ "$baseline_ping" = true ]; then
  ok "baseline: client pings gateway ($gw_ip4) on edge-1"
else
  ko "baseline: client could not ping gateway ($gw_ip4) on edge-1 within 40s"
fi

baseline_site=false
deadline=$(( $(date +%s) + 40 ))
while :; do
  if cexec nc -z -w 5 10.30.0.10 8081 >/dev/null 2>&1; then
    baseline_site=true
    break
  fi
  if [ "$(date +%s)" -ge "$deadline" ]; then
    break
  fi
  sleep 2
done
if [ "$baseline_site" = true ]; then
  ok "baseline: client reaches 10.30.0.10:8081 (site vpc) on edge-1"
else
  ko "baseline: client could not reach 10.30.0.10:8081 (site vpc) on edge-1 within 40s"
fi

# 6. Move only the client to edge-2 by blocking edge-1 inside the client container.
log "waiting 12s for client tunnel to become idle (exceeding probeIdle)"
sleep 12

log "blocking edge-1 ($EDGE1_V4, $EDGE1_V6) inside the client container"
CLIENT_EDGE1_BLOCKED=1
cexec iptables -I OUTPUT -d "$EDGE1_V4" -j DROP
cexec ip6tables -I OUTPUT -d "$EDGE1_V6" -j DROP
# Both directions, like a real outage: packets from edge-1 (handshake initiations for the
# gateway's mesh traffic) would otherwise keep the old tunnel looking alive.
cexec iptables -I INPUT -s "$EDGE1_V4" -j DROP
cexec ip6tables -I INPUT -s "$EDGE1_V6" -j DROP

log "waiting up to 90s for client failover to edge-2"
moved=false
current_edge=""
for _ in $(seq 1 90); do
  current_edge="$(get_client_edge)"
  if [ "$current_edge" = "edge-2" ]; then
    moved=true
    break
  fi
  sleep 1
done
if [ "$moved" = true ]; then
  ok "client moved to edge-2"
else
  ko "client did not move to edge-2 within 90s (last edge: '$current_edge')"
  exit 1
fi

gw_edge="$(get_gateway_edge)"
if [ "$gw_edge" = "edge-1" ]; then
  ok "gateway is still on edge-1"
else
  ko "gateway moved away from edge-1 (last edge: '$gw_edge')"
  exit 1
fi

# 7. Across Edges: client on edge-2 reaches gateway and site vpc on edge-1 via backbone.
log "testing cross-Edge ping (client on edge-2 -> gateway $gw_ip4 on edge-1)"
ping_ok=false
deadline=$(( $(date +%s) + 60 ))
while :; do
  if cexec ping -c 1 -W 2 "$gw_ip4" >/dev/null 2>&1; then
    ping_ok=true
    break
  fi
  if [ "$(date +%s)" -ge "$deadline" ]; then
    break
  fi
  sleep 2
done
if [ "$ping_ok" = true ]; then
  ok "backbone: client on edge-2 pings gateway on edge-1"
else
  ko "backbone: client on edge-2 could not ping gateway ($gw_ip4) on edge-1 within 60s"
fi

log "testing cross-Edge access to site vpc (10.30.0.10:8081)"
site_ok=false
deadline=$(( $(date +%s) + 30 ))
while :; do
  if cexec nc -z -w 5 10.30.0.10 8081 >/dev/null 2>&1; then
    site_ok=true
    break
  fi
  if [ "$(date +%s)" -ge "$deadline" ]; then
    break
  fi
  sleep 2
done
if [ "$site_ok" = true ]; then
  ok "backbone: client on edge-2 reaches site vpc behind edge-1"
else
  ko "backbone: client on edge-2 could not reach 10.30.0.10:8081 (site vpc) within 30s"
fi

# 8. Policy enforcement across Edges: drop bb-icmp, keep bb-site.
log "removing bb-icmp rule and waiting 25s for policy propagation"
jq '.mesh = {rules: [{id: "bb-site", from: {all: true}, to: {sites: ["vpc"]}, protocol: "tcp", ports: [{from: 8081}]}]}' \
  policy.example.json >.backbone-policy-no-icmp.json
ctl policy set -tenant "$TENANT" -f /work/.backbone-policy-no-icmp.json >/dev/null
sleep 25

if cexec ping -c 1 -W 2 "$gw_ip4" >/dev/null 2>&1; then
  ko "backbone: ping still succeeded after bb-icmp rule was removed"
else
  ok "backbone: mesh rule removed, ping blocked"
fi

if cexec nc -z -w 5 10.30.0.10 9999 >/dev/null 2>&1; then
  ko "backbone: 10.30.0.10:9999 reachable despite not being in bb-site"
else
  ok "backbone: 10.30.0.10:9999 blocked (port not in bb-site rule)"
fi

# Restore example policy and private apps.
ctl policy set -tenant "$TENANT" -f /work/policy.example.json >/dev/null
ctl app set -tenant "$TENANT" -file /work/apps.example.json >/dev/null
rm -f .backbone-policy.json .backbone-policy-no-icmp.json

# Summary and exit.
echo
printf 'backbone: %d passed, %d failed\n' "$PASS" "$FAIL"
if [ "$FAIL" -ne 0 ]; then
  exit 1
fi
exit 0
