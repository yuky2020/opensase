#!/bin/sh
# End-to-end test of the dev stack (run bootstrap.sh first). Starts the headless Linux
# client container, enrolls it, brings up the PQ WireGuard tunnel and checks:
#   1. HTTPS to the internet works through the Edge (NAT),
#   2. a blocklisted domain fails DNS at the Edge resolver,
#   3. TCP port 25 is blocked,
#   4. flows show up in `opensasectl flows` (device and edge records),
#   5. Edge built-in rules: no cloud metadata, no third-party DNS, no DoT (review #3, #6),
#   6. the client renewed its certificate (-renew-now, POST /v1/renew, review #4),
#   7. deployment hardening: Edge runs unprivileged and only sees pki/edge; the Control
#      Plane never mounts Edge keys (review #2),
#   8. ZTNA (ADR-0013): intranet.acme.internal resolves to a synthetic address and is served
#      through the Connector from the corp network, which the Edge cannot reach; a port
#      outside the app fails; after `opensasectl connector revoke` access fails within ~20s.
#      Destructive: the connector stays revoked (re-run bootstrap.sh to add a new one).
#  18. Forwarding (ADR-0060), run with section 8: exit.test leaves through the Connector (TCP and
#      UDP) and the flow records say so; a target the Connector cannot open never falls back;
#      with the Connector stopped, fallback "block" fails and fallback "edge" leaves from the Edge.
#  10. Workload Gateway (ADR-0015): a workload on an internal subnet, with no Client, reaches the
#      internet and the private app only through the gateway; policy and DNS policy apply;
#      forwarded traffic cannot bypass the tunnel; healthz answers 200; GENEVE encapsulated DNS
#      query answered with same VNI and option; routed mode flow records show workload source.
#      Site exit (ADR-0060): with the site's egress setting on, a forwarding rule by address
#      sends TCP, UDP and inspected traffic out of the gateway's own line; off, it blocks.
#  11. Web and SaaS control (ADR-0017): a blocked SaaS app fails DNS, and connecting to it by
#      address (curl --connect-to, no DNS) is reset by the Edge on its TLS SNI, while the
#      same request naming the address's own host completes.
#  12. TLS inspection (ADR-0018): with web.inspect on, HTTPS is served with a certificate from
#      the tenant's inspection root (trusted only with that root), a URL rule blocks one path
#      with 403, a DLP rule refuses an upload with a card number (ADR-0019), the EICAR test
#      file is refused by the ClamAV scan (ADR-0020), a bypassed
#      domain keeps the server's own certificate; read-only browsing (ADR-0057) lets a GET
#      through and refuses a form POST, a file download and an HTTP/2 PUT; then the example
#      policy is restored.
#  13. Web categories (ADR-0022): with "gambling" blocked, a UT1 gambling domain fails DNS at
#      the Edge and is reset by SNI; the block is recorded. SafeSearch (ADR-0025): Google
#      resolves to its safe hostname and cannot be reached over another address. Then the
#      policy is restored.
#  14. End-to-end IPv6 (issue #74): fd7a:5a5e:: tunnel address, ip -6 route via $TUN, Edge
#      IPv6 DNS (allowed + blocked AAAA), IPv6 HTTPS egress (when Edge has IPv6 WAN), IPv6
#      TCP/25 policy block, third-party IPv6 DNS/DoT block, and IPv6 device mesh (icmpv6).
#  15. TCP 443 fallback (ADR-0056): with UDP to the Edge's WireGuard port dropped in the client
#      container, the client switches to WireGuard over TLS on the session port within
#      udpStaleAfter (135 s), reports "transport":"tcp", HTTPS still works, and the Edge logs
#      the TCP tunnel. The return to UDP (probe every 5 min) is covered by unit tests.
#  16. Risk categories (design 2026-12-15): once the Control Plane has the newly registered and
#      popular-site lists, a new tenant starts with the default policy; under it a never-seen
#      domain fails DNS (unknown), a popular site works, a newly registered domain fails DNS
#      and is reset by SNI, HTTPS to a bare public address is reset, and the blocks are
#      recorded. Then the example policy is restored.
#  17. Browser isolation (ADR-0059), only with an isolation node (ISOLATION=1 ./bootstrap.sh):
#      isolated.test (an isolate rule) opens in the headless WebRTC viewer isolation-check over
#      the tunnel: viewer headers and ticket, subresource refusal, decoded video frames, end of
#      session, takes a safe copy of a PDF (ADR-0073);
#      flow records isolate:url and where "isolation"; blocked.test stays blocked in
#      the remote browser; no session container is left.
#  19. Client updates (ADR-0065), in e2e-client-update.sh: an administrator's request reaches the
#      desktop service, which answers with its deadline and later with the outcome; the kill
#      switch stays on while the service restarts.
#   9. Private Edge offline operation (ADR-0014): with the Control Plane stopped, the Edge
#      restarts from its state cache, the client reconnects, policy is still enforced, and
#      flows land in the Edge's local flow log.
set -eu
cd "$(dirname "$0")"
[ -f .env ] || { echo "e2e: run ./bootstrap.sh first" >&2; exit 1; }
TENANT="${TENANT:-acme}"
TUN="${CLIENT_TUN:-osase0}"
ORIGIN=198.51.100.10

log() { printf '\033[1;34m==>\033[0m %s\n' "$*" >&2; }
ctl() { docker compose run --rm --no-deps -T ctl "$@"; }
cexec() { docker compose --profile e2e exec -T client "$@"; }
has() {
  grep -q -- "$2" <<EOF
$1
EOF
}

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); printf '\033[1;32mPASS\033[0m %s\n' "$*"; }
ko() { FAIL=$((FAIL + 1)); printf '\033[1;31mFAIL\033[0m %s\n' "$*"; }

# site_code RUNNER [curl option...]: prints the HTTP status of a public site, fetched with cexec or
# wexec. True for 2xx and 3xx. There are two sites because one alone sometimes refuses the
# addresses of CI runners (403), which says nothing about the tunnel.
site_code() {
  runner="$1"
  shift
  for site in https://example.com https://www.debian.org; do
    status="$("$runner" curl -sS -m 15 -o /dev/null -w '%{http_code}' "$@" "$site" 2>&1 || true)"
    case "$status" in
      2??|3??) printf '%s' "$status"; return 0 ;;
    esac
  done
  printf '%s' "$status"
  return 1
}

log "building and starting a fresh client (new enrollment)"
docker compose --profile e2e build client
docker compose --profile e2e rm -sf client >/dev/null 2>&1 || true
docker volume rm opensase_clientstate >/dev/null 2>&1 || true
docker compose --profile e2e up -d client
# Malware scanner (ADR-0020): it loads its signatures while the other sections run.
docker compose --profile av up -d clamav >/dev/null 2>&1 || true
docker compose --profile av up -d --build ocr >/dev/null 2>&1 || true

log "waiting for the tunnel address on $TUN"
i=0
until cexec ip -4 addr show "$TUN" 2>/dev/null | grep -q 'inet 100\.'; do
  i=$((i + 1))
  if [ "$i" -ge 60 ]; then
    ko "tunnel did not come up within 60s"
    docker compose --profile e2e logs --tail 80 client edge >&2
    exit 1
  fi
  sleep 1
done
ok "tunnel up: $(cexec ip -4 -o addr show "$TUN" | awk '{print $4}')"
cexec sh -c 'grep -q "^nameserver 100.64.0.1" /etc/resolv.conf || echo "nameserver 100.64.0.1" >/etc/resolv.conf'

if cexec ip route get 1.1.1.1 | grep -q "dev $TUN"; then ok "internet routes via $TUN"; else ko "internet not routed via $TUN: $(cexec ip route get 1.1.1.1)"; fi

# 1. HTTPS through the Edge. Retry: the first SYN of a new flow can race the first handshake.
code=""
for _ in 1 2 3 4 5; do
  code="$(site_code cexec)" && break
  sleep 2
done
case "$code" in
  2??|3??) ok "HTTPS to a public site -> HTTP $code" ;;
  *) ko "HTTPS to a public site: $code" ;;
esac

# 2. DNS policy: blocklisted names fail, other names resolve (Edge resolver and system resolver).
if cexec dig +time=5 +tries=1 @100.64.0.1 ads.doubleclick.net A | grep -q 'status: NXDOMAIN'; then
  ok "Edge resolver: ads.doubleclick.net -> NXDOMAIN"
else
  ko "Edge resolver did not block ads.doubleclick.net: $(cexec dig +time=5 +tries=1 @100.64.0.1 ads.doubleclick.net A 2>&1 | grep -E 'status|ANSWER' | head -2)"
fi
if out="$(cexec nslookup ads.doubleclick.net 2>&1)"; then
  ko "system resolver resolved ads.doubleclick.net: $out"
else
  ok "system resolver: ads.doubleclick.net fails"
fi
ex4=""
for _ in 1 2 3; do
  ex4="$(cexec dig +short +time=5 +tries=1 @100.64.0.1 example.com A 2>/dev/null || true)"
  [ -n "$ex4" ] && break
  sleep 2
done
if [ -n "$ex4" ]; then
  ok "Edge resolver: example.com resolves"
else
  ko "Edge resolver failed for example.com"
fi

# 3. Port 25 is blocked (RST from the client firewall or the Edge).
if out="$(cexec nc -z -w 5 smtp.gmail.com 25 2>&1)"; then
  ko "TCP 25 to smtp.gmail.com connected: $out"
else
  ok "TCP 25 blocked ($out)"
fi
# Control: another port to the same host works, so the failure above is policy.
smtp587=no
for _ in 1 2 3; do
  if cexec nc -z -w 5 smtp.gmail.com 587 >/dev/null 2>&1; then
    smtp587=yes
    break
  fi
  sleep 2
done
if [ "$smtp587" = yes ]; then ok "control: TCP 587 to smtp.gmail.com connects"; else ko "control: TCP 587 to smtp.gmail.com failed"; fi

# 5. Built-in Edge rules (before any policy; the client firewall may block some first).
if out="$(cexec curl -sS -m 5 -o /dev/null http://169.254.169.254/latest/meta-data/ 2>&1)"; then
  ko "cloud metadata 169.254.169.254 reachable: $out"
else
  ok "cloud metadata 169.254.169.254 unreachable"
fi
if [ -n "$(cexec dig +short +time=3 +tries=1 @8.8.8.8 example.com A 2>/dev/null | grep -E '^[0-9.]+$')" ]; then
  ko "third-party DNS (dig @8.8.8.8) answered"
else
  ok "third-party DNS (dig @8.8.8.8 example.com) fails"
fi
if out="$(cexec nc -z -w 5 1.1.1.1 853 2>&1)"; then
  ko "DoT to 1.1.1.1:853 connected: $out"
else
  ok "DoT to 1.1.1.1:853 blocked"
fi

# 14. End-to-end IPv6 (issue #74): tunnel address, routes, Edge IPv6 DNS, egress, policy
# and built-in rules.
ip6="$(cexec ip -6 -o addr show "$TUN" 2>/dev/null | awk '{print $4}' | grep '^fd7a:5a5e::' | head -1 || true)"
if [ -n "$ip6" ]; then
  ok "IPv6 tunnel address: $ip6"
else
  ko "no fd7a:5a5e:: IPv6 address on $TUN"
fi
r6_bad=""
for dst6 in 2001:4860:4860::8888 fd00::1; do
  r6="$(cexec ip -6 route get "$dst6" 2>&1 || true)"
  case "$r6" in
    *"dev $TUN"*) ;;
    *) r6_bad="$r6_bad $dst6=($r6)" ;;
  esac
done
if [ -z "$r6_bad" ]; then
  ok "IPv6 routes via $TUN"
else
  ko "IPv6 not routed via $TUN:$r6_bad"
fi
if cexec sh -c 'ping -6 -c 1 -W 3 fd7a:5a5e::1 >/dev/null 2>&1 || ping6 -c 1 -W 3 fd7a:5a5e::1 >/dev/null 2>&1'; then
  ok "IPv6 ping to Edge fd7a:5a5e::1"
else
  ko "IPv6 ping to Edge fd7a:5a5e::1 failed"
fi
ex6=""
for _ in 1 2 3; do
  ex6="$(cexec dig +short +time=5 +tries=1 @fd7a:5a5e::1 example.com AAAA 2>/dev/null | grep -E '^[0-9a-fA-F:]+$' | head -1 || true)"
  [ -n "$ex6" ] && break
  sleep 2
done
if [ -n "$ex6" ]; then
  ok "Edge IPv6 resolver: example.com AAAA -> $ex6"
else
  ko "Edge IPv6 resolver failed for example.com AAAA"
fi
if cexec dig +time=5 +tries=1 @fd7a:5a5e::1 blocked.opensase.test AAAA 2>/dev/null | grep -q 'status: NXDOMAIN'; then
  ok "Edge IPv6 resolver: blocked.opensase.test AAAA -> NXDOMAIN"
else
  ko "Edge IPv6 resolver did not block blocked.opensase.test AAAA: $(cexec dig +time=5 +tries=1 @fd7a:5a5e::1 blocked.opensase.test AAAA 2>&1 | grep -E 'status|ANSWER' | head -2 || true)"
fi
code6=""
for _ in 1 2 3; do
  code6="$(site_code cexec -6)" && break
  sleep 2
done
case "$code6" in
  2??|3??) ok "HTTPS over IPv6 to a public site -> HTTP $code6" ;;
  *)
    if [ -n "$ex6" ] && docker compose exec -T edge nc -z -w 4 "$ex6" 443 >/dev/null 2>&1; then
      ko "HTTPS over IPv6 to a public site failed despite Edge IPv6 WAN: $code6"
    else
      echo "info: skipping curl -6 HTTPS assertion (Edge host has no IPv6 WAN to ${ex6:-example.com})"
    fi ;;
esac
smtp6="${ex6:-2001:db8::1}"
if out="$(cexec nc -6 -z -w 5 "$smtp6" 25 2>&1)"; then
  ko "IPv6 TCP 25 to $smtp6 connected: $out"
else
  ok "IPv6 TCP 25 blocked ($smtp6)"
fi
if [ -n "$(cexec dig +short +time=3 +tries=1 @2001:4860:4860::8888 example.com AAAA 2>/dev/null | grep -E '^[0-9a-fA-F:]+$' || true)" ]; then
  ko "IPv6 third-party DNS (dig @2001:4860:4860::8888) answered"
else
  ok "IPv6 third-party DNS (dig @2001:4860:4860::8888) blocked"
fi
if out="$(cexec nc -6 -z -w 5 2606:4700:4700::1111 853 2>&1)"; then
  ko "IPv6 DoT to [2606:4700:4700::1111]:853 connected: $out"
else
  ok "IPv6 DoT to [2606:4700:4700::1111]:853 blocked"
fi

# 10. Workload Gateway (ADR-0015).
wexec() { docker compose --profile e2e exec -T workload "$@"; }
log "workload gateway: starting the gateway and a workload on the vpc subnet"
docker compose --profile e2e rm -sf gateway workload >/dev/null 2>&1 || true
docker volume rm opensase_gatewaystate >/dev/null 2>&1 || true
docker compose --profile e2e up -d gateway workload >/dev/null 2>&1
i=0
until docker compose --profile e2e logs gateway 2>/dev/null | grep -q 'workload gateway active'; do
  i=$((i + 1))
  if [ "$i" -ge 60 ]; then break; fi
  sleep 1
done
if [ "$i" -lt 60 ]; then ok "gateway tunnel up and forwarding 10.30.0.0/24"; else ko "gateway not active"; docker compose --profile e2e logs --tail 30 gateway >&2; fi
gw_dev="$(docker compose --profile e2e logs gateway 2>/dev/null | grep -o '"deviceId":"[^"]*"' | tail -1 | cut -d'"' -f4)"
if [ -z "$gw_dev" ]; then
  gw_dev="$(ctl devices -tenant "$TENANT" 2>/dev/null | awk '$3 == "e2e-gateway" && $5 == "false" {id=$1} END {print id}')"
fi
if [ -z "$gw_dev" ]; then
  ko "failed to get current gateway device ID"
elif ! ctl device-routes set -tenant "$TENANT" -device "$gw_dev" -cidr 10.30.0.0/24 -cidr 10.31.0.0/24; then
  ko "failed to authorise gateway routes for $gw_dev"
fi
wexec sh -c 'ip route replace default via 10.30.0.2 && echo "nameserver 1.1.1.1" >/etc/resolv.conf'
code=""
i=0
while [ "$i" -lt 30 ]; do
  code="$(site_code wexec)" && break
  i=$((i + 1))
  sleep 2
done
case "$code" in
  2??|3??) ok "workload: HTTPS to a public site -> HTTP $code through the gateway" ;;
  *) ko "workload: HTTPS through the gateway failed: $code" ;;
esac
# DNS to 1.1.1.1 is diverted to the Edge resolver: DNS policy applies to the workload.
if wexec dig +short +time=3 +tries=1 ads.doubleclick.net | grep -q .; then ko "workload: blocklisted name resolved"; else ok "workload: ads.doubleclick.net blocked (DNS diverted to the Edge)"; fi
if wexec nc -z -w 5 smtp.gmail.com 25 >/dev/null 2>&1; then ko "workload: TCP 25 connected"; else ok "workload: TCP 25 blocked"; fi
i=0
until body="$(wexec wget -qO- -T 5 http://intranet.acme.internal/ 2>/dev/null)" && has "$body" 'hello from intranet'; do
  i=$((i + 1))
  [ "$i" -ge 10 ] && break
  sleep 2
done
if has "${body:-}" 'hello from intranet'; then ok "workload: private app via gateway + connector (ZTNA)"; else ko "workload: private app unreachable"; fi
# Fail closed: the Control Plane is reachable from the gateway outside the tunnel (bypass
# route), but forwarded workload traffic may only leave through the tunnel.
cpip="$(docker compose --profile e2e exec -T gateway getent hosts controlplane | awk '{print $1; exit}')"
if [ -n "$cpip" ] && wexec nc -z -w 4 "$cpip" 9443 >/dev/null 2>&1; then ko "workload reached $cpip outside the tunnel"; else ok "workload cannot bypass the tunnel (direct $cpip:9443 dropped)"; fi

hcode="$(wexec curl -s -o /dev/null -w '%{http_code}' http://10.30.0.2:8080/healthz 2>/dev/null || true)"
if [ "$hcode" = 200 ]; then
  ok "gateway health: /healthz answers 200 while the tunnel is up"
else
  ko "gateway health: /healthz answers HTTP $hcode"
fi

if out="$(wexec geneve-probe -src 10.31.0.99 2>&1)"; then
  ok "geneve: encapsulated DNS query answered and re-encapsulated with the same VNI and option"
else
  ko "geneve: probe failed: $out"
  docker compose --profile e2e logs --tail 200 gateway 2>&1 | grep -iE 'geneve|health|drop|error' | tail -30 >&2
  docker compose logs --tail 100 edge 2>&1 | grep -iE 'route|peers synced|error' | tail -20 >&2
fi

i=0
until ctl flows -tenant "$TENANT" -limit 500 -json 2>/dev/null | jq -e '[.records[] | select(.flow.srcIp == "10.30.0.10")] | length > 0' >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -ge 15 ] && break
  sleep 2
done
if [ "$i" -lt 15 ]; then
  ok "routed mode: flow records show the workload source 10.30.0.10 (no NAT)"
else
  ko "routed mode: flow records show the workload source 10.30.0.10 (no NAT)"
fi

# Reach hosts in a routed site (ADR-0053): workload 10.30.0.10:8081 is unreachable without a
# mesh rule selecting the site, and reachable once a rule allows tcp/8081 to site "vpc".
if [ -n "$gw_dev" ]; then
  docker compose --profile e2e exec -d -T workload sh -c 'nc -lk 8081 >/dev/null 2>&1' >/dev/null 2>&1 || true
  old_vpc="$(ctl site list -tenant "$TENANT" -json 2>/dev/null | jq -r '.[] | select(.name == "vpc") | .id' | head -1 || true)"
  [ -n "$old_vpc" ] && ctl site rm -tenant "$TENANT" -id "$old_vpc" >/dev/null 2>&1 || true
  ctl device-routes set -tenant "$TENANT" -device "$gw_dev"
  if ! ctl site add -tenant "$TENANT" -name vpc -subnets 10.30.0.0/24,10.31.0.0/24 -mode routed -connectors "$gw_dev"; then
    ko "site mesh: failed to create routed site vpc"
  else
    vpc_id="$(ctl site list -tenant "$TENANT" -json 2>/dev/null | jq -r '.[] | select(.name == "vpc") | .id' | head -1 || true)"
    if ! docker compose --profile e2e exec -T gateway opensase-client site-active -state /var/lib/opensase-client -site vpc >/dev/null; then
      ko "site mesh: gateway failed to claim site vpc"
    else
      if cexec nc -z -w 5 10.30.0.10 8081 >/dev/null 2>&1; then
        ko "site mesh: 10.30.0.10:8081 reachable without a rule"
      else
        ok "site mesh: 10.30.0.10:8081 blocked without a rule"
      fi
      jq '.mesh = {rules: [{id: "to-vpc", from: {all: true}, to: {sites: ["vpc"]}, protocol: "tcp", ports: [{from: 8081}]}]}' \
        policy.example.json >.e2e-policy-site.json
      ctl policy set -tenant "$TENANT" -f /work/.e2e-policy-site.json
      i=0
      until cexec nc -z -w 3 10.30.0.10 8081 >/dev/null 2>&1; do
        i=$((i + 1))
        [ "$i" -ge 20 ] && break
        sleep 2
      done
      if [ "$i" -lt 20 ]; then
        ok "site mesh: client reached 10.30.0.10:8081 via site vpc"
      else
        ko "site mesh: client could not reach 10.30.0.10:8081 via site vpc"
      fi
      ctl policy set -tenant "$TENANT" -f /work/policy.example.json
      ctl app set -tenant "$TENANT" -file /work/apps.example.json
      rm -f .e2e-policy-site.json
    fi
    # Exit through a site (ADR-0060, step 4): 192.0.2.80 (exitsite) is reachable only from the
    # gateway and the Connector, never from the Edge.
    site_exit_policy() { # $1: fallback
      jq --arg s "$vpc_id" --arg fb "$1" '.forwarding = [{id: "e2e-site", priority: 10, match: {cidrs: ["192.0.2.0/24"]}, via: {kind: "site", site: $s}, fallback: $fb}]' \
        policy.example.json >.e2e-policy-site.json
      ctl policy set -tenant "$TENANT" -f /work/.e2e-policy-site.json
    }
    site_exit_get() { cexec wget -qO- -T 4 http://192.0.2.80/ 2>/dev/null || true; }
    if [ -n "$(site_exit_get)" ]; then ko "site exit: 192.0.2.80 answers without a rule"; else ok "site exit: 192.0.2.80 does not answer from the Edge (no rule yet)"; fi
    if site_exit_policy block >/dev/null 2>&1; then
      ko "site exit: a rule through a site that does not allow egress was accepted"
    else
      ok "site exit: a rule through a site that does not allow egress is refused"
    fi
    ctl site set -tenant "$TENANT" -id "$vpc_id" -egress >/dev/null
    site_exit_policy block
    body=""
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
      body="$(site_exit_get)"
      [ -n "$body" ] && break
      sleep 2
    done
    if [ "$body" = "hello from the connector exit" ]; then ok "site exit: http://192.0.2.80/ -> '$body' through site vpc"; else ko "site exit: http://192.0.2.80/ through site vpc failed"; fi
    udp_out="$(cexec sh -c 'printf "site udp\n" | nc -4 -u -w 2 192.0.2.80 7' 2>/dev/null || true)"
    if [ "$udp_out" = "site udp" ]; then ok "site exit: UDP 192.0.2.80:7 echoes through site vpc"; else ko "site exit: UDP 192.0.2.80:7: '$udp_out'"; fi
    i=0
    until ctl flows -tenant "$TENANT" -limit 500 -json 2>/dev/null | jq -e --arg e "site:$vpc_id" '[.records[] | select(.forwardRule == "e2e-site" and .egress == $e)] | length > 0' >/dev/null 2>&1; do
      i=$((i + 1))
      [ "$i" -ge 30 ] && break
      sleep 3
    done
    if [ "$i" -lt 30 ]; then ok "site exit: flow recorded with exit site:$vpc_id"; else ko "site exit: no flow with exit site:$vpc_id"; fi
    # The same through the inspection proxy, whose upstream connection takes the exit too.
    jq '.web = ((.web // {}) + {inspect: true})' .e2e-policy-site.json >.e2e-policy-site2.json
    ctl policy set -tenant "$TENANT" -f /work/.e2e-policy-site2.json
    sleep 10
    body="$(site_exit_get)"
    if [ "$body" = "hello from the connector exit" ]; then ok "site exit: an inspected flow leaves through site vpc"; else ko "site exit: inspected flow failed ('$body')"; fi
    # Turning the setting off stops the exit although the rule is still there.
    ctl policy set -tenant "$TENANT" -f /work/.e2e-policy-site.json
    ctl site set -tenant "$TENANT" -id "$vpc_id" -egress=false >/dev/null
    i=0
    while [ -n "$(site_exit_get)" ]; do
      i=$((i + 1))
      [ "$i" -ge 20 ] && break
      sleep 2
    done
    if [ "$i" -lt 20 ]; then ok "site exit: setting off, the rule's fallback blocks"; else ko "site exit: 192.0.2.80 still answers with the setting off"; fi
    ctl policy set -tenant "$TENANT" -f /work/policy.example.json
    ctl app set -tenant "$TENANT" -file /work/apps.example.json
    rm -f .e2e-policy-site.json .e2e-policy-site2.json
    [ -n "$vpc_id" ] && ctl site rm -tenant "$TENANT" -id "$vpc_id" >/dev/null 2>&1 || true
  fi
  ctl device-routes set -tenant "$TENANT" -device "$gw_dev" -cidr 10.30.0.0/24 -cidr 10.31.0.0/24
fi

# IPv6 device mesh (ADR-0034, issue #74): client and gateway are two enrolled devices of
# $TENANT on the same Edge. Denied without a rule; allowed with protocol "icmpv6".
gw_ip6="$(docker compose --profile e2e exec -T gateway ip -6 -o addr show "$TUN" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep '^fd7a:5a5e::' | head -1 || true)"
if [ -z "$gw_ip6" ]; then
  ko "IPv6 mesh: gateway has no fd7a:5a5e:: address on $TUN"
else
  if cexec sh -c 'ping -6 -c 1 -W 3 "$1" >/dev/null 2>&1 || ping6 -c 1 -W 3 "$1" >/dev/null 2>&1' _ "$gw_ip6"; then
    ko "IPv6 mesh: client reached gateway ($gw_ip6) without a mesh rule"
  else
    ok "IPv6 mesh: client -> gateway ($gw_ip6) blocked without a mesh rule"
  fi
  jq '.mesh = {rules: [{id: "e2e-mesh-v6", from: {all: true}, to: {all: true}, protocol: "icmpv6"}]}' \
    policy.example.json >.e2e-policy-mesh.json
  ctl policy set -tenant "$TENANT" -f /work/.e2e-policy-mesh.json
  i=0
  until cexec sh -c 'ping -6 -c 1 -W 2 "$1" >/dev/null 2>&1 || ping6 -c 1 -W 2 "$1" >/dev/null 2>&1' _ "$gw_ip6"; do
    i=$((i + 1))
    [ "$i" -ge 20 ] && break
    sleep 2
  done
  if [ "$i" -lt 20 ]; then
    ok "IPv6 mesh: ICMPv6 ping client -> gateway ($gw_ip6) allowed by icmpv6 rule"
  else
    ko "IPv6 mesh: ICMPv6 ping client -> gateway ($gw_ip6) failed with icmpv6 rule"
  fi
  ctl policy set -tenant "$TENANT" -f /work/policy.example.json
  # policy.example.json has "apps": {}, so restore the private apps for the ZTNA section.
  ctl app set -tenant "$TENANT" -file /work/apps.example.json
  rm -f .e2e-policy-mesh.json
fi

# Device mesh direct links (ADR-0034, issue #61): client and gateway share the dev network, so
# with mesh.directLinks on they open a direct WireGuard link (PQ mutual TLS on mesh port+1) and
# stop relaying through the Edge. The receiving device enforces the mesh rule itself.
gw_ip4="$(docker compose --profile e2e exec -T gateway ip -4 -o addr show "$TUN" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1 || true)"
if [ -z "$gw_ip4" ]; then
  ko "direct links: gateway has no tunnel IPv4 address on $TUN"
else
  docker compose --profile e2e exec -d -T gateway sh -c 'nc -lk 7777 >/dev/null 2>&1' >/dev/null 2>&1 || true
  jq '.mesh = {directLinks: true, rules: [{id: "e2e-direct", from: {all: true}, to: {all: true}, protocol: "tcp", ports: [{from: 7777}]}]}' \
    policy.example.json >.e2e-policy-direct.json
  ctl policy set -tenant "$TENANT" -f /work/.e2e-policy-direct.json
  i=0
  until docker compose --profile e2e logs --since 20s client 2>/dev/null | grep -q '"meshDirectPeers":[1-9]'; do
    i=$((i + 1))
    [ "$i" -ge 60 ] && break
    sleep 3
  done
  if [ "$i" -lt 60 ]; then
    ok "direct links: client reports a live direct link (meshDirectPeers > 0)"
  else
    ko "direct links: no direct link within 180s"
  fi
  if cexec nc -z -w 5 "$gw_ip4" 7777; then
    ok "direct links: TCP 7777 client -> gateway ($gw_ip4) allowed by the mesh rule"
  else
    ko "direct links: TCP 7777 client -> gateway ($gw_ip4) failed"
  fi
  if cexec nc -z -w 5 "$gw_ip4" 7778; then
    ko "direct links: TCP 7778 to the gateway passed without a mesh rule"
  else
    ok "direct links: TCP 7778 to the gateway refused (no mesh rule for that port)"
  fi
  i=0
  until ctl flows -tenant "$TENANT" -limit 500 -json 2>/dev/null | jq -e '[.records[] | select(.where == "device-mesh")] | length > 0' >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -ge 20 ] && break
    sleep 3
  done
  if [ "$i" -lt 20 ]; then
    ok "direct links: flow records with where=device-mesh"
  else
    ko "direct links: no device-mesh flow record"
  fi
  ctl policy set -tenant "$TENANT" -f /work/policy.example.json
  ctl app set -tenant "$TENANT" -file /work/apps.example.json
  i=0
  until ! docker compose --profile e2e logs --since 10s client 2>/dev/null | grep -q '"meshDirectPeers":[1-9]'; do
    i=$((i + 1))
    [ "$i" -ge 20 ] && break
    sleep 3
  done
  if [ "$i" -lt 20 ]; then
    ok "direct links: link torn down after mesh.directLinks is turned off"
  else
    ko "direct links: link still up after mesh.directLinks is turned off"
  fi
  rm -f .e2e-policy-direct.json
fi

ctl device-routes set -tenant "$TENANT" -device "$gw_dev"
docker compose --profile e2e rm -sf gateway workload >/dev/null 2>&1 || true

# 8. ZTNA private access through the Connector (ADR-0013).
log "ZTNA: waiting for the Connector broker link"
i=0
until docker compose logs connector 2>/dev/null | grep -q '"broker link up"'; do
  i=$((i + 1))
  if [ "$i" -ge 40 ]; then
    ko "connector: no broker link within 40s"
    docker compose logs --tail 30 connector >&2 || true
    break
  fi
  sleep 1
done
[ "$i" -lt 40 ] && ok "connector: PQ broker link to the Edge is up"
synth="$(cexec dig +short +time=5 +tries=1 @100.64.0.1 intranet.acme.internal A 2>/dev/null | head -1)"
case "$synth" in
  100.9[6-9].* | 100.10[0-9].* | 100.11[01].*) ok "intranet.acme.internal -> synthetic $synth (100.96.0.0/12)" ;;
  *) ko "intranet.acme.internal did not resolve to a synthetic address: '$synth'" ;;
esac
# Private apps over IPv6 (issue #92): the Edge has IPv6, so AAAA gives the IPv6 form of the
# synthetic address (fd7a:5a5e:5::/96) and the app is reachable over IPv6 through the broker.
aaaa="$(cexec dig +short +time=5 +tries=1 @100.64.0.1 intranet.acme.internal AAAA 2>/dev/null | head -1)"
case "$aaaa" in
  fd7a:5a5e:5::*) ok "intranet.acme.internal AAAA -> synthetic $aaaa (fd7a:5a5e:5::/96)" ;;
  *) ko "intranet.acme.internal AAAA is not an IPv6 synthetic address: '$aaaa'" ;;
esac
if docker compose exec -T edge wget -qO- -T 3 http://intranet.acme.internal/ >/dev/null 2>&1; then
  ko "the Edge itself reaches the intranet (corp must be isolated)"
else
  ok "the Edge cannot reach the intranet directly (only the connector can)"
fi
body=""
for _ in 1 2 3 4 5; do
  body="$(cexec wget -qO- -T 10 http://intranet.acme.internal/ 2>&1)" && break
  sleep 2
done
if [ "$body" = "hello from intranet" ]; then
  ok "wget http://intranet.acme.internal/ -> '$body' (via connector)"
else
  ko "wget http://intranet.acme.internal/: $body"
fi
body6=""
for _ in 1 2 3 4 5; do
  body6="$(cexec curl -6 -s -m 10 http://intranet.acme.internal/ 2>&1)" && break
  sleep 2
done
if [ "$body6" = "hello from intranet" ]; then
  ok "curl -6 http://intranet.acme.internal/ -> '$body6' (IPv6 via connector)"
else
  ko "curl -6 http://intranet.acme.internal/: $body6"
fi
if out="$(cexec wget -qO- -T 5 http://intranet.acme.internal:81/ 2>&1)"; then
  ko "port 81 (not in the app) reachable: $out"
else
  ok "port 81 not in the app: refused"
fi
# UDP private app through the Connector (ADR-0049): send one datagram to UDP 7 (echo).
udp_out=""
for _ in 1 2 3 4 5; do
  udp_out="$(cexec sh -c 'printf "hello udp\n" | nc -4 -u -w 2 intranet.acme.internal 7' 2>/dev/null || true)"
  [ "$udp_out" = "hello udp" ] && break
  sleep 2
done
if [ "$udp_out" = "hello udp" ]; then
  ok "UDP intranet.acme.internal:7 -> '$udp_out' (via connector)"
else
  ko "UDP intranet.acme.internal:7 echo failed: '$udp_out'"
fi
i=0
while :; do
  flows="$(ctl flows -tenant "$TENANT" -limit 500 -json 2>/dev/null || true)"
  has "$flows" '"ruleId": "ztna:intranet"' && break
  i=$((i + 1))
  [ "$i" -ge 10 ] && break
  sleep 3
done
if has "$flows" '"ruleId": "ztna:intranet"'; then ok "ztna flow recorded (layer ztna, rule ztna:intranet)"; else ko "no ztna:intranet flow record"; fi

# Forwarded DNS zone (ADR-0063): corpdns is on the corp network, which the Edge cannot reach.
log "internal DNS: zone ad.corp-e2e.test through connector group default"
corpdns_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(docker compose ps -q corpdns)" 2>/dev/null || true)"
dns_policy() { # $1: connector group ("" = the Edge asks)
  jq --arg ip "$corpdns_ip" --arg g "$1" '.dns.forwarders = [{zone: "ad.corp-e2e.test", servers: [$ip]} + (if $g == "" then {} else {connectorGroup: $g} end)]' \
    policy.example.json >.e2e-policy-dns.json
  ctl policy set -tenant "$TENANT" -f /work/.e2e-policy-dns.json
}
corp_dig() { cexec dig +time=6 +tries=1 @100.64.0.1 srv.ad.corp-e2e.test A 2>/dev/null || true; }
if dns_policy "" >/dev/null 2>&1; then ko "internal DNS: a private server without a connector group was accepted"; else ok "internal DNS: a private server without a connector group is refused"; fi
if dns_policy default; then
  ctl app set -tenant "$TENANT" -file /work/apps.example.json
  got=""
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    got="$(corp_dig)"
    has "$got" '10.77.0.9' && break
    sleep 2
  done
  if has "$got" '10.77.0.9'; then ok "internal DNS: srv.ad.corp-e2e.test -> 10.77.0.9 through the connector"; else ko "internal DNS: srv.ad.corp-e2e.test did not resolve through the connector"; fi
  docker compose stop connector >/dev/null 2>&1
  sleep 2
  if has "$(corp_dig)" 'status: SERVFAIL'; then ok "internal DNS: connector stopped, the zone fails (SERVFAIL)"; else ko "internal DNS: connector stopped, no SERVFAIL"; fi
  docker compose start connector >/dev/null 2>&1
else
  ko "internal DNS: policy with a connector group refused"
fi
ctl policy set -tenant "$TENANT" -f /work/policy.example.json
ctl app set -tenant "$TENANT" -file /work/apps.example.json
rm -f .e2e-policy-dns.json
i=0
until cexec wget -qO- -T 3 http://intranet.acme.internal/ >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -ge 30 ] && break
  sleep 2
done

# 18. Forwarding (ADR-0060). exit.test is the exitsite service for the Connector and the HTTPS
# origin for the Edge (see docker-compose.yml): port 80 answers only through the Connector, port
# 443 only from the Edge.
log "forwarding: exit.test through connector group default"
fwd_policy() { # $1: fallback
  jq --arg fb "$1" '.forwarding = [{id: "e2e-exit", priority: 10, match: {domains: ["exit.test"], protocols: ["tcp", "udp"], ports: [{from: 7}, {from: 80}, {from: 443}]}, via: {kind: "connector", connectorGroup: "default"}, fallback: $fb}]' \
    policy.example.json >.e2e-policy-fwd.json
  ctl policy set -tenant "$TENANT" -f /work/.e2e-policy-fwd.json
  # policy.example.json has "apps": {}: keep the private apps for the revoke test below.
  ctl app set -tenant "$TENANT" -file /work/apps.example.json
}
fwd_flow() { # $1: jq condition on a record of rule e2e-exit; waits up to 60 s
  n=0
  until ctl flows -tenant "$TENANT" -limit 500 -json 2>/dev/null | jq -e "[.records[] | select(.forwardRule == \"e2e-exit\" and ($1))] | length > 0" >/dev/null 2>&1; do
    n=$((n + 1))
    [ "$n" -ge 20 ] && return 1
    sleep 3
  done
}
https_exit() { cexec curl -sk -m 8 -o /dev/null -w '%{http_code}' https://exit.test/ 2>/dev/null || true; }
FWD_CID="$(sed -n 's/.*"connectorId": *"\([^"]*\)".*/\1/p' connector-state/connector.json 2>/dev/null)"
if cexec wget -qO- -T 3 http://exit.test/ >/dev/null 2>&1; then
  ko "forwarding: http://exit.test/ answers without a forwarding rule"
else
  ok "forwarding: http://exit.test/ does not answer from the Edge (no rule yet)"
fi
[ "$(https_exit)" = 200 ] && ok "forwarding: https://exit.test/ answers from the Edge (no rule yet)" || ko "forwarding: https://exit.test/ from the Edge failed"
fwd_policy block
body=""
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
  body="$(cexec wget -qO- -T 5 http://exit.test/ 2>&1)" && break
  sleep 2
done
if [ "$body" = "hello from the connector exit" ]; then ok "forwarding: exit.test -> '$body'"; else ko "forwarding: http://exit.test/ through the connector: $body"; fi
udp_out=""
for _ in 1 2 3 4 5; do
  udp_out="$(cexec sh -c 'printf "exit udp\n" | nc -4 -u -w 2 exit.test 7' 2>/dev/null || true)"
  [ "$udp_out" = "exit udp" ] && break
  sleep 2
done
if [ "$udp_out" = "exit udp" ]; then ok "forwarding: UDP exit.test:7 echoes through the connector"; else ko "forwarding: UDP exit.test:7: '$udp_out'"; fi
if fwd_flow ".egress == \"connector:$FWD_CID\""; then ok "forwarding: flow recorded with exit connector:$FWD_CID"; else ko "forwarding: no flow with exit connector:$FWD_CID"; fi
# Nothing listens on 443 behind the Connector: it is up, so its refusal is final, even with
# fallback "edge", where the Edge would get an answer.
fwd_policy edge
sleep 8
code="$(https_exit)"
if [ "$code" = 200 ]; then ko "forwarding: a target the connector refused fell back to the Edge"; else ok "forwarding: a refused target does not fall back to the Edge (code '$code')"; fi
docker compose stop connector >/dev/null 2>&1
code=""
for _ in 1 2 3 4 5 6 7 8 9 10; do
  code="$(https_exit)"
  [ "$code" = 200 ] && break
  sleep 2
done
if [ "$code" = 200 ]; then ok "forwarding: connector stopped, fallback edge: https://exit.test/ -> 200"; else ko "forwarding: fallback edge failed (code '$code')"; fi
if fwd_flow '.egress == "edge"'; then ok "forwarding: fallback flow recorded with exit edge"; else ko "forwarding: no fallback flow with exit edge"; fi
fwd_policy block
code=200
for _ in 1 2 3 4 5 6 7 8 9 10; do
  code="$(https_exit)"
  [ "$code" != 200 ] && break
  sleep 2
done
if [ "$code" != 200 ]; then ok "forwarding: connector stopped, fallback block: https://exit.test/ fails"; else ko "forwarding: fallback block still reaches https://exit.test/"; fi
ctl policy set -tenant "$TENANT" -f /work/policy.example.json
ctl app set -tenant "$TENANT" -file /work/apps.example.json
rm -f .e2e-policy-fwd.json
docker compose start connector >/dev/null 2>&1
i=0
until cexec wget -qO- -T 3 http://intranet.acme.internal/ >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -ge 30 ] && break
  sleep 2
done
if [ "$i" -lt 30 ]; then ok "private app back after the connector restart"; else ko "private app not reachable after the connector restart"; fi

CID="$(sed -n 's/.*"connectorId": *"\([^"]*\)".*/\1/p' connector-state/connector.json 2>/dev/null)"
if [ -z "$CID" ]; then
  ko "no enrolled connector id in connector-state/connector.json"
else
  log "ZTNA: revoking connector $CID"
  if ctl connector revoke -tenant "$TENANT" -id "$CID"; then
    i=0
    while cexec wget -qO- -T 3 http://intranet.acme.internal/ >/dev/null 2>&1; do
      i=$((i + 1))
      [ "$i" -ge 20 ] && break
      sleep 1
    done
    if [ "$i" -lt 20 ]; then ok "access fails ${i}s after connector revoke"; else ko "private app still reachable 20s after revoke"; fi
  else
    ko "opensasectl connector revoke failed"
  fi
  # Revoking the connector also closes the open UDP flow immediately so its flow record flushes.
  i=0
  while :; do
    if ctl flows -tenant "$TENANT" -limit 500 -json 2>/dev/null | jq -e '[.records[] | select(.flow.protocol == "udp" and .decision.ruleId == "ztna:intranet")] | length > 0' >/dev/null 2>&1; then
      break
    fi
    i=$((i + 1))
    [ "$i" -ge 10 ] && break
    sleep 3
  done
  if [ "$i" -lt 10 ]; then
    ok "ztna udp flow recorded (protocol udp, rule ztna:intranet)"
  else
    ko "no ztna:intranet udp flow record"
  fi
  # The revoked identity is useless: drop it so bootstrap.sh adds a fresh connector.
  docker compose stop connector >/dev/null 2>&1 || true
  rm -f connector-state/connector.json connector-state/connector.pem connector-state/root.pem
fi

# 6. Certificate renewal at startup (-renew-now).
if docker compose logs controlplane 2>/dev/null | grep -q '"device certificate renewed"'; then
  ok "device certificate renewed via POST /v1/renew"
else
  ko "no certificate renewal logged by the Control Plane"
fi

# 7. Deployment hardening.
uid="$(docker compose exec -T edge awk '/^Uid:/ {print $2}' /proc/1/status 2>/dev/null || true)"
if [ -n "$uid" ] && [ "$uid" != 0 ]; then ok "edge runs as uid $uid"; else ko "edge runs as root (uid '$uid')"; fi
# As the Edge user: the 0700 directory is not readable by the capability-less container root.
files="$(docker compose exec -T -u "$(id -u):$(id -g)" edge ls /pki 2>/dev/null | tr '\n' ' ')"
if [ "$files" = "edge-wg.key edge.crt edge.key root.crt " ]; then ok "edge sees only its PKI files"; else ko "edge /pki: $files"; fi
# The Control Plane needs root.key, tenant CA keys and snapshot.key, but never the Edge keys:
# neither the whole pki directory nor pki/edge (or anything in it) may be mounted.
bad=""
for src in $(docker inspect --format '{{range .Mounts}}{{.Source}} {{end}}' "$(docker compose ps -q controlplane)"); do
  case "$src" in
    */pki | */pki/ | */pki/edge | */pki/edge/*) bad="$bad $src" ;;
  esac
done
if [ -z "$bad" ]; then ok "control plane does not mount edge keys (pki/edge)"; else ko "control plane mounts edge material:$bad"; fi

# Copy the local origin test CA into the client (not trusted by default; used by bypass and restore checks).
docker compose cp origin:/state/ca.pem .e2e-origin-ca.pem
cexec sh -c 'cat >/tmp/origin-ca.pem' <.e2e-origin-ca.pem

# 11. Web and SaaS control (ADR-0017). pastebin is blocked by the example policy's SaaS section.
if out="$(cexec nslookup pastebin.com 2>&1)"; then
  ko "blocked SaaS app pastebin.com resolved: $out"
else
  ok "SaaS block: pastebin.com fails DNS"
fi
# Bypass DNS: connect to the local origin but name the target host in the SNI. -k so that a
# certificate mismatch is not mistaken for the block: only an immediate Edge reset gives
# HTTP 000 in under 5s (a timeout is a failure).
sni_code() { cexec curl -sk -m 10 -o /dev/null -w '%{http_code} %{time_total}' --connect-to "$1:443:$ORIGIN:443" "https://$1/" 2>/dev/null || true; }
check_sni_block() {
  res="$(sni_code "$1")"
  code="${res%% *}"
  dur="${res#* }"
  if [ "$dur" = "$res" ]; then dur=""; fi
  secs="${dur%%.*}"
  secs="${secs%%,*}"
  case "$secs" in
    ""|*[!0-9]*) secs=999 ;;
  esac
  if [ "$code" = 000 ] && [ "$secs" -lt 5 ]; then
    ok "$2 (${dur}s)"
  elif [ "$code" = 000 ]; then
    ko "$3: timed out or slow (${dur:-?}s, expected immediate Edge reset)"
  else
    ko "$3: HTTP ${code:-?} (${dur:-?}s)"
  fi
}
check_sni_block pastebin.com \
  "SaaS block by SNI: TLS to pastebin.com over origin reset" \
  "SNI pastebin.com not blocked"
res="$(sni_code example.com)"
code="${res%% *}"
dur="${res#* }"
if [ "$dur" = "$res" ]; then dur=""; fi
if [ "$code" = 200 ]; then
  ok "control: same request shape with SNI example.com completes (HTTP $code, ${dur}s)"
else
  ko "control: same request shape with SNI example.com failed (HTTP ${code:-?}, ${dur:-?}s)"
fi

# 12. TLS inspection (ADR-0018): turn it on for the tenant, with one URL rule and one bypass.
log "inspection: enabling web.inspect for $TENANT"
ctl inspection-ca -tenant "$TENANT" >.e2e-inspect.crt
cexec sh -c 'cat >/tmp/inspect.crt' <.e2e-inspect.crt
jq '.web = {inspect: true, bypass: ["example.org"], rules: [{id: "e2e-no-blocked", domains: ["example.com"], pathPrefixes: ["/blocked"], action: "block"}], dlp: [{id: "e2e-pci", detectors: ["credit-card"], action: "block"}], malware: {uploads: true, downloads: true}}' \
  policy.example.json >.e2e-policy-web.json
ctl policy set -tenant "$TENANT" -f /work/.e2e-policy-web.json
issuer=""
i=0
while :; do
  issuer="$(cexec curl -sv -m 15 --cacert /tmp/inspect.crt --connect-to "example.com:443:$ORIGIN:443" -o /dev/null https://example.com/ 2>&1 | sed -n 's/.*issuer: *//p' | head -1)"
  case "$issuer" in *"web inspection $TENANT"*) break ;; esac
  i=$((i + 1))
  [ "$i" -ge 15 ] && break
  sleep 2
done
# Issue #22: only devices whose policy inspects are redirected to the listener.
cip="$(cexec ip -4 -o addr show "$TUN" | awk '{print $4}' | cut -d/ -f1)"
if docker compose exec -T edge iptables -w -t nat -S OSASE_INSPECT 2>/dev/null | grep -q -- "-s $cip/32"; then
  ok "inspection redirect installed for this device only ($cip)"
else
  ko "no per-device inspection redirect for $cip"
fi
case "$issuer" in
  *"web inspection $TENANT"*) ok "inspected: example.com served by the Edge with the tenant inspection root ($issuer)" ;;
  *) ko "example.com not inspected (issuer '$issuer')" ;;
esac
resp="$(cexec curl -s -m 15 --cacert /tmp/inspect.crt --connect-to "example.com:443:$ORIGIN:443" -w '\n%{http_code}' https://example.com/ 2>/dev/null || true)"
code="$(printf '%s\n' "$resp" | tail -1)"
case "$code:$resp" in
  200:*"e2e origin"*) ok "inspected request proxied to the origin (HTTP $code)" ;;
  *) ko "inspected request: HTTP ${code:-?} (expected HTTP 200 with 'e2e origin' body)" ;;
esac
# HTTP/2 on the inspected path (ADR-0023): negotiated with the device, rules still apply.
v="$(cexec curl -s -m 15 --http2 --cacert /tmp/inspect.crt --connect-to "example.com:443:$ORIGIN:443" -o /dev/null -w '%{http_version} %{http_code}' https://example.com/ 2>/dev/null || true)"
case "$v" in "2 "2??|"2 "3??) ok "inspected HTTP/2: $v" ;; *) ko "inspected HTTP/2 not negotiated: '$v'" ;; esac
v="$(cexec curl -s -m 15 --http2 --cacert /tmp/inspect.crt --connect-to "example.com:443:$ORIGIN:443" -o /dev/null -w '%{http_version} %{http_code}' https://example.com/blocked 2>/dev/null || true)"
if [ "$v" = "2 403" ]; then ok "URL rule over HTTP/2: 403"; else ko "URL rule over HTTP/2: '$v'"; fi
code="$(cexec curl -s -m 15 --cacert /tmp/inspect.crt --connect-to "example.com:443:$ORIGIN:443" -o /dev/null -w '%{http_code}' https://example.com/x/../Blocked/page 2>/dev/null || true)"
if [ "$code" = 403 ]; then ok "URL rule: /blocked (normalized, any case) refused with 403"; else ko "URL rule not applied: HTTP $code"; fi
if cexec curl -s -m 15 --connect-to "example.com:443:$ORIGIN:443" -o /dev/null https://example.com/ 2>/dev/null; then
  ko "interception certificate accepted without the inspection root"
else
  ok "without the inspection root the device refuses the interception certificate"
fi
issuer="$(cexec curl -sv -m 15 --cacert /tmp/origin-ca.pem --connect-to "example.org:443:$ORIGIN:443" -o /dev/null https://example.org/ 2>&1 | sed -n 's/.*issuer: *//p' | head -1)"
case "$issuer" in
  "") ko "bypassed example.org failed" ;;
  *"web inspection"*) ko "bypassed example.org was intercepted" ;;
  *"OpenSASE e2e origin test CA"*) ok "bypass: example.org keeps its own certificate ($issuer)" ;;
  *) ko "bypassed example.org unexpected issuer ($issuer)" ;;
esac
# DLP (ADR-0019): an upload with a card number is refused, a clean one reaches the server.
code="$(cexec curl -s -m 15 --cacert /tmp/inspect.crt --connect-to "example.com:443:$ORIGIN:443" -o /dev/null -w '%{http_code}' --data 'note=pay with 4111 1111 1111 1111' https://example.com/ 2>/dev/null || true)"
if [ "$code" = 403 ]; then ok "DLP: upload with a card number refused with 403"; else ko "DLP card upload: HTTP $code"; fi
code="$(cexec curl -s -m 15 --cacert /tmp/inspect.crt --connect-to "example.com:443:$ORIGIN:443" -o /dev/null -w '%{http_code}' --data 'note=hello' https://example.com/ 2>/dev/null || true)"
case "$code" in 000 | 403) ko "DLP: clean upload refused or failed (HTTP $code)" ;; *) ok "DLP: clean upload reaches the server (HTTP $code)" ;; esac
# DLP on images and legacy Office (ADR-0024): the card number drawn in a PNG (read by the OCR
# service) and stored in a legacy .doc.
for f in card.png card.doc card-cid.pdf card-scan.pdf; do
  docker compose --profile e2e cp "../../test/security/fixtures/$f" "client:/tmp/$f" >/dev/null 2>&1
  out="$(cexec curl -s -m 60 --cacert /tmp/inspect.crt --connect-to "example.com:443:$ORIGIN:443" -F "file=@/tmp/$f" https://example.com/ 2>/dev/null || true)"
  case "$out" in *"rule dlp:e2e-pci)"*) ok "DLP: $f with a card number refused (text read, not unscanned)" ;; *) ko "DLP: $f not refused by dlp:e2e-pci" ;; esac
done
# Malware (ADR-0020): the EICAR test file, assembled here, is refused as an upload.
i=0
until [ "$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose --profile av ps -q clamav)" 2>/dev/null)" = healthy ]; do
  i=$((i + 1))
  [ "$i" -ge 60 ] && break
  sleep 5
done
if [ "$i" -ge 60 ]; then
  ko "malware: clamav not healthy within 5 minutes"
else
  eicar='X5O!P%@AP[4\PZX54(P^)7CC)7}$'"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*"
  code="$(cexec curl -s -m 30 --cacert /tmp/inspect.crt --connect-to "example.com:443:$ORIGIN:443" -o /dev/null -w '%{http_code}' --data-binary "$eicar" https://example.com/ 2>/dev/null || true)"
  if [ "$code" = 403 ]; then ok "malware: EICAR upload refused by the ClamAV scan"; else ko "malware: EICAR upload: HTTP $code"; fi
fi
i=0
while :; do
  f="$(ctl flows -tenant "$TENANT" -limit 500 -json 2>/dev/null || true)"
  has "$f" '"ruleId": "url:e2e-no-blocked"' && has "$f" '"ruleId": "dlp:e2e-pci"' && break
  i=$((i + 1))
  [ "$i" -ge 10 ] && break
  sleep 3
done
if [ "$i" -lt 10 ]; then ok "URL and DLP blocks recorded (rules url:e2e-no-blocked, dlp:e2e-pci)"; else ko "no url:e2e-no-blocked or dlp:e2e-pci flow record"; fi
# 12b. Read-only browsing (ADR-0057): example.com read-only; reading works, sending and
# downloading files do not.
log "read-only browsing: example.com"
jq '.web = {inspect: true, rules: [{id: "e2e-ro", domains: ["example.com"], action: "readonly"}]}' policy.example.json >.e2e-policy-ro.json
ctl policy set -tenant "$TENANT" -f /work/.e2e-policy-ro.json
i=0
while :; do
  out="$(cexec curl -s -m 15 --cacert /tmp/inspect.crt --connect-to "example.com:443:$ORIGIN:443" -w '\n%{http_code}' --data 'user=a&pass=b' https://example.com/login 2>/dev/null || true)"
  [ "$(printf '%s\n' "$out" | tail -1)" = 403 ] && break
  i=$((i + 1))
  [ "$i" -ge 20 ] && break
  sleep 2
done
case "$out" in
  *"read-only mode"*403) ok "read-only: form POST refused with the read-only page" ;;
  *) ko "read-only: form POST not refused ($(printf '%s\n' "$out" | tail -1))" ;;
esac
code="$(cexec curl -s -m 15 --cacert /tmp/inspect.crt --connect-to "example.com:443:$ORIGIN:443" -o /dev/null -w '%{http_code}' https://example.com/ 2>/dev/null || true)"
if [ "$code" = 200 ]; then ok "read-only: GET allowed"; else ko "read-only: GET: HTTP $code"; fi
code="$(cexec curl -s -m 15 --cacert /tmp/inspect.crt --connect-to "example.com:443:$ORIGIN:443" -o /dev/null -w '%{http_code}' 'https://example.com/bytes?n=4096' 2>/dev/null || true)"
if [ "$code" = 403 ]; then ok "read-only: file download refused"; else ko "read-only: file download: HTTP $code"; fi
code="$(cexec curl -s -m 15 --http2 --cacert /tmp/inspect.crt --connect-to "example.com:443:$ORIGIN:443" -o /dev/null -w '%{http_code}' -X PUT --data x https://example.com/ 2>/dev/null || true)"
if [ "$code" = 403 ]; then ok "read-only: HTTP/2 PUT refused"; else ko "read-only: HTTP/2 PUT: HTTP $code"; fi
rm -f .e2e-policy-ro.json
ctl policy set -tenant "$TENANT" -f /work/policy.example.json
rm -f .e2e-policy-web.json .e2e-inspect.crt
# Wait until the Edge enforces the restored policy (and caches it, for the offline section):
# example.com verifies again with the origin CA (not the inspection CA).
i=0
until cexec curl -s -m 10 --cacert /tmp/origin-ca.pem --connect-to "example.com:443:$ORIGIN:443" -o /dev/null https://example.com/ 2>/dev/null; do
  i=$((i + 1))
  [ "$i" -ge 20 ] && break
  sleep 2
done
if [ "$i" -lt 20 ]; then ok "inspection off again after the policy is restored"; else ko "inspection still on 40s after the policy was restored"; fi
if docker compose exec -T edge iptables -w -t nat -S OSASE_INSPECT 2>/dev/null | grep -q -- "-s $cip/32"; then
  ko "inspection redirect still installed for $cip after the policy was restored"
else
  ok "inspection redirect removed with the policy (traffic forwarded by the kernel again)"
fi
sleep 2 # the state cache is written right after the sync

# 13. Web categories (ADR-0022): the UT1 list on the Control Plane, "gambling" blocked.
log "categories: waiting for the Control Plane's category list"
i=0
until ctl categories -json 2>/dev/null | grep -q '"version": "[0-9a-f]'; do
  i=$((i + 1))
  [ "$i" -ge 60 ] && break
  sleep 5
done
if [ "$i" -ge 60 ]; then
  ko "categories: no list loaded on the Control Plane within 5 minutes"
else
  ok "categories: $(ctl categories 2>/dev/null | head -1)"
  jq '.categories = ["gambling"] | .safeSearch = true' policy.example.json >.e2e-policy-cat.json
  ctl policy set -tenant "$TENANT" -f /work/.e2e-policy-cat.json
  i=0
  # The Edge's block answer is NXDOMAIN without an authority section. The name has since left
  # public DNS, whose NXDOMAIN carries an SOA: require AUTHORITY: 0 so the loop really waits for
  # the Edge to apply the policy before the SNI and flow checks below.
  until cexec dig +time=3 +tries=1 @100.64.0.1 www.0-casino.info A 2>/dev/null | tr '\n' ' ' | grep -q 'status: NXDOMAIN.*AUTHORITY: 0,'; do
    i=$((i + 1))
    [ "$i" -ge 30 ] && break
    sleep 2
  done
  if [ "$i" -lt 30 ]; then ok "categories: www.0-casino.info (UT1 gambling) -> NXDOMAIN at the Edge resolver"; else ko "categories: gambling name not blocked by DNS"; fi
  check_sni_block 0-casino.info \
    "categories: TLS to 0-casino.info over origin reset (SNI)" \
    "categories: SNI 0-casino.info not blocked"
  cat_ctrl=no
  for _ in 1 2 3; do
    if cexec dig +time=3 +tries=1 @100.64.0.1 example.com A 2>/dev/null | grep -q 'status: NOERROR'; then
      cat_ctrl=yes
      break
    fi
    sleep 2
  done
  if [ "$cat_ctrl" = yes ]; then ok "categories: control example.com resolves"; else ko "categories: control example.com does not resolve"; fi
  # Up to 2 min: after the offline test restarts the Control Plane, the Edge flow upload backs off.
  i=0
  until ctl flows -tenant "$TENANT" -limit 500 -json 2>/dev/null | grep -q '"ruleId": "cat:gambling"'; do
    i=$((i + 1))
    [ "$i" -ge 40 ] && break
    sleep 3
  done
  if [ "$i" -lt 40 ]; then ok "categories: blocks recorded (rule cat:gambling)"; else ko "categories: no cat:gambling flow record"; fi
  # Discovery (issue #27): records are tagged with their category by the Control Plane.
  # Edges upload in batches, so poll: the block above may have matched an older run's record.
  i=0
  until ctl flows -tenant "$TENANT" -limit 500 -json 2>/dev/null | jq -e '[.records[] | select(.categories != null and (.categories | index("gambling")))] | length > 0' >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -ge 10 ] && break
    sleep 3
  done
  if [ "$i" -lt 10 ]; then ok "categories: flow records tagged with their category (gambling)"; else ko "categories: no flow record tagged gambling"; fi
  # SafeSearch (ADR-0025): Google resolves to its safe hostname, works there, and cannot be
  # reached over another address.
  if cexec dig +time=3 +tries=1 @100.64.0.1 www.google.com A 2>/dev/null | grep -qi 'CNAME.*forcesafesearch.google.com'; then ok "safesearch: www.google.com -> forcesafesearch.google.com"; else ko "safesearch: no CNAME for www.google.com"; fi
  code=""
  for _ in 1 2 3; do
    code="$(cexec curl -s -m 15 -o /dev/null -w '%{http_code}' https://www.google.com/ 2>/dev/null || true)"
    case "$code" in 2??|3??) break ;; esac
    sleep 2
  done
  case "$code" in 2??|3??) ok "safesearch: www.google.com works on the safe address (HTTP $code)" ;; *) ko "safesearch: www.google.com on the safe address: HTTP $code" ;; esac
  check_sni_block www.google.com \
    "safesearch: www.google.com over another address reset (safesearch:bypass)" \
    "safesearch: bypass not blocked"
  ctl policy set -tenant "$TENANT" -f /work/policy.example.json
  rm -f .e2e-policy-cat.json
fi

# 16. Risk categories and the default policy (design 2026-12-15). The Control Plane downloads
# the newly registered domain lists (WhoisDS) and the popular-site list (CrUX) from the
# internet with its default -nrd-url and -popular-url, like the UT1 list above.
log "risk categories: waiting for the newly registered and popular-site lists"
i=0
until ctl categories -json 2>/dev/null | jq -e '[.categories[] | select((.name == "newly-registered" or .name == "unknown") and .domains > 0)] | length == 2' >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -ge 120 ] && break
  sleep 5
done
if [ "$i" -ge 120 ]; then
  ko "risk categories: lists not loaded on the Control Plane within 10 minutes"
else
  ok "risk categories: newly-registered and unknown loaded"
  # A new tenant starts with the default policy.
  deftenant="e2e-default-$(date +%s)"
  ctl bootstrap -tenant "$deftenant" -user-id u1 -email u1@e2e.test >/dev/null 2>&1 || true
  ctl policy get -tenant "$deftenant" >.e2e-policy-def.json 2>/dev/null || true
  if jq -e '.defaultAction == "block" and (.allowUserRules | not) and .dns.redirectQueries and .web.blockECH
      and (.categories == ["newly-registered", "unknown"])
      and ([.rules[].id] == ["default-dns", "default-web-tcp", "default-web-quic", "default-email", "default-calls", "default-ntp"])' .e2e-policy-def.json >/dev/null 2>&1; then
    ok "default policy: new tenant $deftenant starts with it"
  else
    ko "default policy: new tenant $deftenant has $(jq -c '{defaultAction, categories, rules: [.rules[]?.id]}' .e2e-policy-def.json 2>/dev/null)"
  fi
  # Run this device under the default policy.
  ctl policy set -tenant "$TENANT" -f /work/.e2e-policy-def.json
  rnd="e2e-$(date +%s)-$(od -An -N2 -tu2 /dev/urandom | tr -d ' ')-zq.com"
  i=0
  until cexec dig +time=3 +tries=1 @100.64.0.1 "$rnd" A 2>/dev/null | tr '\n' ' ' | grep -q 'status: NXDOMAIN.*AUTHORITY: 0,'; do
    i=$((i + 1))
    [ "$i" -ge 30 ] && break
    sleep 2
  done
  if [ "$i" -lt 30 ]; then ok "unknown: never-seen $rnd -> NXDOMAIN at the Edge resolver"; else ko "unknown: never-seen domain not blocked by DNS"; fi
  code=""
  for _ in 1 2 3; do
    code="$(cexec curl -s -m 15 -o /dev/null -w '%{http_code}' https://www.wikipedia.org/ 2>/dev/null || true)"
    case "$code" in 2??|3??) break ;; esac
    sleep 2
  done
  case "$code" in 2??|3??) ok "default policy: popular site www.wikipedia.org works (HTTP $code)" ;; *) ko "default policy: www.wikipedia.org HTTP $code" ;; esac
  if cexec dig +time=3 +tries=1 @100.64.0.1 example.com A 2>/dev/null | grep -q 'status: NOERROR'; then ok "default policy: DNS to the Edge resolver works"; else ko "default policy: DNS to the Edge resolver fails"; fi
  # A newly registered domain from the source the Control Plane uses: blocked on DNS and on the
  # SNI of a connection to another address.
  nrd=""
  nrdzip="$(mktemp)"
  day="$(date -u -d '2 days ago' +%F)"
  if curl -sf -m 60 -o "$nrdzip" "https://www.whoisds.com//whois-database/newly-registered-domains/$(printf '%s.zip' "$day" | base64)/nrd"; then
    nrd="$(python3 -I -c 'import sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
for n in z.namelist():
    for line in z.read(n).decode("utf-8", "replace").split():
        line = line.strip().lower()
        if line.count(".") == 1 and line.endswith(".com") and line.isascii():
            print(line)
            sys.exit(0)' "$nrdzip" 2>/dev/null || true)"
  fi
  rm -f "$nrdzip"
  if [ -z "$nrd" ]; then
    ko "newly-registered: could not fetch a domain from the $day list"
  else
    i=0
    until cexec dig +time=3 +tries=1 @100.64.0.1 "$nrd" A 2>/dev/null | tr '\n' ' ' | grep -q 'status: NXDOMAIN.*AUTHORITY: 0,'; do
      i=$((i + 1))
      [ "$i" -ge 10 ] && break
      sleep 2
    done
    if [ "$i" -lt 10 ]; then ok "newly-registered: $nrd -> NXDOMAIN at the Edge resolver"; else ko "newly-registered: $nrd not blocked by DNS"; fi
    check_sni_block "$nrd" \
      "newly-registered: TLS to $nrd over origin reset (SNI)" \
      "newly-registered: SNI $nrd not blocked"
  fi
  # A web connection with no name to a public address the device never resolved: unknown.
  wip="$(getent ahostsv4 www.debian.org 2>/dev/null | awk 'NR == 1 { print $1 }')"
  if [ -n "$wip" ]; then
    res="$(cexec curl -sk -m 10 -o /dev/null -w '%{http_code} %{time_total}' "https://$wip/" 2>/dev/null || true)"
    if [ "${res%% *}" = 000 ]; then ok "unknown: HTTPS to bare address $wip reset"; else ko "unknown: HTTPS to bare address $wip: $res"; fi
  else
    ko "unknown: could not resolve www.debian.org on the host"
  fi
  for rule in cat:unknown cat:newly-registered; do
    i=0
    until ctl flows -tenant "$TENANT" -limit 500 -json 2>/dev/null | grep -q "\"ruleId\": \"$rule\""; do
      i=$((i + 1))
      [ "$i" -ge 40 ] && break
      sleep 3
    done
    if [ "$i" -lt 40 ]; then ok "risk categories: blocks recorded (rule $rule)"; else ko "risk categories: no $rule flow record"; fi
  done
  ctl policy set -tenant "$TENANT" -f /work/policy.example.json
  rm -f .e2e-policy-def.json
fi

# 14. Local networks outside the tunnel (ADR-0054). The client follows snapshot changes:
# wait until its kill switch matches.
wait_killswitch() { # $1: grep -E pattern, $2: yes (must match) or no (must not match)
  for _ in $(seq 1 30); do
    t="$(cexec nft list table inet opensase_killswitch 2>/dev/null || true)"
    if printf '%s\n' "$t" | grep -Eq "$1"; then [ "$2" = yes ] && return 0; else [ "$2" = no ] && return 0; fi
    sleep 2
  done
  return 1
}
log "local networks: default list (RFC 1918, fe80::/10)"
LAN_GW="$(cexec ip -4 route show default 2>/dev/null | awk '/ via / && $0 !~ /dev '"$TUN"'/ {print $3; exit}')"
LAN_GW="${LAN_GW:-172.31.250.1}"
if wait_killswitch '172\.16\.0\.0/12' yes; then
  ok "local networks: kill switch permits the default list"
  t="$(cexec nft list table inet opensase_killswitch 2>/dev/null || true)"
  if printf '%s\n' "$t" | grep -q 'th dport 53 reject'; then ok "local networks: DNS to local networks still blocked"; else ko "local networks: no DNS reject rule"; fi
  # A subnet the tenant routes (the gateway's) stays in the tunnel inside 10.0.0.0/8.
  if [ -n "$gw_dev" ]; then
    ctl device-routes set -tenant "$TENANT" -device "$gw_dev" -cidr 10.30.0.0/24 >/dev/null
    i=0
    until cexec ip route get 10.30.0.10 2>/dev/null | grep -q "dev $TUN"; do
      i=$((i + 1))
      [ "$i" -ge 30 ] && break
      sleep 2
    done
    if [ "$i" -lt 30 ]; then ok "local networks: routed subnet 10.30.0.0/24 stays in the tunnel"; else ko "local networks: 10.30.0.10 not via $TUN: $(cexec ip route get 10.30.0.10 2>&1)"; fi
    ctl device-routes set -tenant "$TENANT" -device "$gw_dev" >/dev/null
  fi
  if cexec ip route get 10.99.0.1 2>/dev/null | grep -q "dev $TUN"; then ko "local networks: 10.99.0.1 still via $TUN"; else ok "local networks: 10.99.0.1 leaves outside the tunnel"; fi
  if cexec ping -c 1 -W 3 "$LAN_GW" >/dev/null 2>&1; then ok "local networks: client reaches its LAN ($LAN_GW) while connected"; else ko "local networks: ping $LAN_GW failed"; fi
  if cexec ip route get 1.1.1.1 | grep -q "dev $TUN"; then ok "local networks: internet still via $TUN"; else ko "local networks: internet not via $TUN"; fi
else
  ko "local networks: kill switch does not permit 172.16.0.0/12"
  cexec nft list table inet opensase_killswitch >&2 || true
fi
log "local networks: enforceFullTunnel"
jq '.enforceFullTunnel = true' policy.example.json >.e2e-policy-full.json
ctl policy set -tenant "$TENANT" -f /work/.e2e-policy-full.json
if wait_killswitch '172\.16\.0\.0/12' no; then
  ok "local networks: enforceFullTunnel removes the local networks from the kill switch"
  if cexec ping -c 1 -W 3 "$LAN_GW" >/dev/null 2>&1; then ko "local networks: LAN $LAN_GW reachable with enforceFullTunnel"; else ok "local networks: LAN blocked with enforceFullTunnel"; fi
else
  ko "local networks: kill switch still permits local networks with enforceFullTunnel"
fi
ctl policy set -tenant "$TENANT" -f /work/policy.example.json
rm -f .e2e-policy-full.json
wait_killswitch '172\.16\.0\.0/12' yes || ko "local networks: default list not restored"

# 14b. Local names (ADR-0058). The client image has no systemd-resolved, so local names must stay
# in the tunnel: the kill switch keeps port 53 closed. mDNS does not need it.
log "local names: validation and kill switch"
jq '.localDomains = ["com"]' policy.example.json >.e2e-policy-ln.json
if ctl policy set -tenant "$TENANT" -f /work/.e2e-policy-ln.json >/dev/null 2>&1; then
  ko "local names: the public suffix com was accepted"
else
  ok "local names: a public suffix is refused"
fi
jq '.localDomains = ["lan", "fritz.box"] | .localMdns = true' policy.example.json >.e2e-policy-ln.json
ctl policy set -tenant "$TENANT" -f /work/.e2e-policy-ln.json
if wait_killswitch 'udp dport 5353 accept' yes; then
  ok "local names: the kill switch permits mDNS"
  t="$(cexec nft list table inet opensase_killswitch 2>/dev/null || true)"
  if printf '%s\n' "$t" | grep -q 'skuid'; then ko "local names: port 53 opened without systemd-resolved"; else ok "local names: without systemd-resolved port 53 stays closed"; fi
else
  ko "local names: no mDNS rule in the kill switch"
  cexec nft list table inet opensase_killswitch >&2 || true
fi
ctl policy set -tenant "$TENANT" -f /work/policy.example.json
rm -f .e2e-policy-ln.json
wait_killswitch 'dport 5353' no || ko "local names: mDNS rule not removed"

# 4. Flows: device records, Edge records and the port-25 block. Edge flows are reported when
# they close (plus a few seconds of batching), so poll.
log "waiting for flow records"
i=0
while :; do
  flows="$(ctl flows -tenant "$TENANT" -limit 500 -json 2>/dev/null || true)"
  has_edge=no; has_dev=no; has_smtp=no; has_builtin=no; has_saas=no
  has "$flows" '"ruleId": "saas:pastebin"' && has_saas=yes
  has "$flows" '"ruleId": "builtin-' && has_builtin=yes
  has "$flows" '"where": "edge"' && has_edge=yes
  has "$flows" '"where": "device"' && has_dev=yes
  has "$flows" '"ruleId": "block-smtp"' && has_smtp=yes
  [ "$has_edge$has_dev$has_smtp$has_saas" = yesyesyesyes ] && break
  i=$((i + 1))
  [ "$i" -ge 20 ] && break
  sleep 3
done
[ "$has_edge" = yes ] && ok "edge flow records present" || ko "no edge flow records"
[ "$has_dev" = yes ] && ok "device flow records present" || ko "no device flow records"
[ "$has_smtp" = yes ] && ok "port 25 block recorded (rule block-smtp)" || ko "no block-smtp flow record"
[ "$has_saas" = yes ] && ok "SNI block recorded (layer web, rule saas:pastebin)" || ko "no saas:pastebin web record"
# Informational: the client firewall may already block these before they reach the Edge.
[ "$has_builtin" = yes ] && echo "info: Edge builtin-deny / builtin-dns-bypass records present" || echo "info: no Edge builtin-* records (blocked on the device first?)"
ctl flows -tenant "$TENANT" -limit 15 || true

# 19. Client updates (ADR-0065).
. ./e2e-client-update.sh

# 15. TCP 443 fallback (ADR-0056): drop UDP to and from the Edge's WireGuard port.
log "TCP fallback: dropping UDP to the Edge's WireGuard port in the client container"
since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
# Both families: the dev network has IPv6 and the client may reach the Edge over either.
for ipt in iptables ip6tables; do
  cexec "$ipt" -I OUTPUT -p udp --dport 51820 -j DROP
  cexec "$ipt" -I INPUT -p udp --sport 51820 -j DROP
done
i=0
until docker compose --profile e2e logs --since "$since" client 2>/dev/null | grep -q '"transport":"tcp"'; do
  i=$((i + 1))
  if [ "$i" -ge 200 ]; then break; fi
  sleep 1
done
if [ "$i" -lt 200 ]; then ok "client switched to TCP after ${i}s with UDP blocked"; else ko "client did not switch to TCP within 200s"; fi
code=""
for _ in 1 2 3 4 5; do
  code="$(site_code cexec)" && break
  sleep 3
done
case "$code" in
  2??|3??) ok "TCP fallback: HTTPS to a public site -> HTTP $code" ;;
  *) ko "TCP fallback: HTTPS to a public site: $code" ;;
esac
if docker compose logs --since "$since" edge 2>/dev/null | grep -q 'TCP tunnel open'; then
  ok "edge accepted the TCP tunnel"
else
  ko "edge did not log a TCP tunnel"
fi
for ipt in iptables ip6tables; do
  cexec "$ipt" -D OUTPUT -p udp --dport 51820 -j DROP || true
  cexec "$ipt" -D INPUT -p udp --sport 51820 -j DROP || true
done

# 9. Private Edge offline operation (ADR-0014). Last: it stops the Control Plane.
log "offline: stopping the control plane and restarting the edge from its state cache"
docker compose stop controlplane >/dev/null 2>&1
since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
docker compose restart edge >/dev/null 2>&1
i=0
until docker compose logs --since "$since" edge 2>/dev/null | grep -q '"msg":"edge ready"'; do
  i=$((i + 1))
  [ "$i" -ge 30 ] && break
  sleep 1
done
if docker compose logs --since "$since" edge 2>/dev/null | grep -q 'enforcing cached state'; then
  ok "edge started from its state cache with the control plane down"
else
  ko "edge did not start from its state cache"
  docker compose logs --tail 20 edge >&2
fi
# The restarted Edge has no WireGuard peers: restart the client to set up a new session
# (otherwise it notices the stale handshake within its 3-minute liveness timeout).
docker compose --profile e2e restart client >/dev/null 2>&1
i=0
until cexec ip -4 addr show "$TUN" 2>/dev/null | grep -q 'inet 100\.'; do
  i=$((i + 1))
  [ "$i" -ge 60 ] && break
  sleep 1
done
cexec sh -c 'grep -q "^nameserver 100.64.0.1" /etc/resolv.conf || echo "nameserver 100.64.0.1" >/etc/resolv.conf' || true
code=""
for _ in 1 2 3 4 5 6; do
  code="$(site_code cexec)" && break
  sleep 3
done
case "$code" in
  2??|3??) ok "offline: HTTPS to a public site -> HTTP $code via the cached edge" ;;
  *) ko "offline: HTTPS through the edge failed: $code"; docker compose --profile e2e logs --tail 30 client edge >&2 ;;
esac
if cexec nc -z -w 5 smtp.gmail.com 25 >/dev/null 2>&1; then ko "offline: TCP 25 connected (policy lost)"; else ok "offline: TCP 25 still blocked"; fi
i=0
until [ -s edge-state/flows.jsonl ] && grep -q '"where":"edge"' edge-state/flows.jsonl; do
  i=$((i + 1))
  [ "$i" -ge 20 ] && break
  sleep 2
done
if [ -s edge-state/flows.jsonl ] && grep -q '"where":"edge"' edge-state/flows.jsonl; then
  ok "edge local flow log has records ($(wc -l <edge-state/flows.jsonl) lines)"
else
  ko "edge local flow log empty"
fi
log "offline: restarting the control plane"
docker compose up -d --wait controlplane >/dev/null 2>&1 || docker compose up -d controlplane >/dev/null 2>&1
# Leave the stack as later suites expect it (issue #29): the Edge resynced with the Control
# Plane and the client's tunnel carrying traffic again.
i=0
until cexec curl -s -m 8 -o /dev/null https://example.com/ 2>/dev/null; do
  i=$((i + 1))
  if [ "$i" -ge 30 ]; then
    ko "after the Control Plane is back, the client tunnel does not carry traffic within 90s"
    docker compose --profile e2e logs --since 5m client edge 2>&1 | grep -vE '"DEBUG"|"event":"flow"' | tail -40 >&2
    break
  fi
  sleep 3
done
[ "$i" -lt 30 ] && ok "client tunnel carries traffic after the Control Plane is back"

# 17. Browser isolation (ADR-0059), only when the isolation node runs (ISOLATION=1 ./bootstrap.sh):
# isolated.test opens in a remote browser streamed to a headless viewer over the tunnel; the
# session's own requests go through the Edge web path, where blocked.test stays blocked.
if [ -n "$(docker compose --profile isolation ps -q --status running isolation 2>/dev/null)" ]; then
  log "browser isolation: isolated.test isolated, blocked.test blocked"
  ISO_T0="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  ctl inspection-ca -tenant "$TENANT" >.e2e-inspect.crt
  cexec sh -c 'cat >/tmp/inspect.crt' <.e2e-inspect.crt
  rm -f .e2e-inspect.crt
  jq '.web = {inspect: true, isolation: {downloads: "safe-copy"}, rules: [{id: "e2e-iso", domains: ["isolated.test"], action: "isolate"}, {id: "e2e-iso-block", domains: ["blocked.test"], action: "block"}]}' \
    policy.example.json >.e2e-policy-iso.json
  ctl policy set -tenant "$TENANT" -f /work/.e2e-policy-iso.json
  i=0
  until ctl isolation-nodes list 2>/dev/null | grep -q ' enrolled  *edge-1 '; do
    i=$((i + 1))
    [ "$i" -ge 30 ] && break
    sleep 2
  done
  if [ "$i" -lt 30 ]; then ok "isolation node enrolled and connected to edge-1"; else ko "isolation node not connected to edge-1"; ctl isolation-nodes list >&2 || true; fi
  if docker compose --profile isolation logs isolation 2>/dev/null | grep -q '"safeCopies":true'; then ok "isolation node has the converter for safe copies"; else ko "isolation node without the converter"; fi
  ISO_BIN="$(mktemp)"
  if (cd ../.. && CGO_ENABLED=0 go build -o "$ISO_BIN" ./deploy/dev/isolation-check); then
    docker compose --profile e2e cp "$ISO_BIN" client:/usr/local/bin/isolation-check >/dev/null 2>&1
    # The Edge needs the new policy before the page is isolated: retry until the viewer answers.
    out=""
    i=0
    while :; do
      out="$(cexec isolation-check -connect "$ORIGIN:443" -iface "$TUN" -ca /tmp/inspect.crt -timeout 90s 2>&1 || true)"
      case "$out" in *"SESSION "*) break ;; esac
      i=$((i + 1))
      [ "$i" -ge 5 ] && break
      sleep 5
    done
    printf '%s\n' "$out" | sed 's/^/    /' >&2
    case "$out" in *"ok navigation answered with the viewer"*) ok "isolation: navigation answered with the viewer (CSP, Clear-Site-Data, ticket)" ;; *) ko "isolation: no viewer for isolated.test" ;; esac
    case "$out" in *"image request to the isolated host refused"*) ok "isolation: subresource request to the isolated host refused" ;; *) ko "isolation: subresource request not refused" ;; esac
    case "$out" in *"video frames decoded"*) ok "isolation: $(printf '%s\n' "$out" | sed -n 's/^ok \([0-9]* video frames decoded.*\)/\1/p')" ;; *) ko "isolation: no video frames" ;; esac
    case "$out" in *"session ended by the viewer"*) ok "isolation: session ended by the viewer" ;; *) ko "isolation: session not ended" ;; esac
    # Safe copy (ADR-0073): the page downloads a PDF with a script in it; the viewer gets pictures.
    out="$(cexec isolation-check -url https://isolated.test/file -safe-copy -connect "$ORIGIN:443" -iface "$TUN" -ca /tmp/inspect.crt -timeout 120s 2>&1 || true)"
    printf '%s\n' "$out" | sed 's/^/    /' >&2
    case "$out" in *'file offered: "report.pdf" from isolated.test'*) ok "isolation: the download is offered in the viewer" ;; *) ko "isolation: download not offered" ;; esac
    case "$out" in *"safe copy received"*) ok "isolation: the safe copy is a rebuilt PDF" ;; *) ko "isolation: no safe copy" ;; esac
    case "$out" in *"the ticket works once"*) ok "isolation: the ticket of a safe copy works once" ;; *) ko "isolation: safe copy ticket not checked" ;; esac
  else
    ko "isolation: building isolation-check failed"
  fi
  rm -f "$ISO_BIN"
  i=0
  while :; do
    f="$(ctl flows -tenant "$TENANT" -limit 500 -json 2>/dev/null || true)"
    has "$f" '"ruleId": "isolate:url:e2e-iso"' && has "$f" '"where": "isolation"' && has "$f" '"outcome": "delivered"' && break
    i=$((i + 1))
    [ "$i" -ge 10 ] && break
    sleep 3
  done
  if has "$f" '"ruleId": "isolate:url:e2e-iso"'; then ok "isolation: flow record isolate:url:e2e-iso"; else ko "isolation: no isolate:url:e2e-iso flow record"; fi
  if has "$f" '"where": "isolation"'; then ok "isolation: the session's own requests are recorded (where: isolation)"; else ko "isolation: no where:isolation flow record"; fi
  if printf '%s' "$f" | jq -e '[.records[] | select(.where == "isolation" and (.decision.ruleId // "") == "url:e2e-iso-block")] | length > 0' >/dev/null 2>&1; then
    ok "isolation: blocked.test stays blocked inside the session (url:e2e-iso-block)"
  else
    ko "isolation: no block for blocked.test from the session"
  fi
  if printf '%s' "$f" | jq -e '[.records[] | select(.where == "isolation" and .decision.ruleId == "isolate:safe-copy" and .file.type == "pdf" and .file.outcome == "delivered" and (.file.sha256 | length) == 64)] | length > 0' >/dev/null 2>&1; then
    ok "isolation: the safe copy is recorded (isolate:safe-copy, delivered)"
  else
    ko "isolation: no flow record of the safe copy"
  fi
  # The node's roots directory is empty (bootstrap.sh): the root must come from the Edge (#143).
  if docker compose --profile isolation logs --since "$ISO_T0" isolation 2>/dev/null | grep -q 'HTTPS will fail in this session'; then
    ko "isolation: a session started without the tenant's inspection root"
  else
    ok "isolation: sessions get the tenant's inspection root from the Edge"
  fi
  i=0
  until [ -z "$(docker ps -q --filter label=opensase.isolation=1)" ]; do
    i=$((i + 1))
    [ "$i" -ge 15 ] && break
    sleep 2
  done
  if [ "$i" -lt 15 ]; then ok "isolation: no session container left after the end"; else ko "isolation: session containers left: $(docker ps --filter label=opensase.isolation=1 --format '{{.Names}}' | tr '\n' ' ')"; fi
  rm -f .e2e-policy-iso.json
  ctl policy set -tenant "$TENANT" -f /work/policy.example.json
else
  log "browser isolation: skipped (no isolation node; run ISOLATION=1 ./bootstrap.sh)"
fi

rm -f .e2e-origin-ca.pem

echo
if [ "$FAIL" -eq 0 ]; then
  printf '\033[1;32me2e: %d passed\033[0m\n' "$PASS"
else
  printf '\033[1;31me2e: %d passed, %d failed\033[0m\n' "$PASS" "$FAIL"
  docker compose --profile e2e logs --tail 40 client edge >&2
  exit 1
fi
