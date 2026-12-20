#!/bin/sh
# Edge entrypoint. Runs as root with only the capabilities granted by compose
# (NET_ADMIN, NET_BIND_SERVICE, SETUID, SETGID; iptables needs no NET_RAW): installs the kernel firewall for
# the tunnel, then drops to EDGE_UID:EDGE_GID with setpriv, keeping NET_ADMIN (TUN device,
# addresses, WireGuard) and NET_BIND_SERVICE (DNS resolver on :53) as ambient capabilities.
#
# Kernel rules are defence in depth: the Edge filter (internal/edge) already enforces the
# same built-in deny and DNS-bypass rules before tenant policy (security review #3, #6).
set -eu

TUN="${EDGE_TUN:-wg0}"
# The WAN is the interface of the default route unless EDGE_WAN says otherwise: with more
# than one network attached (the dev stack's test network), interface names follow no fixed
# order.
WAN="${EDGE_WAN:-$(ip -o -4 route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}')}"
WAN="${WAN:-eth0}"
POOL="100.64.0.0/10"
POOL6="fd7a:5a5e::/64"
EDGE_IP="100.64.0.1"
EDGE_IP6="fd7a:5a5e::1"
SYNTH="100.96.0.0/12"                  # synthetic PrivateApp addresses (ADR-0013)
SYNTH6="fd7a:5a5e:5::/96"              # their IPv6 form (issue #92; policy.SyntheticPrefix6)
ZTNA_PORT="${EDGE_ZTNA_PORT:-15001}"          # must match -ztna-listen
ZTNA_UDP_PORT="${EDGE_ZTNA_UDP_PORT:-15002}"  # must match -ztna-udp-listen (empty = off)
OCR="${EDGE_OCR:-}"                    # OCR service URL for DLP (ADR-0024); adds -ocr
ICAP="${EDGE_ICAP:-}"                  # ICAP malware service icap://host/service (issue #25); overrides clamd
CLAMD="${EDGE_CLAMD:-}"                # malware scanner host:port (ADR-0020); adds -clamd
INSPECT_PORT="${EDGE_INSPECT_PORT:-}"  # TLS inspection (ADR-0018); empty = off; adds -inspect-listen
ISO_PORTS="${EDGE_ISOLATION_PORTS:-40000-40999}" # isolation media relay, UDP on the tunnel address (ADR-0059); adds -isolation-ports when set
ALLOW_PRIVATE="${EDGE_ALLOW_PRIVATE:-0}"
TESTNET="${EDGE_TESTNET:-}"            # dev only: IPv4 CIDR of a second public-like network (the e2e origin)
EDGE_UID="${EDGE_UID:-1000}"
EDGE_GID="${EDGE_GID:-1000}"

log() { echo "edge-entrypoint: $*" >&2; }

# Kubernetes has no device mapping: create the TUN device node if the runtime did not
# provide one (needs CAP_MKNOD; the device cgroup of common runtimes allows 10:200).
if [ ! -c /dev/net/tun ]; then
  mkdir -p /dev/net
  if mknod /dev/net/tun c 10 200 2>/dev/null; then
    chmod 0666 /dev/net/tun
    log "created /dev/net/tun"
  else
    log "no /dev/net/tun and mknod failed: map the device or grant CAP_MKNOD"
  fi
fi

# chain IPT NAME: create or flush a custom chain.
chain() { "$1" -N "$2" 2>/dev/null || "$1" -F "$2"; }
# hook IPT PARENT ARGS...: jump from a built-in chain once.
hook() { ipt="$1"; shift; "$ipt" -C "$@" 2>/dev/null || "$ipt" -A "$@"; }

# --- IPv4 ---
iptables -t nat -C POSTROUTING -s "$POOL" -o "$WAN" -j MASQUERADE 2>/dev/null ||
  iptables -t nat -A POSTROUTING -s "$POOL" -o "$WAN" -j MASQUERADE
# Dev stack: the e2e origin sits on its own network, reached through a second interface that
# is treated like the WAN for tunnel traffic. Unset in every real deployment.
TESTNET_IF=""
if [ -n "$TESTNET" ]; then
  TESTNET_IF="$(ip -o -4 route show "$TESTNET" | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}' | head -1)"
  if [ -n "$TESTNET_IF" ]; then
    iptables -t nat -C POSTROUTING -s "$POOL" -o "$TESTNET_IF" -j MASQUERADE 2>/dev/null ||
      iptables -t nat -A POSTROUTING -s "$POOL" -o "$TESTNET_IF" -j MASQUERADE
    log "test network $TESTNET on $TESTNET_IF"
  else
    log "EDGE_TESTNET $TESTNET: no interface on it; ignored"
  fi
fi
# Routed Workload Gateway subnets (issue #21, slice B) are private IPv4 ranges only (the
# Control Plane refuses others); their traffic leaves masqueraded like the tunnel pool.
# WireGuard accepts from each peer only the sources in its allowed IPs, so a peer cannot use
# another peer's subnet.
ROUTED="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16"
for net in $ROUTED; do
  iptables -t nat -C POSTROUTING -s "$net" -o "$WAN" -j MASQUERADE 2>/dev/null ||
    iptables -t nat -A POSTROUTING -s "$net" -o "$WAN" -j MASQUERADE
done
iptables -t mangle -C FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null ||
  iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

# ZTNA (ADR-0013): tunnel TCP to synthetic addresses goes to the broker listener. The Edge
# process checks the same rule at startup (internal/edge redirectZTNA).
iptables -t nat -C PREROUTING -i "$TUN" -d "$SYNTH" -p tcp -j REDIRECT --to-ports "$ZTNA_PORT" 2>/dev/null ||
  iptables -t nat -A PREROUTING -i "$TUN" -d "$SYNTH" -p tcp -j REDIRECT --to-ports "$ZTNA_PORT"

# ZTNA UDP (ADR-0049): TPROXY tunnel UDP to synthetic addresses to the UDP broker listener
# and route marked packets locally through table 100.
ZTNA_UDP_ACTIVE=0
if [ -n "$ZTNA_UDP_PORT" ]; then
  if iptables -t mangle -C PREROUTING -i "$TUN" -d "$SYNTH" -p udp -j TPROXY --on-port "$ZTNA_UDP_PORT" --on-ip 0.0.0.0 --tproxy-mark 0x1/0x1 2>/dev/null ||
    iptables -t mangle -A PREROUTING -i "$TUN" -d "$SYNTH" -p udp -j TPROXY --on-port "$ZTNA_UDP_PORT" --on-ip 0.0.0.0 --tproxy-mark 0x1/0x1 2>/dev/null; then
    ip rule show | grep -q 'fwmark 0x1/0x1 lookup 100' || ip rule add fwmark 0x1/0x1 lookup 100
    ip route replace local "$SYNTH" dev lo table 100
    # The tunnel route keeps the reverse-path check working when src_valid_mark=1 (WireGuard,
    # Tailscale on the host): without it the device address looks local through table 100.
    # The Edge creates $TUN later and adds this route itself, so a failure here is fine.
    ip route replace "$POOL" dev "$TUN" table 100 2>/dev/null || true
    ZTNA_UDP_ACTIVE=1
  else
    log "iptables TPROXY unavailable; ZTNA UDP skipped"
  fi
fi

# TLS inspection (ADR-0018, issue #22): tunnel TCP to ports 80/443 jumps to OSASE_INSPECT,
# where the Edge keeps one REDIRECT rule per device whose policy needs inspection. After the
# ZTNA rule, and synthetic addresses are excluded anyway.
if [ -n "$INSPECT_PORT" ]; then
  iptables -t nat -N OSASE_INSPECT 2>/dev/null || iptables -t nat -F OSASE_INSPECT
  # Drop the blanket rule of older versions.
  while iptables -t nat -D PREROUTING -i "$TUN" ! -d "$SYNTH" -p tcp -m multiport --dports 80,443 -j REDIRECT --to-ports "$INSPECT_PORT" 2>/dev/null; do :; done
  iptables -t nat -C PREROUTING -i "$TUN" ! -d "$SYNTH" -p tcp -m multiport --dports 80,443 -j OSASE_INSPECT 2>/dev/null ||
    iptables -t nat -A PREROUTING -i "$TUN" ! -d "$SYNTH" -p tcp -m multiport --dports 80,443 -j OSASE_INSPECT
fi

# FORWARD: default drop, explicit accepts.
iptables -P FORWARD DROP
chain iptables OSASE_FWD
hook iptables FORWARD -j OSASE_FWD
iptables -A OSASE_FWD -i "$WAN" -o "$TUN" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
if [ -n "$TESTNET_IF" ]; then
  iptables -A OSASE_FWD -i "$TESTNET_IF" -o "$TUN" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
fi
for net in 169.254.0.0/16 127.0.0.0/8 0.0.0.0/8 224.0.0.0/4 240.0.0.0/4; do
  iptables -A OSASE_FWD -i "$TUN" -d "$net" -j DROP
done
# Device mesh (ADR-0034) and hosts in routed sites (ADR-0053): the Edge filter writes to the
# TUN only the flows a mesh rule allows, and filters again what it reads back, so the kernel
# may route TUN to TUN for any address (site subnets are private ranges, dropped below).
iptables -A OSASE_FWD -i "$TUN" -o "$TUN" -j ACCEPT
# Edge backbone (ADR-0050): the backbone filter checks both directions.
if [ -n "${EDGE_BACKBONE_LISTEN:-}" ]; then
  iptables -A OSASE_FWD -i "$TUN" -o "${EDGE_BACKBONE_TUN:-osbb0}" -j ACCEPT
  iptables -A OSASE_FWD -i "${EDGE_BACKBONE_TUN:-osbb0}" -o "$TUN" -j ACCEPT
fi
if [ "$ALLOW_PRIVATE" != 1 ]; then
  for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 198.18.0.0/15; do
    iptables -A OSASE_FWD -i "$TUN" -d "$net" -j DROP
  done
fi
# DNS only through the Edge resolver (INPUT): no third-party DNS or DoT.
for p in udp tcp; do
  iptables -A OSASE_FWD -i "$TUN" -p "$p" --dport 53 -j DROP
  iptables -A OSASE_FWD -i "$TUN" -p "$p" --dport 853 -j DROP
done
iptables -A OSASE_FWD -i "$TUN" -o "$WAN" -s "$POOL" -j ACCEPT
if [ -n "$TESTNET_IF" ]; then
  iptables -A OSASE_FWD -i "$TUN" -o "$TESTNET_IF" -s "$POOL" -j ACCEPT
fi
for net in $ROUTED; do
  iptables -A OSASE_FWD -i "$TUN" -o "$WAN" -s "$net" -j ACCEPT
done

# INPUT from the tunnel: only DNS and ping to the Edge tunnel address.
chain iptables OSASE_IN
hook iptables INPUT -i "$TUN" -j OSASE_IN
iptables -A OSASE_IN -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -A OSASE_IN -d "$EDGE_IP" -p udp --dport 53 -j ACCEPT
iptables -A OSASE_IN -d "$EDGE_IP" -p tcp --dport 53 -j ACCEPT
iptables -A OSASE_IN -d "$EDGE_IP" -p icmp -j ACCEPT
# Only connections REDIRECTed from the synthetic prefix reach the broker port, never direct ones.
iptables -A OSASE_IN -p tcp --dport "$ZTNA_PORT" -m conntrack --ctstate DNAT --ctorigdst "$SYNTH" -j ACCEPT
if [ "$ZTNA_UDP_ACTIVE" = 1 ]; then
  # TPROXY preserves the synthetic destination and marks matched tunnel UDP with 0x1/0x1.
  iptables -A OSASE_IN -d "$SYNTH" -p udp -m mark --mark 0x1/0x1 -j ACCEPT
fi
if [ -n "$INSPECT_PORT" ]; then
  # Only connections REDIRECTed from ports 80/443, never direct ones to the listener.
  iptables -A OSASE_IN -p tcp --dport "$INSPECT_PORT" -m conntrack --ctstate DNAT --ctorigdstport 80 -j ACCEPT
  iptables -A OSASE_IN -p tcp --dport "$INSPECT_PORT" -m conntrack --ctstate DNAT --ctorigdstport 443 -j ACCEPT
  # Browser isolation media relay (ADR-0059; runs with inspection): the viewer's WebRTC to the
  # Edge tunnel address. The relay drops datagrams from any device but the session's own.
  iptables -A OSASE_IN -d "$EDGE_IP" -p udp --dport "$(echo "$ISO_PORTS" | tr - :)" -j ACCEPT
fi
iptables -A OSASE_IN -j DROP

# --- IPv6 ---
IP6_NAT=0
if ip6tables -L -n >/dev/null 2>&1; then
  if ip6tables -t nat -L -n >/dev/null 2>&1; then
    if ip6tables -t nat -C POSTROUTING -s "$POOL6" -o "$WAN" -j MASQUERADE 2>/dev/null ||
      ip6tables -t nat -A POSTROUTING -s "$POOL6" -o "$WAN" -j MASQUERADE 2>/dev/null; then
      IP6_NAT=1
    else
      log "ip6tables MASQUERADE unavailable; IPv6 NAT66 and egress skipped"
    fi
  else
    log "ip6tables nat table unavailable; IPv6 NAT66 and egress skipped"
  fi
  if [ "$IP6_NAT" = 1 ]; then
    # Routed Workload Gateway IPv6 subnets (issue #92) are ULA prefixes inside fc00::/7 only
    # (the Control Plane refuses others); their traffic leaves masqueraded like the tunnel pool.
    # WireGuard accepts from each peer only the sources in its allowed IPs, so a peer cannot use
    # another peer's subnet.
    ip6tables -t nat -C POSTROUTING -s fc00::/7 -o "$WAN" -j MASQUERADE 2>/dev/null ||
      ip6tables -t nat -A POSTROUTING -s fc00::/7 -o "$WAN" -j MASQUERADE 2>/dev/null ||
      log "ip6tables MASQUERADE for routed IPv6 subnets unavailable"
  fi
  if ip6tables -t mangle -L -n >/dev/null 2>&1; then
    ip6tables -t mangle -C FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null ||
      ip6tables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null ||
      log "ip6tables TCPMSS unavailable; IPv6 TCP MSS clamping skipped"
  else
    log "ip6tables mangle table unavailable; IPv6 TCP MSS clamping skipped"
  fi

  # FORWARD: default drop, explicit accepts (mirrors OSASE_FWD).
  ip6tables -P FORWARD DROP
  chain ip6tables OSASE_FWD6
  hook ip6tables FORWARD -j OSASE_FWD6
  ip6tables -A OSASE_FWD6 -i "$WAN" -o "$TUN" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  for net in fe80::/10 ::1/128 ::/128 ff00::/8 64:ff9b::/96 64:ff9b:1::/48 100::/64; do
    ip6tables -A OSASE_FWD6 -i "$TUN" -d "$net" -j DROP
  done
  # Device mesh (ADR-0034) and routed sites (ADR-0053): must come before fc00::/7 because
  # POOL6 and site subnets are ULA prefixes. The Edge filter decides both directions.
  ip6tables -A OSASE_FWD6 -i "$TUN" -o "$TUN" -j ACCEPT
  if [ -n "${EDGE_BACKBONE_LISTEN:-}" ]; then
    ip6tables -A OSASE_FWD6 -i "$TUN" -o "${EDGE_BACKBONE_TUN:-osbb0}" -j ACCEPT
    ip6tables -A OSASE_FWD6 -i "${EDGE_BACKBONE_TUN:-osbb0}" -o "$TUN" -j ACCEPT
  fi
  if [ "$ALLOW_PRIVATE" != 1 ]; then
    for net in fc00::/7 2001:2::/48; do
      ip6tables -A OSASE_FWD6 -i "$TUN" -d "$net" -j DROP
    done
  fi
  # DNS only through the Edge resolver (INPUT): no third-party DNS or DoT.
  for p in udp tcp; do
    ip6tables -A OSASE_FWD6 -i "$TUN" -p "$p" --dport 53 -j DROP
    ip6tables -A OSASE_FWD6 -i "$TUN" -p "$p" --dport 853 -j DROP
  done
  if [ "$IP6_NAT" = 1 ]; then
    ip6tables -A OSASE_FWD6 -i "$TUN" -o "$WAN" -s "$POOL6" -j ACCEPT
    ip6tables -A OSASE_FWD6 -i "$TUN" -o "$WAN" -s fc00::/7 -j ACCEPT
  fi

  # INPUT from the tunnel: only DNS and ICMPv6 to the Edge tunnel address.
  chain ip6tables OSASE_IN6
  hook ip6tables INPUT -i "$TUN" -j OSASE_IN6
  ip6tables -A OSASE_IN6 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  ip6tables -A OSASE_IN6 -d "$EDGE_IP6" -p udp --dport 53 -j ACCEPT
  ip6tables -A OSASE_IN6 -d "$EDGE_IP6" -p tcp --dport 53 -j ACCEPT
  ip6tables -A OSASE_IN6 -d "$EDGE_IP6" -p ipv6-icmp -j ACCEPT
  if ip6tables -t nat -L -n >/dev/null 2>&1; then
    # Private apps over IPv6 (issue #92): tunnel TCP to the IPv6 synthetic range goes to the
    # broker; only such REDIRECTed connections reach the broker port.
    ip6tables -t nat -C PREROUTING -i "$TUN" -d "$SYNTH6" -p tcp -j REDIRECT --to-ports "$ZTNA_PORT" 2>/dev/null ||
      ip6tables -t nat -A PREROUTING -i "$TUN" -d "$SYNTH6" -p tcp -j REDIRECT --to-ports "$ZTNA_PORT"
    ip6tables -A OSASE_IN6 -p tcp --dport "$ZTNA_PORT" -m conntrack --ctstate DNAT --ctorigdst "$SYNTH6" -j ACCEPT
  fi
  if [ -n "$ZTNA_UDP_PORT" ] && ip6tables -t mangle -L -n >/dev/null 2>&1; then
    if ip6tables -t mangle -C PREROUTING -i "$TUN" -d "$SYNTH6" -p udp -j TPROXY --on-port "$ZTNA_UDP_PORT" --on-ip :: --tproxy-mark 0x1/0x1 2>/dev/null ||
      ip6tables -t mangle -A PREROUTING -i "$TUN" -d "$SYNTH6" -p udp -j TPROXY --on-port "$ZTNA_UDP_PORT" --on-ip :: --tproxy-mark 0x1/0x1 2>/dev/null; then
      ip -6 rule show | grep -q 'fwmark 0x1/0x1 lookup 100' || ip -6 rule add fwmark 0x1/0x1 lookup 100 2>/dev/null || true
      ip -6 route replace local "$SYNTH6" dev lo table 100 2>/dev/null || true
      ip -6 route replace "$POOL6" dev "$TUN" table 100 2>/dev/null || true
      ip6tables -A OSASE_IN6 -d "$SYNTH6" -p udp -m mark --mark 0x1/0x1 -j ACCEPT
    else
      log "ip6tables TPROXY unavailable; IPv6 ZTNA UDP skipped"
    fi
  fi
  if [ -n "$INSPECT_PORT" ] && [ "${EDGE_INSPECT_IPV6:-0}" = 1 ] && ip6tables -t nat -L -n >/dev/null 2>&1; then
    # TLS inspection over IPv6 (issue #92): same per-device chain as OSASE_INSPECT, managed
    # by the Edge; only connections REDIRECTed from ports 80/443 reach the listener.
    ip6tables -t nat -N OSASE_INSPECT6 2>/dev/null || ip6tables -t nat -F OSASE_INSPECT6
    ip6tables -t nat -C PREROUTING -i "$TUN" ! -d "$SYNTH6" -p tcp -m multiport --dports 80,443 -j OSASE_INSPECT6 2>/dev/null ||
      ip6tables -t nat -A PREROUTING -i "$TUN" ! -d "$SYNTH6" -p tcp -m multiport --dports 80,443 -j OSASE_INSPECT6
    ip6tables -A OSASE_IN6 -p tcp --dport "$INSPECT_PORT" -m conntrack --ctstate DNAT --ctorigdstport 80 -j ACCEPT
    ip6tables -A OSASE_IN6 -p tcp --dport "$INSPECT_PORT" -m conntrack --ctstate DNAT --ctorigdstport 443 -j ACCEPT
  fi
  ip6tables -A OSASE_IN6 -j DROP
else
  log "ip6tables unavailable; IPv6 kernel rules skipped"
fi

log "NAT $POOL -> $WAN (ipv6-nat=$IP6_NAT $POOL6), FORWARD default DROP, tunnel INPUT limited to DNS/ICMP and ZTNA $SYNTH -> tcp:$ZTNA_PORT udp:${ZTNA_UDP_PORT:-off}, inspection :${INSPECT_PORT:-off} isolation-media ${INSPECT_PORT:+udp:$ISO_PORTS} (allow-private=$ALLOW_PRIVATE)"

set -- /usr/local/bin/edge "$@"
if [ -n "$ZTNA_UDP_PORT" ]; then
  set -- "$@" -ztna-udp-listen "0.0.0.0:$ZTNA_UDP_PORT"
else
  set -- "$@" -ztna-udp-listen ""
fi
if [ "$ALLOW_PRIVATE" = 1 ]; then
  set -- "$@" -allow-private
fi
if [ -n "$INSPECT_PORT" ]; then
  set -- "$@" -inspect-listen "0.0.0.0:$INSPECT_PORT"
  [ -n "${EDGE_ISOLATION_PORTS:-}" ] && set -- "$@" -isolation-ports "$EDGE_ISOLATION_PORTS"
  # IPv6 web inspection only with working IPv6 egress (issue #92); the dev network has none.
  [ "${EDGE_INSPECT_IPV6:-0}" = 1 ] && set -- "$@" -inspect-ipv6
fi
if [ -n "$CLAMD" ]; then
  set -- "$@" -clamd "$CLAMD"
fi
if [ -n "$ICAP" ]; then
  set -- "$@" -icap "$ICAP"
fi
if [ -n "$OCR" ]; then
  set -- "$@" -ocr "$OCR"
fi
if [ -n "${EDGE_IPS_QUEUE:-}" ]; then
  set -- "$@" -ips-queue "$EDGE_IPS_QUEUE"
fi
if [ -n "${EDGE_IPS_DETECT_QUEUE:-}" ]; then
  set -- "$@" -ips-detect-queue "$EDGE_IPS_DETECT_QUEUE"
fi
if [ "${EDGE_IPS_FAIL_CLOSED:-0}" = 1 ]; then
  set -- "$@" -ips-fail-closed
fi
if [ "${EDGE_IPS_EVE_SOCKET+set}" = set ]; then
  set -- "$@" -ips-eve-socket "$EDGE_IPS_EVE_SOCKET"
fi
if [ -n "${EDGE_BACKBONE_LISTEN:-}" ]; then
  set -- "$@" -backbone-listen "$EDGE_BACKBONE_LISTEN" -backbone-tun "${EDGE_BACKBONE_TUN:-osbb0}"
fi

# Ensure the Suricata EVE socket directory is writable by the unprivileged Edge user (ADR-0046).
if [ -d /run/opensase-ips ] || mkdir -p /run/opensase-ips 2>/dev/null; then
  chown "${EDGE_UID}:${EDGE_GID}" /run/opensase-ips 2>/dev/null || log "warning: cannot chown /run/opensase-ips to $EDGE_UID; the IPS EVE socket needs CAP_CHOWN here"
fi

if [ "$EDGE_UID" = 0 ]; then
  log "EDGE_UID=0: running the edge as root (not recommended)"
  exec "$@"
fi
log "dropping to uid $EDGE_UID gid $EDGE_GID with ambient NET_ADMIN, NET_BIND_SERVICE"
exec setpriv --reuid="$EDGE_UID" --regid="$EDGE_GID" --clear-groups \
  --inh-caps=-all,+net_admin,+net_bind_service \
  --ambient-caps=-all,+net_admin,+net_bind_service \
  -- "$@"
