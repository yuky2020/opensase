#!/bin/sh
set -eu

control_url="${OPENSASE_CONTROL_URL:-}"
if [ -z "$control_url" ]; then
    echo "error: OPENSASE_CONTROL_URL is required" >&2
    exit 2
fi

subnets="${OPENSASE_SUBNETS:-}"
if [ -z "$subnets" ]; then
    echo "error: OPENSASE_SUBNETS is required (comma-separated CIDRs, e.g. 192.168.10.0/24)" >&2
    exit 2
fi

routed="${OPENSASE_ROUTED:-false}"
case "$routed" in
    true|false) ;;
    *)
        echo "error: OPENSASE_ROUTED must be 'true' or 'false' (got '$routed')" >&2
        exit 2
        ;;
esac

kill_switch="${OPENSASE_KILL_SWITCH:-true}"
case "$kill_switch" in
    true|false) ;;
    *)
        echo "error: OPENSASE_KILL_SWITCH must be 'true' or 'false' (got '$kill_switch')" >&2
        exit 2
        ;;
esac

key_file="${OPENSASE_KEY_FILE-/run/secrets/provisioning_key}"
ca_file="${OPENSASE_CA_FILE:-}"
name="${OPENSASE_NAME:-}"
if [ -z "$name" ]; then
    name="branch-$(hostname)"
fi
state_dir="${OPENSASE_STATE:-/var/lib/opensase-branch}"
health_listen="${OPENSASE_HEALTH_LISTEN:-127.0.0.1:8080}"
status_every="${OPENSASE_STATUS_EVERY:-30s}"

ipv4_fwd=""
if [ -r /proc/sys/net/ipv4/ip_forward ]; then
    read -r ipv4_fwd < /proc/sys/net/ipv4/ip_forward || true
fi
if [ "$ipv4_fwd" != "1" ]; then
    echo "error: IPv4 forwarding is disabled (/proc/sys/net/ipv4/ip_forward is not 1); run the container with --sysctl net.ipv4.ip_forward=1 (or enable net.ipv4.ip_forward=1 on the host when using --network host)" >&2
    exit 2
fi

case "$subnets" in
    *:*)
        ipv6_fwd=""
        if [ -r /proc/sys/net/ipv6/conf/all/forwarding ]; then
            read -r ipv6_fwd < /proc/sys/net/ipv6/conf/all/forwarding || true
        fi
        if [ "$ipv6_fwd" != "1" ]; then
            echo "error: IPv6 forwarding is disabled (/proc/sys/net/ipv6/conf/all/forwarding is not 1) for IPv6 subnet in OPENSASE_SUBNETS; run the container with --sysctl net.ipv6.conf.all.forwarding=1 (or enable net.ipv6.conf.all.forwarding=1 on the host when using --network host)" >&2
            exit 2
        fi
        ;;
esac

printf 'opensase-branch: control=%s subnets=%s routed=%s name=%s state=%s\n' \
    "$control_url" "$subnets" "$routed" "$name" "$state_dir"

if [ "$routed" = "true" ]; then
    set -- -gateway-routed "$@"
fi
if [ -n "$ca_file" ]; then
    set -- -ca "$ca_file" "$@"
fi
if [ -n "$key_file" ] && [ -f "$key_file" ]; then
    set -- -enroll -key-file "$key_file" "$@"
fi

set -- \
    -control "$control_url" \
    -gateway "$subnets" \
    -name "$name" \
    -state "$state_dir" \
    -health-listen "$health_listen" \
    -kill-switch="$kill_switch" \
    -status-every "$status_every" \
    -network ethernet \
    "$@"

exec /usr/local/bin/opensase-client "$@"
