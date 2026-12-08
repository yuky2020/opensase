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

gateway_map="${OPENSASE_MAP:-}"
if [ -n "$gateway_map" ] && [ "$routed" != "true" ]; then
    echo "error: OPENSASE_MAP requires OPENSASE_ROUTED=true" >&2
    exit 2
fi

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
site="${OPENSASE_SITE:-}"
wan="${OPENSASE_WAN:-}"

vrrp_vip="${OPENSASE_VRRP_VIP:-}"
vrrp_iface="${OPENSASE_VRRP_INTERFACE:-}"
vrrp_router_id="${OPENSASE_VRRP_ROUTER_ID:-51}"
vrrp_priority="${OPENSASE_VRRP_PRIORITY:-100}"
vrrp_peer="${OPENSASE_VRRP_PEER:-}"
vrrp_password_file="${OPENSASE_VRRP_PASSWORD_FILE:-}"
vrrp_password=""
health_port=""

is_uint() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    return 0
}

if [ -n "$vrrp_vip" ]; then
    if [ -z "$site" ]; then
        echo "error: OPENSASE_SITE is required when OPENSASE_VRRP_VIP is set" >&2
        exit 2
    fi

    case "$vrrp_vip" in
        */*/*)
            echo "error: OPENSASE_VRRP_VIP must be a CIDR (e.g. 192.168.10.1/24), got '$vrrp_vip'" >&2
            exit 2
            ;;
        */*)
            vip_addr="${vrrp_vip%/*}"
            vip_mask="${vrrp_vip#*/}"
            ;;
        *)
            echo "error: OPENSASE_VRRP_VIP must be a CIDR (e.g. 192.168.10.1/24), got '$vrrp_vip'" >&2
            exit 2
            ;;
    esac
    case "$vip_addr" in
        ''|*[!0-9a-fA-F.:]*)
            echo "error: OPENSASE_VRRP_VIP has an invalid address '$vip_addr'" >&2
            exit 2
            ;;
    esac
    if ! is_uint "$vip_mask"; then
        echo "error: OPENSASE_VRRP_VIP has an invalid prefix length '$vip_mask'" >&2
        exit 2
    fi
    case "$vip_addr" in
        *:*)
            if [ "$vip_mask" -lt 1 ] || [ "$vip_mask" -gt 128 ]; then
                echo "error: OPENSASE_VRRP_VIP IPv6 prefix length must be 1..128 (got '$vip_mask')" >&2
                exit 2
            fi
            ;;
        *)
            if [ "$vip_mask" -lt 1 ] || [ "$vip_mask" -gt 32 ]; then
                echo "error: OPENSASE_VRRP_VIP IPv4 prefix length must be 1..32 (got '$vip_mask')" >&2
                exit 2
            fi
            ;;
    esac

    if [ -z "$vrrp_iface" ]; then
        echo "error: OPENSASE_VRRP_INTERFACE is required when OPENSASE_VRRP_VIP is set" >&2
        exit 2
    fi
    case "$vrrp_iface" in
        *[!A-Za-z0-9._:@-]*)
            echo "error: OPENSASE_VRRP_INTERFACE contains invalid characters (got '$vrrp_iface')" >&2
            exit 2
            ;;
    esac

    if ! is_uint "$vrrp_router_id" || [ "$vrrp_router_id" -lt 1 ] || [ "$vrrp_router_id" -gt 255 ]; then
        echo "error: OPENSASE_VRRP_ROUTER_ID must be an integer between 1 and 255 (got '$vrrp_router_id')" >&2
        exit 2
    fi

    if ! is_uint "$vrrp_priority" || [ "$vrrp_priority" -lt 1 ] || [ "$vrrp_priority" -gt 254 ]; then
        echo "error: OPENSASE_VRRP_PRIORITY must be an integer between 1 and 254 (got '$vrrp_priority')" >&2
        exit 2
    fi

    if [ -n "$vrrp_peer" ]; then
        case "$vrrp_peer" in
            *[!0-9a-fA-F.:]*)
                echo "error: OPENSASE_VRRP_PEER must be an IP address (got '$vrrp_peer')" >&2
                exit 2
                ;;
        esac
    fi

    if [ -n "$vrrp_password_file" ]; then
        if [ ! -f "$vrrp_password_file" ] || [ ! -r "$vrrp_password_file" ]; then
            echo "error: OPENSASE_VRRP_PASSWORD_FILE is not a readable file: $vrrp_password_file" >&2
            exit 2
        fi
        IFS= read -r vrrp_password < "$vrrp_password_file" || true
        if [ -z "$vrrp_password" ]; then
            echo "error: OPENSASE_VRRP_PASSWORD_FILE is empty: $vrrp_password_file" >&2
            exit 2
        fi
        case "$vrrp_password" in
            *[[:space:]]*|*\"*|*\'*|*\{*|*\}*|*\#*|*\;*)
                echo "error: OPENSASE_VRRP_PASSWORD_FILE contains unsupported characters" >&2
                exit 2
                ;;
        esac
    fi

    case "$state_dir" in
        *[[:space:]]*|*\"*|*\'*|*\\*)
            echo "error: OPENSASE_STATE contains unsupported characters for VRRP config" >&2
            exit 2
            ;;
    esac

    case "$health_listen" in
        *:*) health_port="${health_listen##*:}" ;;
        *) health_port="" ;;
    esac
    if ! is_uint "$health_port" || [ "$health_port" -lt 1 ] || [ "$health_port" -gt 65535 ]; then
        echo "error: OPENSASE_HEALTH_LISTEN must include a valid port when VRRP is enabled (got '$health_listen')" >&2
        exit 2
    fi
fi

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

printf 'opensase-branch: control=%s subnets=%s routed=%s name=%s state=%s site=%s vrrp=%s map=%s wan=%s\n' \
    "$control_url" "$subnets" "$routed" "$name" "$state_dir" "${site:-none}" "${vrrp_vip:-off}" "${gateway_map:-none}" "${wan:-none}"

if [ "$routed" = "true" ]; then
    set -- -gateway-routed "$@"
fi
if [ -n "$gateway_map" ]; then
    set -- -gateway-map "$gateway_map" "$@"
fi
if [ -n "$wan" ]; then
    set -- -wan "$wan" "$@"
fi
if [ -n "$ca_file" ]; then
    set -- -ca "$ca_file" "$@"
fi
if [ -n "$site" ]; then
    set -- -site "$site" "$@"
fi
if [ -n "$vrrp_vip" ]; then
    set -- -site-claim "$@"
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

if [ -z "$vrrp_vip" ]; then
    exec /usr/local/bin/opensase-client "$@"
fi

mkdir -p /etc/keepalived
old_umask="$(umask)"
umask 077
{
    cat <<EOF
global_defs {
    script_user root
    enable_script_security
}

vrrp_script chk_opensase {
    script "/usr/local/bin/branch-vrrp.sh check http://127.0.0.1:${health_port}/healthz"
    interval 2
    timeout 2
    fall 2
    rise 2
}

vrrp_instance OPENSASE_BRANCH {
    state BACKUP
    interface ${vrrp_iface}
    virtual_router_id ${vrrp_router_id}
    priority ${vrrp_priority}
    advert_int 1
EOF
    if [ -n "$vrrp_peer" ]; then
        cat <<EOF
    unicast_peer {
        ${vrrp_peer}
    }
EOF
    fi
    if [ -n "$vrrp_password" ]; then
        cat <<EOF
    authentication {
        auth_type PASS
        auth_pass ${vrrp_password}
    }
EOF
    fi
    cat <<EOF
    virtual_ipaddress {
        ${vrrp_vip}
    }
    track_script {
        chk_opensase
    }
    notify_master "/usr/local/bin/branch-vrrp.sh master ${state_dir}"
    notify "/usr/local/bin/branch-vrrp.sh notify"
}
EOF
} > /etc/keepalived/keepalived.conf
umask "$old_umask"

rm -f /run/keepalived.pid /run/vrrp.pid /var/run/keepalived.pid /var/run/vrrp.pid

client_pid=""
keepalived_pid=""
stopping=0
stop_all() {
    stopping=1
    if [ -n "$keepalived_pid" ]; then
        kill -TERM "$keepalived_pid" 2>/dev/null || true
    fi
    if [ -n "$client_pid" ]; then
        kill -TERM "$client_pid" 2>/dev/null || true
    fi
}
trap stop_all INT TERM

/usr/local/bin/opensase-client "$@" &
client_pid=$!

keepalived --vrrp --dont-fork --log-console -f /etc/keepalived/keepalived.conf &
keepalived_pid=$!

status=0
wait "$client_pid" || status=$?
if [ "$stopping" -eq 1 ]; then
    wait "$client_pid" 2>/dev/null || true
    status=0
fi
if [ -n "$keepalived_pid" ]; then
    kill -TERM "$keepalived_pid" 2>/dev/null || true
    wait "$keepalived_pid" 2>/dev/null || true
fi
exit "$status"
