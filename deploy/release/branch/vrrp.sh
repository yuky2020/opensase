#!/bin/sh
# keepalived helper for the OpenSASE Branch Connector HA pair (ADR-0041).
#
#   branch-vrrp.sh check URL         track_script: exit 0 while the tunnel is up (/healthz)
#   branch-vrrp.sh master STATE_DIR  notify_master: claim the site's routes for this connector
#   branch-vrrp.sh notify TYPE NAME STATE [PRIORITY]  notify: log every VRRP state change
#
# keepalived does not keep script output, so messages go to the container log (stdout of
# PID 1, the entrypoint).
set -u

log_out=/proc/1/fd/1
if [ ! -w "$log_out" ]; then
    log_out=/dev/null
fi

log() {
    printf 'opensase-branch: vrrp: %s\n' "$*" >>"$log_out" 2>/dev/null || true
}

cmd="${1:-}"
case "$cmd" in
    check)
        url="${2:?usage: branch-vrrp.sh check URL}"
        exec wget -q -T 2 -O /dev/null "$url"
        ;;
    master)
        state_dir="${2:?usage: branch-vrrp.sh master STATE_DIR}"
        log "became MASTER: claiming the site's routes"
        if /usr/local/bin/opensase-client site-active -state "$state_dir" >>"$log_out" 2>&1; then
            log "site claim accepted"
        else
            log "site claim FAILED: the Edge keeps the routes on the previous active connector until a claim succeeds"
            exit 1
        fi
        ;;
    notify)
        log "instance ${3:-?} is now ${4:-?} (priority ${5:-?})"
        ;;
    *)
        echo "usage: branch-vrrp.sh check URL | master STATE_DIR | notify TYPE NAME STATE [PRIORITY]" >&2
        exit 2
        ;;
esac
