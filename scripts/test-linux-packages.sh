#!/bin/sh
set -eu

# Usage: scripts/test-linux-packages.sh <dist dir>
if [ "$#" -ne 1 ]; then
    echo "Usage: $0 <dist dir>" >&2
    exit 1
fi

DIST_DIR="$1"
if [ ! -d "$DIST_DIR" ]; then
    echo "Error: dist directory not found at $DIST_DIR" >&2
    exit 1
fi

DIST_DIR=$(cd "$DIST_DIR" && pwd)

# Per-container smoke test script; INSTALL, UPGRADE and UNINSTALL are injected via -e.
CONTAINER_SCRIPT=$(cat <<'EOF'
set -eux
sh -c "$INSTALL"
test -x /usr/bin/opensased && test -x /usr/bin/opensase
getent group opensase
opensase version
mkdir -p /run/opensase /var/lib/opensase
/usr/bin/opensased -connect-on-start=false >/tmp/d.log 2>&1 &
daemon_pid=$!
i=0
while ! test -S /run/opensase/opensased.sock; do
    if [ "$i" -ge 10 ]; then
        cat /tmp/d.log
        exit 1
    fi
    i=$((i + 1))
    sleep 1
done
opensase status
kill "$daemon_pid"
wait "$daemon_pid" || true
if [ -n "$UPGRADE" ]; then
    # An upgrade must restart the running daemon. There is no systemd here: record the calls.
    mkdir -p /run/systemd/system /usr/local/bin
    printf '#!/bin/sh\necho "$*" >>/tmp/systemctl.log\n' >/usr/local/bin/systemctl
    chmod +x /usr/local/bin/systemctl
    sh -c "$UPGRADE"
    cat /tmp/systemctl.log
    grep -qE '^(try-)?restart opensased' /tmp/systemctl.log
    rm -r /usr/local/bin/systemctl /run/systemd/system
fi
sh -c "$UNINSTALL"
test ! -e /usr/bin/opensased && test ! -e /usr/bin/opensase
EOF
)

SUMMARY=""
FAILED=0

find_pkg() {
    _fp_pattern="$1"
    _fp_match=""
    for _fp_f in "$DIST_DIR"/$_fp_pattern; do
        if [ -f "$_fp_f" ]; then
            _fp_match=$(basename "$_fp_f")
        fi
    done
    printf '%s\n' "$_fp_match"
}

record_result() {
    _rr_image="$1"
    _rr_pkg="$2"
    _rr_status="$3"
    _rr_line=$(printf '%-26s %-36s %s' "$_rr_image" "$_rr_pkg" "$_rr_status")
    if [ -z "$SUMMARY" ]; then
        SUMMARY="$_rr_line"
    else
        SUMMARY="$SUMMARY
$_rr_line"
    fi
}

run_test() {
    _rt_image="$1"
    _rt_glob="$2"
    _rt_install_tpl="$3"
    _rt_uninstall="$4"
    _rt_upgrade_tpl="${5:-}"

    _rt_pkg=$(find_pkg "$_rt_glob")
    if [ -z "$_rt_pkg" ]; then
        printf 'SKIP %s (no package matching %s)\n' "$_rt_image" "$_rt_glob"
        record_result "$_rt_image" "-" "SKIP"
        return 0
    fi

    _rt_install=$(printf '%s' "$_rt_install_tpl" | sed "s|<file>|$_rt_pkg|g")
    _rt_upgrade=$(printf '%s' "$_rt_upgrade_tpl" | sed "s|<file>|$_rt_pkg|g")
    printf '=== Testing %s (%s) ===\n' "$_rt_image" "$_rt_pkg"
    if docker run --rm \
        --cap-add NET_ADMIN \
        --device /dev/net/tun \
        -v "$DIST_DIR:/dist:ro" \
        -e DEBIAN_FRONTEND=noninteractive \
        -e INSTALL="$_rt_install" \
        -e UPGRADE="$_rt_upgrade" \
        -e UNINSTALL="$_rt_uninstall" \
        "$_rt_image" sh -c "$CONTAINER_SCRIPT"; then
        printf 'PASS %s (%s)\n' "$_rt_image" "$_rt_pkg"
        record_result "$_rt_image" "$_rt_pkg" "PASS"
    else
        printf 'FAIL %s (%s)\n' "$_rt_image" "$_rt_pkg" >&2
        record_result "$_rt_image" "$_rt_pkg" "FAIL"
        FAILED=1
    fi
}

run_test "debian:stable" "opensase_*_amd64.deb" \
    'apt-get update -qq && apt-get install -y -qq /dist/<file>' \
    'apt-get purge -y -qq opensase' \
    'dpkg -i /dist/<file>'

run_test "ubuntu:24.04" "opensase_*_amd64.deb" \
    'apt-get update -qq && apt-get install -y -qq /dist/<file>' \
    'apt-get purge -y -qq opensase' \
    'dpkg -i /dist/<file>'

run_test "fedora:latest" "opensase-*.x86_64.rpm" \
    'dnf install -y -q /dist/<file>' \
    'dnf remove -y -q opensase'

run_test "rockylinux/rockylinux:9" "opensase-*.x86_64.rpm" \
    'dnf install -y -q /dist/<file>' \
    'dnf remove -y -q opensase'

run_test "opensuse/tumbleweed" "opensase-*.x86_64.rpm" \
    'zypper -n --no-gpg-checks install --allow-unsigned-rpm /dist/<file>' \
    'zypper -n remove opensase'

run_test "archlinux:latest" "opensase-*-x86_64.pkg.tar.zst" \
    'pacman -Sy --noconfirm && pacman -U --noconfirm /dist/<file>' \
    'pacman -R --noconfirm opensase'

run_test "alpine:3" "opensase-*.apk" \
    'apk add -q --allow-untrusted /dist/<file>' \
    'apk del -q opensase'

printf '\n%-26s %-36s %s\n' "IMAGE" "PACKAGE" "RESULT"
printf '%-26s %-36s %s\n' "--------------------------" "------------------------------------" "------"
printf '%s\n' "$SUMMARY"

if [ "$FAILED" -ne 0 ]; then
    exit 1
fi
