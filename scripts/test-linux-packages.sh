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

# Per-container smoke test script; FORMAT, INSTALL, UPGRADE and UNINSTALL are injected via -e.
CONTAINER_SCRIPT=$(cat <<'EOF'
set -eux
sh -c "$INSTALL"
test -x /usr/bin/opensased && test -x /usr/bin/opensase
test -f /usr/lib/opensase/package-format
test "$(cat /usr/lib/opensase/package-format)" = "$FORMAT"
test "$(wc -l < /usr/lib/opensase/package-format)" -eq 1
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
    # An upgrade must restart the running daemon. There is no init system here: record the calls.
    if [ "$FORMAT" = "apk" ]; then
        svc_bin=$(command -v rc-service || true)
        if [ -n "$svc_bin" ]; then
            mv "$svc_bin" "$svc_bin.real"
        else
            svc_bin=/sbin/rc-service
        fi
        printf '#!/bin/sh\necho "$*" >>/tmp/rc-service.log\n' >"$svc_bin"
        chmod +x "$svc_bin"
        sh -c "$UPGRADE"
        cat /tmp/rc-service.log
        grep -qE '^--ifstarted opensased restart$' /tmp/rc-service.log
        if [ -e "$svc_bin.real" ]; then
            mv "$svc_bin.real" "$svc_bin"
        else
            rm -f "$svc_bin"
        fi
    else
        mkdir -p /run/systemd/system
        svc_bin=$(command -v systemctl || true)
        if [ -n "$svc_bin" ]; then
            mv "$svc_bin" "$svc_bin.real"
        else
            svc_bin=/usr/local/bin/systemctl
            mkdir -p /usr/local/bin
        fi
        printf '#!/bin/sh\necho "$*" >>/tmp/systemctl.log\n' >"$svc_bin"
        chmod +x "$svc_bin"
        sh -c "$UPGRADE"
        cat /tmp/systemctl.log
        grep -qE '^(try-)?restart opensased|set-property opensased\.service Markers=\+needs-restart' /tmp/systemctl.log
        if [ -e "$svc_bin.real" ]; then
            mv "$svc_bin.real" "$svc_bin"
        else
            rm -f "$svc_bin"
        fi
        rm -r /run/systemd/system
    fi
fi
sh -c "$UNINSTALL"
test ! -e /usr/bin/opensased && test ! -e /usr/bin/opensase && test ! -e /usr/lib/opensase/package-format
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
    _rt_format="$2"
    _rt_glob="$3"
    _rt_install_tpl="$4"
    _rt_uninstall="$5"
    _rt_upgrade_tpl="${6:-}"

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
        -e FORMAT="$_rt_format" \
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

run_test "debian:stable" "deb" "opensase_*_amd64.deb" \
    'apt-get update -qq && apt-get install -y -qq /dist/<file>' \
    'apt-get purge -y -qq opensase' \
    'dpkg -i /dist/<file>'

run_test "ubuntu:24.04" "deb" "opensase_*_amd64.deb" \
    'apt-get update -qq && apt-get install -y -qq /dist/<file>' \
    'apt-get purge -y -qq opensase' \
    'dpkg -i /dist/<file>'

# rpm --reinstall runs %postun with $1=1 for the same version (rpm -U --replacepkgs skips it).
# New Fedora releases refuse unsigned packages with rpm itself; dnf accepts a local file.
run_test "fedora:latest" "rpm" "opensase-*.x86_64.rpm" \
    'dnf install -y -q /dist/<file>' \
    'dnf remove -y -q opensase' \
    'rpm --reinstall --nosignature /dist/<file>'

run_test "rockylinux/rockylinux:9" "rpm" "opensase-*.x86_64.rpm" \
    'dnf install -y -q /dist/<file>' \
    'dnf remove -y -q opensase' \
    'rpm --reinstall /dist/<file>'

run_test "opensuse/tumbleweed" "rpm" "opensase-*.x86_64.rpm" \
    'zypper -n --no-gpg-checks install --allow-unsigned-rpm /dist/<file>' \
    'zypper -n remove opensase' \
    'rpm --reinstall /dist/<file>'

run_test "archlinux:latest" "arch" "opensase-*-x86_64.pkg.tar.zst" \
    'pacman -Sy --noconfirm && pacman -U --noconfirm /dist/<file>' \
    'pacman -R --noconfirm opensase' \
    'pacman -U --noconfirm /dist/<file>'

# apk fix --reinstall needs an indexed local repo to reinstall the same version and run post-upgrade.
run_test "alpine:3" "apk" "opensase-*.apk" \
    'apk add -q --allow-untrusted /dist/<file>' \
    'apk del -q opensase' \
    'arch=$(cat /etc/apk/arch) && mkdir -p "/tmp/repo/$arch" && cp "/dist/<file>" "/tmp/repo/$arch/" && apk index --allow-untrusted -o "/tmp/repo/$arch/APKINDEX.tar.gz" "/tmp/repo/$arch/<file>" && apk fix --reinstall --allow-untrusted --repository /tmp/repo opensase && rm -rf /tmp/repo'

printf '\n%-26s %-36s %s\n' "IMAGE" "PACKAGE" "RESULT"
printf '%-26s %-36s %s\n' "--------------------------" "------------------------------------" "------"
printf '%s\n' "$SUMMARY"

if [ "$FAILED" -ne 0 ]; then
    exit 1
fi
