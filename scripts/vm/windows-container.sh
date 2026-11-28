#!/bin/sh
set -eu

# OpenSASE VM test environment - Windows 11 in a container
# Runs Windows 11 Enterprise evaluation with QEMU/KVM inside the dockurr/windows container.
# The container downloads the evaluation ISO from Microsoft and installs Windows unattended
# (20-30 minutes on first start). Needs /dev/kvm. About 7 GB download, disk grows up to 64 GB.
#
# Usage: scripts/vm/windows-container.sh [--yes]
#   Without --yes it only prints what it would download.
# Environment: WIN_DIR (default VM_DIR/windows) holds storage/ (the disk) and shared/ (the
# folder Windows sees as \\host.lan\Data).
#
# Access (localhost only): http://127.0.0.1:8006 (browser console), RDP 127.0.0.1:3389,
# user Docker, password admin (the image's defaults; the ports are bound to 127.0.0.1).
# From Windows, the host is 172.17.0.1: start the quick start with
# OPENSASE_PUBLIC_HOST=172.17.0.1.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "${SCRIPT_DIR}/common.sh"

# Pinned by digest (dockurr/windows v6.06).
IMAGE="dockurr/windows@sha256:16fd7c39a3e48bb946d29c59dc6015942e5b900a1fa5d7e5552053bfc48ee2ea"
NAME="opensase-win"
WIN_DIR="${WIN_DIR:-${VM_DIR}/windows}"

if docker ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
    if [ "$(docker inspect -f '{{.State.Running}}' "$NAME")" = true ]; then
        echo "Container ${NAME} is already running: http://127.0.0.1:8006"
    else
        docker start "$NAME" >/dev/null
        echo "Container ${NAME} started: http://127.0.0.1:8006"
    fi
    exit 0
fi

if [ "${1:-}" != "--yes" ]; then
    echo "This downloads the ${IMAGE%@*} image (about 1 GB) and, on first start, the"
    echo "Windows 11 Enterprise evaluation ISO from Microsoft (about 6 GB)."
    echo "Disk and shared folder: ${WIN_DIR}"
    echo "Run again with --yes to proceed."
    exit 0
fi

if [ ! -w /dev/kvm ]; then
    echo "Error: /dev/kvm is not available or not writable." >&2
    exit 1
fi

mkdir -p "${WIN_DIR}/storage" "${WIN_DIR}/shared"
docker run -d --name "$NAME" \
    --device /dev/kvm --device /dev/net/tun --cap-add NET_ADMIN \
    -e VERSION=11e -e RAM_SIZE=6G -e CPU_CORES=4 -e DISK_SIZE=64G \
    -p 127.0.0.1:8006:8006 -p 127.0.0.1:3389:3389/tcp -p 127.0.0.1:3389:3389/udp \
    -v "${WIN_DIR}/storage:/storage" -v "${WIN_DIR}/shared:/data" \
    --stop-timeout 120 "$IMAGE" >/dev/null
echo "Container ${NAME} started. Follow the install at http://127.0.0.1:8006"
echo "Put the MSI, control.env and provisioning.key in ${WIN_DIR}/shared (\\\\host.lan\\Data in Windows)."
echo "Stop with: docker stop -t 120 ${NAME}"
