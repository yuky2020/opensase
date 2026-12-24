#!/bin/sh
set -eu

# Usage: scripts/package-apk.sh <version> <opensased binary> <out dir> <opensase cli binary>
# Runs as root inside an alpine container with alpine-sdk installed.
if [ "$#" -ne 4 ]; then
    echo "Usage: $0 <version> <opensased binary> <out dir> <opensase cli binary>" >&2
    exit 1
fi

VERSION="$1"
OPENSASED_BIN="$2"
OUT_DIR="$3"
OPENSASE_CLI_BIN="$4"

if [ ! -f "$OPENSASED_BIN" ]; then
    echo "Error: opensased binary not found at $OPENSASED_BIN" >&2
    exit 1
fi

if [ ! -f "$OPENSASE_CLI_BIN" ]; then
    echo "Error: opensase cli binary not found at $OPENSASE_CLI_BIN" >&2
    exit 1
fi

ALPINE_DIR="deploy/desktop/alpine"
if [ ! -d "$ALPINE_DIR" ]; then
    ALPINE_DIR="$(dirname "$0")/../deploy/desktop/alpine"
fi
if [ ! -d "$ALPINE_DIR" ]; then
    echo "Error: deploy/desktop/alpine directory not found" >&2
    exit 1
fi
if [ ! -f "$ALPINE_DIR/APKBUILD" ]; then
    echo "Error: APKBUILD not found in $ALPINE_DIR" >&2
    exit 1
fi

abs_dir() {
    (cd "$1" && pwd)
}

abs_file() {
    _af_dir=$(cd "$(dirname "$1")" && pwd)
    case "$_af_dir" in
        /) printf '/%s\n' "$(basename "$1")" ;;
        *) printf '%s/%s\n' "$_af_dir" "$(basename "$1")" ;;
    esac
}

mkdir -p "$OUT_DIR"

ALPINE_DIR=$(abs_dir "$ALPINE_DIR")
OUT_DIR=$(abs_dir "$OUT_DIR")
OPENSASED_BIN=$(abs_file "$OPENSASED_BIN")
OPENSASE_CLI_BIN=$(abs_file "$OPENSASE_CLI_BIN")

BUILD_DIR=$(mktemp -d)
trap 'rm -rf "$BUILD_DIR"' EXIT

cp "$ALPINE_DIR/APKBUILD" "$BUILD_DIR/"
cp "$ALPINE_DIR/opensase.pre-install" "$BUILD_DIR/"
cp "$ALPINE_DIR/opensase.post-upgrade" "$BUILD_DIR/"
mkdir -p "$BUILD_DIR/repo"

# Configure abuild signing key (never print key contents).
if [ -n "${PACKAGER_PRIVKEY:-}" ] && [ -f "$PACKAGER_PRIVKEY" ]; then
    PACKAGER_PRIVKEY=$(abs_file "$PACKAGER_PRIVKEY")
    export PACKAGER_PRIVKEY
    # abuild indexes the repository and refuses packages whose key apk does not trust.
    if [ -f "$PACKAGER_PRIVKEY.pub" ]; then
        cp "$PACKAGER_PRIVKEY.pub" /etc/apk/keys/
    fi
else
    echo "Warning: PACKAGER_PRIVKEY is not set; generating a throwaway signing key." >&2
    echo "Warning: Package must be installed with: apk add --allow-untrusted <file>.apk" >&2
    # Generate the key here: abuild-keygen's output directory differs between Alpine releases.
    PACKAGER_PRIVKEY="$BUILD_DIR/opensase-throwaway.rsa"
    openssl genrsa -out "$PACKAGER_PRIVKEY" 4096 2>/dev/null
    openssl rsa -in "$PACKAGER_PRIVKEY" -pubout -out "$PACKAGER_PRIVKEY.pub" 2>/dev/null
    export PACKAGER_PRIVKEY
    # Trust the throwaway key so abuild can index the repository.
    cp "$PACKAGER_PRIVKEY.pub" /etc/apk/keys/
fi

(
    cd "$BUILD_DIR"
    OPENSASE_VERSION="$VERSION" \
    OPENSASE_DAEMON="$OPENSASED_BIN" \
    OPENSASE_CLI="$OPENSASE_CLI_BIN" \
    OPENSASE_ALPINE_DIR="$ALPINE_DIR" \
    REPODEST="$BUILD_DIR/repo" \
        abuild -F -d -P "$BUILD_DIR/repo"
)

APK_FILES=$(find "$BUILD_DIR/repo" -type f -name '*.apk')
if [ -z "$APK_FILES" ]; then
    echo "Error: no .apk package produced in $BUILD_DIR/repo" >&2
    exit 1
fi

printf '%s\n' "$APK_FILES" | while IFS= read -r apk; do
    cp "$apk" "$OUT_DIR/"
    ls -l "$OUT_DIR/$(basename "$apk")"
done
