#!/bin/sh
# Builds the isolation session image and labels it with its Chromium version and the time
# Chromium was installed (org.opensase.chromium.*), which the node reports to the admin portal.
#
#   deploy/isolation/build.sh [-refresh] [image]
#
# -refresh pulls the base images and rebuilds without the cache, for the fortnightly Chromium
# update; without it cached layers are reused (development). Default image:
# opensase/isolation-session:dev. Needs Docker (or podman with OPENSASE_CONTAINER_CLI=podman).
set -eu
cd "$(dirname "$0")/../.."
cli=${OPENSASE_CONTAINER_CLI:-docker}
fresh=""
if [ "${1:-}" = "-refresh" ]; then
  fresh="--pull --no-cache"
  shift
fi
image=${1:-opensase/isolation-session:dev}
# shellcheck disable=SC2086 # $fresh is empty or two flags
"$cli" build $fresh -t "$image" -f deploy/isolation/Dockerfile .
version=$("$cli" run --rm --entrypoint cat "$image" /etc/opensase-chromium-version)
built=$("$cli" run --rm --entrypoint cat "$image" /etc/opensase-chromium-built)
# Only the label layer changes: the second build reuses the first one's layers.
"$cli" build -q --build-arg CHROMIUM_VERSION="$version" --build-arg CHROMIUM_BUILT="$built" \
  -t "$image" -f deploy/isolation/Dockerfile . >/dev/null
echo "$image: Chromium $version, installed $built"
