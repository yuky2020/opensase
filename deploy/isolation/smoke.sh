#!/bin/sh
# Builds the isolation session image and runs the end-to-end smoke test:
# a pion viewer talks to the real image (Xvfb, Chromium, VP8, WebRTC) through a
# fake node agent and checks the video, the proxy path, input, the Chromium
# sandbox and the session end. A second test checks which requests the browser sends when
# the user opens a file, which safe copies rely on (ADR-0073).
#
#   deploy/isolation/smoke.sh
#   OPENSASE_SMOKE_FRAME=/tmp/frame.ivf deploy/isolation/smoke.sh   # also save a keyframe
#   OPENSASE_SMOKE_BENCH=1 deploy/isolation/smoke.sh                # also measure (scripts/bench-isolation.sh)
#
# Needs Docker and Go.
set -eu
cd "$(dirname "$0")/../.."
image=${OPENSASE_SESSION_IMAGE:-opensase/isolation-session:dev}
deploy/isolation/build.sh "$image"
OPENSASE_SESSION_IMAGE="$image" go test -count=1 -tags isolationsmoke -run "TestSessionImageSmoke|TestSessionDownloadRequests" -v ./internal/isolation
