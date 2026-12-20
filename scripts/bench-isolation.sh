#!/bin/sh
# Measures one isolation session (ADR-0059): container memory (peak) and CPU from its cgroup,
# and the video bitrate a viewer receives, on a static page and while the page scrolls.
# Builds the session image and runs the smoke test in benchmark mode; needs Docker and Go.
# Record the numbers in docs/operations/isolation-nodes.md.
set -eu
cd "$(dirname "$0")/.."
OPENSASE_SMOKE_BENCH=1 deploy/isolation/smoke.sh 2>&1 | grep -E 'bench |--- (PASS|FAIL)|^(ok|FAIL)'
