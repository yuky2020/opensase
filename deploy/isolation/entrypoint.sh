#!/bin/sh
# Session container entry point (ADR-0059). The node agent mounts its socket directory at
# /run/opensase; the helper starts Xvfb and Chromium once the agent signals the session.
set -eu
mkdir -p /tmp/.X11-unix /tmp/.config /tmp/.cache /home/chrome/profile
exec /usr/local/bin/isolation-session
