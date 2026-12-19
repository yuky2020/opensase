#!/bin/sh
# Session container entry point (ADR-0059). The node agent mounts its socket directory at
# /run/opensase; the helper starts Xvfb and Chromium once the agent signals the session.
set -eu
mkdir -p /tmp/.X11-unix /tmp/.config /tmp/.cache /home/chrome/profile /home/chrome/.pki/nssdb
# Egress goes through the Edge's TLS inspection: trust the tenant's inspection root when the
# node provides it (-inspection-roots). Chromium on Linux reads the NSS store in the home.
root=/run/opensase/inspection-root.pem
if [ -f "$root" ]; then
  certutil -d sql:/home/chrome/.pki/nssdb -N --empty-password
  certutil -d sql:/home/chrome/.pki/nssdb -A -n opensase-inspection -t C,, -i "$root"
fi
exec /usr/local/bin/isolation-session
