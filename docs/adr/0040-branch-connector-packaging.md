# ADR-0040: Branch Connector packaging

Status: Accepted (2026-12-06).

## Context

Branch offices, labs, and small sites need the Linux Client's gateway mode (ADR-0015) to
route LAN subnets through the post-quantum tunnel to an Edge without installing a client on
every device. Running `opensase-client -gateway ...` directly works, but operators deploying
a dedicated branch box or VM had to assemble the full flag set, install firewall tools, and
verify kernel forwarding by hand.

## Decision

- Publish a dedicated release container image `opensase-branch` built from
  `cmd/opensase-client` (`deploy/release/Dockerfile.branch`) with a POSIX shell entrypoint
  (`deploy/release/branch/entrypoint.sh`) that maps `OPENSASE_*` environment variables to
  `opensase-client` flags, validates `ip_forward` before starting, and exposes `/healthz`
  for container health checks.
- Keep `opensase-client -gateway ...` from the Linux packages and standalone binaries as a
  fully supported deployment method; the image is a packaged way to run the same binary, not
  a new Go component.
- Ship an example Compose setup (`deploy/branch/compose.yaml`) and dedicated documentation
  (`docs/components/branch-connector.md`).
- Defer a first-class site object, active/passive HA pair, and per-site portal view to
  future 1.x work.

## Consequences

- One more container image (`opensase-branch`) to build, sign, attest, and document in CI
  and releases.
- Zero runtime divergence: the Branch Connector executes the exact same gateway code path
  as ADR-0015, so existing gateway tests cover it.
