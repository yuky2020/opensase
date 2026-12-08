# ADR-0046: Intrusion prevention on the Edge

Status: Accepted (2026-12-07). Tracks issue #105. Contract changes approved by the lead
(`pkg/policy/types.go`, `pkg/api/types.go`).

## Context

The Edge filters traffic by address, port, domain, and web category, and inspects web content
for DLP and malware (ADR-0018, ADR-0019, ADR-0020, ADR-0022). It does not detect exploits or
command-and-control patterns in other forwarded tunnel traffic.

## Decision

- **Separate Suricata containers.** Suricata runs as a separate container next to the Edge in
  the same host network namespace (Docker Compose service and Helm sidecar). It is not linked
  into the Edge binary.
- **Per-tenant mode.** Each tenant configures IPS in `TenantPolicy.IPS` with `Mode` set to
  `off` (default), `detect`, or `prevent`.
- **Contract changes (need the lead's approval):**
  - `pkg/policy/types.go`: add `TenantPolicy.IPS` (`Mode`: `off` | `detect` | `prevent`),
    carry it on `Snapshot` so the Edge reads each tenant's mode from the signed Policy
    Snapshot, and add `"ips"` to the documented `Decision.Layer` values.
  - `pkg/api/types.go`: add `FlowRecord.Alert` carrying the signature text and severity.
- **Packet steering.** The Edge marks forwarded tunnel packets per tenant using the same
  per-tenant packet mark introduced by ADR-0045 and steers them with nftables:
  - Tenants in `prevent` mode go to `NFQUEUE` (Suricata IPS mode, one verdict per packet,
    `queue-bypass` enabled).
  - Tenants in `detect` mode are copied to an `NFLOG` group (Suricata IDS instance, no
    verdicts). *Amended 2026-12-08, see below: detect uses a second NFQUEUE.*
  - Two Suricata instances run side by side, and each starts only when at least one tenant on
    the Edge uses that mode.
- **Rules.** The IPS container loads ET Open rules and updates them daily with
  `suricata-update`. Operators can mount local rule files. Per-tenant rule suppression is not
  part of this ADR.
- **Failure handling.** If Suricata is down, `queue-bypass` lets traffic pass (fail open). The
  Edge reports the outage by setting the metric `opensase_edge_ips_up` to `0` and surfacing a
  status line in the portal. Starting the Edge with `-ips-fail-closed` drops queued packets
  instead.
- **Alerts.** The Edge reads Suricata's EVE JSON from a Unix socket output, maps each alert to
  its device by tunnel address (`reg.byTunnelIP` in `internal/edge/edge.go`), and emits a
  `FlowRecord` with:
  - `Decision.Layer`: `"ips"`;
  - `Decision.RuleID`: `"ips:<sid>"`;
  - `Decision.Action`: `policy.ActionBlock` (`block`) in `prevent` mode, or
    `policy.ActionAllow` (`allow`) with `Decision.Log` set to `true` in `detect` mode;
  - `FlowRecord.Alert`: signature text and severity.
  Because alerts are stored as flow records, they reach SIEM and webhook log export
  (ADR-0042) automatically.
- **Scope.** IPS inspects forwarded tunnel traffic only. It does not inspect ZTNA brokered
  streams (ADR-0013) or the decrypted web inspection path (ADR-0018).
- **Performance.** The ADR-0037 throughput and latency targets continue to apply with IPS off.
  With IPS on, measured throughput per core is documented rather than held as a fixed target.

## Consequences

- The Edge gains signature-based exploit and command-and-control detection on non-web traffic
  without adding C or Rust libraries to the Edge Go binary.
- Running Suricata sidecars increases CPU and memory usage on the Edge host whenever a tenant
  enables `detect` or `prevent`.
- Fail-open default (`queue-bypass`) keeps a Suricata crash from interrupting tenant traffic;
  deployments that require strict enforcement opt in with `-ips-fail-closed`.
- Alerts reuse the existing flow pipeline, storage, and log export (ADR-0042) with no separate
  alert store.

## Amendment (2026-12-08): detect mode on NFQUEUE

A live test with `jasonish/suricata:8.0.8` found that the image is built without NFLOG
support (`suricata --build-info`: `NFLOG support: no`), and reading NFLOG through libpcap
fails (`datalink type 239 not yet supported`). Detect mode therefore uses a second NFQUEUE
(`-ips-detect-queue`, default `1`) that always has `--queue-bypass`, read by a Suricata
instance with only alert rules (no `drop.conf`) and `exception-policy=ignore`. It never drops
packets and traffic passes when it is down. The cost is that detect traffic now waits for a
verdict instead of being copied, which adds a small latency. The same test moved the EVE
socket to `/run/opensase-ips/eve.sock`, because the image declares `/var/run/suricata` (the
same directory as `/run/suricata`) as a volume, which hides a volume shared with the Edge.

## Amendment (2026-12-08): detect by default

An empty `ips.mode` (`""` or field omitted) now compiles to `detect` instead of `off`; only an
explicit `"off"` disables IPS. This gives every tenant alert visibility at no blocking risk,
because `detect` is alert-only and fail-open (`--queue-bypass`). Inline blocking (`prevent`)
still requires an explicit admin choice. As a consequence, on Edges with IPS enabled (the
default `-ips-eve-socket`), all forwarded traffic of tenants without an explicit mode goes
through the detect NFQUEUE, and without a Suricata IDS sidecar the kernel bypasses the queue.

## Not decided here

- Inspecting decrypted web traffic through Suricata.
- Per-tenant rule sets and per-tenant rule suppression.
- Commercial rule feeds.
