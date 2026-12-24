# ADR-0059: Pixel-streaming browser isolation

Status: Accepted (2026-12-16). Refines ADR-0057 option A. Design:
`docs/superpowers/specs/2026-12-16-pixel-streaming-isolation-design.md`.

## Context

ADR-0057 deferred isolation from v1.1 and shipped read-only browsing, which still runs page code
on the device. The lead asked for real isolation of potentially malicious sites: the page runs in
a disposable remote Chromium and the user only sees a video of it. The admin chooses which sites,
through URL rules and web categories (`unknown` and `newly-registered` included). Isolation of
on-prem apps and privileged sessions comes later and must not be made harder.

## Decision

- `isolate` is a web outcome in URL rules and category rules, next to `allow`, `block` and
  `readonly`. Precedence: URL rule first; among categories `block` > `isolate` > `readonly`. It
  needs TLS inspection; uninspectable flows follow `failOpenUninspected` (blocked by default).
  The Control Plane refuses `isolate` while no isolation node is enrolled, and rewrites it to
  `block` in snapshots of clients older than 1.1.0.
- **Isolation node**, optional, owned by the deployment (enrolled by the super-admin, shared by
  tenants, certificate `spiffe://opensase/isolation-node/<id>` from the root CA). It dials out
  to its Edges over `pqsession` TLS (ALPN `opensase-isolation/1` on the Connector listener) and
  never accepts inbound connections. `-sessions` defaults to 2; more capacity means more nodes.
- **Session**: one rootless, network-less container per session (Chromium headed on Xvfb, its
  sandbox on, read-only root, no capabilities, 1 GB and 1 CPU, gVisor when installed), destroyed
  after viewer close, 5 minutes without input, 60 minutes, or device disconnect. A helper in the
  container captures the display, encodes VP8 (libvpx) and runs the WebRTC peer (pion, ICE-lite);
  input arrives on a DataChannel and is injected with XTest.
- **Edge**: for a top-level navigation to an isolated host on the inspected path, it answers with
  its own viewer page (strict CSP, `Clear-Site-Data`, a 60 s single-use Ed25519 ticket bound to
  the device); every other request to that host gets 403. The viewer POSTs its offer with the
  ticket; the Edge starts the session on the least-loaded node and relays the media UDP between
  the device's tunnel address and the node (port range 40000–40999). The remote Chromium's egress
  comes back as CONNECTs and goes through the Edge web path as the device's traffic (`isolate`
  and `readonly` act as allow there, `block` still blocks; private addresses, tenant zones and
  ZTNA apps refused); flow records use `where: "isolation"`.
- The user's media stays inside the PQ WireGuard tunnel and the PQ node link; WebRTC's classic
  DTLS runs inside both and protects nothing they do not already protect.

## Alternatives

- CDP screencast (JPEG over WebSocket): lighter, but no real codec, more bandwidth, choppy video.
- Reusing `m1k1o/neko`: fastest prototype, but heavy per session and not ours to harden.
- WebSocket signalling and the WebRTC peer in the node agent (as first designed): replaced by one
  POST with non-trickle ICE (no extra dependency) and the peer inside the sandboxed container.

## Consequences

- Isolation needs TLS inspection, an operator-run node and a Chromium image rebuilt about every
  two weeks; the admin portal warns when the image is older than 21 days.
- Downloads, uploads, copy-out and audio are off in this version. Downloads as a safe copy:
  [ADR-0073](0073-safe-copy-of-isolated-downloads.md).
- Threat model: T26–T31.
