# Remote browser isolation with pixel streaming — design

Status: approved by the lead on 2026-12-16. Lead's answers folded in: nodes belong to the deployment; `Clear-Site-Data` on the switch to isolation. Builds on [ADR-0057](../../adr/0057-remote-browser-isolation.md)
option A. A new ADR (next free number) records the decision once approved.

## Intent

Let users open potentially malicious sites without the page code ever running on their device.
A real Chromium runs in a disposable container on a separate **isolation node**. The user's
browser shows only a video of that Chromium and sends mouse and keyboard back. If a site exploits
the browser, it compromises a throwaway container, not the laptop.

Priority (lead, 2026-12-15): sites that may be malicious, chosen by the admin through URL rules
and web categories, `unknown` and `newly-registered` included. Isolation for on-prem apps and
privileged session management (a Guacamole-like gateway) come later; nothing here may make them
harder.

## Goals

- `isolate` becomes a web outcome next to `allow`, `block` and `readonly`, in URL rules and in
  category rules (`web.rules[].action`, `web.categoryRules[].action`).
- A top-level navigation to an isolated site opens the same URL in a remote Chromium; the user sees
  it in their own browser tab, at the same address bar location, with no plug-in or client update.
- The isolation node is an optional component: a deployment without one simply cannot pick
  `isolate` (the Control Plane refuses it).
- The node never accepts inbound connections: it dials out to the Edge (like a Connector). Devices
  talk only to their Edge; the Edge dispatches each session to a node with a free slot and relays
  its media.
- First version: 2 concurrent sessions on one small node; more capacity by adding nodes, no
  redesign.
- Lightweight: a node with 2 sessions runs on 2 vCPU and 4 GB RAM.

## Non-goals (this version)

- File downloads and uploads inside the isolated browser (off; see Later).
- Copy from the remote page to the device (off).
- Audio.
- Isolation of internal apps (on-prem), privileged sessions, recording.
- Mobile-optimized touch input (it works as mouse emulation; no virtual-keyboard tuning).
- Isolation without TLS inspection (impossible: the Edge must answer the HTTPS navigation).

## Anti-goals

- Page code, fonts, images or HTML of the isolated site reaching the device. Only the viewer page
  (ours), video frames and input events may cross.
- A node that can reach tenant networks, the Control Plane or other sessions.
- A classic (non post-quantum) TLS hop: the user's media path stays inside the PQ WireGuard tunnel
  and the Edge–node link uses `pqsession.Harden`.
- An isolation session that bypasses web policy: the remote Chromium's own traffic goes out
  through the Edge web path, so rules, DLP and flow logs apply.

## Constraints

- All TLS through `pqsession.Harden`; stdlib crypto only; Go for the node agent.
- Contract files change only with the lead's approval (listed under Contract changes).
- Chromium ships security fixes about every two weeks: the node image must be rebuilt on that
  cadence (release process, not code).
- Licences: Chromium BSD-3, `pion/webrtc` MIT, `libvpx` BSD. No GPL code linked into our binaries.

## Approaches (decided in conversation, 2026-12-15)

1. **CDP screencast over WebSocket** — headless Chromium, JPEG frames from the DevTools
   protocol. Lightest, but no real video codec, higher bandwidth, choppy video, no audio path.
2. **Chromium + VP8 + WebRTC (`pion/webrtc`)** — headed Chromium on a virtual display, frames
   encoded with VP8, sent over WebRTC. Smooth video, rate control, lower bandwidth; more parts.
3. **Reuse `m1k1o/neko`** — fastest prototype, but heavy per session and not ours to harden.

**The lead picked 2.** Topology (lead): the node dials out to the Edge; the client contacts the
Edge, which dispatches to a free node and relays the media.

## How it works

```
device browser ──(WireGuard PQ tunnel)──▶ Edge ──(pqsession TLS, node dialled out)──▶ isolation node
   viewer page  ◀── HTTPS on inspected path ─┤                                         ├─ session container
   WebRTC media ◀── UDP to Edge tunnel addr ─┤◀──────── framed UDP relay ──────────────┤    Chromium (headed, Xvfb)
                                             │                                         │    encoder (VP8) + pion
   remote Chromium egress ─────────────────────────────── CONNECT via node link ◀──────┘
                    (Edge web path: rules, DLP, logs, attributed to the device)
```

### 1. Policy

- `ActionIsolate` is already reserved in `pkg/policy/types.go`; the Control Plane today refuses it.
  It becomes valid in web rules and category rules once a node is registered (see Validation).
- Precedence is the read-only one extended: a URL rule decides before categories; among
  categories the strictest wins: `block` > `isolate` > `readonly`.
- Like read-only, `isolate` needs `web.inspect` and applies only to traffic that reaches the
  inspected path. A flow that cannot be inspected follows `web.failOpenUninspected` (blocked by
  default), the same setting read-only uses.
- Nameless web flows to public addresses under `isolate` for `unknown` get the uninspected outcome
  (they cannot be redirected).

### 2. The Edge answers a navigation with the viewer

On the inspected path, for a host whose outcome is `isolate`:

- A **top-level navigation** (`GET`, `Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document`, or
  no `Sec-Fetch-*` and `Accept` preferring `text/html`) gets the **viewer page**, served by the Edge
  itself on the same origin. The address bar keeps the site's URL.
- Every other request to that host (subresources, XHR, WebSockets, other methods) is refused with
  403 and no body from the site. Nothing from the real site is fetched for the device.
- The viewer page is a static, versioned bundle compiled into the Edge (HTML + JS, no third-party
  CDN). It carries a **session ticket**: signed by the Edge (Ed25519, key in memory, rotated on
  restart), bound to device ID, tenant, target URL, and expiring after 60 seconds, single use.
- Strict headers on the viewer: `Content-Security-Policy: default-src 'none'; script-src 'self';
  connect-src 'self'; img-src 'self' data:; style-src 'self'`, `Cache-Control: no-store`,
  `Cross-Origin-Opener-Policy: same-origin`, no cookies set. The viewer's own assets are served
  under a reserved path (`/.opensase/isolate/…`) on the same intercepted origin.
- The viewer page also carries `Clear-Site-Data: "cache", "cookies", "storage",
  "executionContexts"` (decided by the lead): when a site becomes isolated, nothing the device had
  cached for it (code, service workers, storage, cookies) can run or be sent again. The user is
  signed out of that site on the device; the help text says so.

### 3. Signalling and dispatch

- The viewer opens a WebSocket to `/.opensase/isolate/ws` on the same origin (intercepted by the
  Edge, inside the tunnel) and presents the ticket. The Edge verifies it (signature, device = the
  flow's device, unused, not expired).
- The Edge picks a node with a free slot (least loaded; nodes report capacity) and asks it over
  the node link to **start a session** for that URL. If none is free: the viewer shows "No
  isolation capacity right now" with a retry button; the flow record says `isolate:no-capacity`.
- WebRTC offer/answer and ICE go over that WebSocket, relayed by the Edge to the node.

### 4. Media path

- The node's pion peer advertises a single ICE candidate: the Edge's **tunnel address** (for
  example `100.64.0.1`) and a UDP port the Edge allocates for this session. No STUN, no TURN, no
  public candidates: the browser reaches it through the WireGuard tunnel.
- The Edge forwards UDP between the device and the node on that port, framed over the node link
  (the framing Connectors already use for UDP, `internal/udpframe`). It accepts packets for the
  port only from the device the session belongs to.
- DTLS-SRTP of WebRTC runs end to end between browser and node, inside the PQ tunnel and the PQ
  node link (two post-quantum layers around a classic one, which carries nothing the outer layers
  don't already protect).

### 5. The isolation node

- **Agent** (`cmd/isolation-node`, Go): enrols with a one-time token, holds a client certificate,
  dials the Edges it is assigned to over `pqsession.Harden` TLS with ALPN `opensase-isolation/1`,
  reports capacity and health, starts and stops session containers, runs one pion peer per session.
- **Session container**, one per session, created from a pre-pulled image and destroyed at the end:
  - Chromium headed on Xvfb (1280×720 default, follows the viewer size within limits), its own
    sandbox on, a fresh profile in `tmpfs`, kiosk mode with one tab, downloads and printing
    disabled by policy, no extensions, no password manager, no autofill.
  - Frame capture from the Xvfb display and VP8 encoding (`libvpx`, real-time mode, 15–30 fps,
    bitrate capped at 3 Mbit/s, adaptive with pion's congestion feedback); input injected with
    XTest.
  - Runtime: rootless container, read-only root filesystem, all capabilities dropped, seccomp
    default profile plus Chromium's needs, memory limit 1 GB, CPU limit 1 core, PID limit. gVisor
    (`runsc`) is used when installed (`-runtime runsc`), recommended but not required.
  - Network: the container has **no network** except a Unix socket to the agent; Chromium uses it
    as its HTTP proxy. The agent tunnels each CONNECT over the node link to the Edge.
- **Egress through the Edge**: the Edge treats a CONNECT from a session as traffic of the device
  that opened it (same tenant policy, flow records with `where: "isolation"`), with one exception:
  `isolate` and `readonly` outcomes act as `allow` (the session *is* the isolation), while `block`
  still blocks. TLS inspection, DLP on request bodies and malware scanning apply to that traffic as
  for the device.
- **Teardown**: session ends on viewer close, 5 minutes without input, 60 minutes total, or the
  device disconnecting; the container and its tmpfs are destroyed and the UDP port freed.

### 6. Capacity

- The agent's `-sessions` flag sets its slot count (default 2). It refuses a session when slots,
  memory or CPU are short.
- Several nodes per deployment: each Edge spreads sessions across the nodes connected to it.
- Measured budget for the first version (to verify in the benchmark task): idle node under
  300 MB; each session at most 1 GB RAM and 1 vCPU while the page moves.

### 7. Admin and user experience

- Admin portal:
  - **Isolation nodes** page: name, status, Edges connected, sessions in use / slots, version,
    Chromium version and age (warns when older than 21 days). Enrol and revoke as for Connectors.
  - "Isolate" in the action menu of URL rules and category rules, disabled with an explanation
    when no node is registered or inspection is off.
- User: the tab shows a thin top bar "Isolated browsing — page shown from a remote browser" with
  the target host. Typing, clicking, scrolling and paste (text only, to the remote page) work.
- Flow records: `isolate:<rule>` with the session start, node, duration; no frame content.

## Decisions made by the designer (for the lead to check)

1. **Clients already in the field.** Devices compile the snapshot themselves, and clients before
   this change reject `isolate` (the whole snapshot would fail). The Control Plane therefore sends
   `isolate` only to clients that report the release adding it; for older clients it writes the
   rule as `block` in their snapshot. Those devices get a block, not isolation, and the admin page
   lists how many devices are on such clients. New clients ignore nothing: they compile `isolate`
   as "handled by the Edge" (no device-side enforcement).
2. **Which Edges a node serves.** A node connects to every Edge it is given in its configuration
   (from the Control Plane, like a Connector's Edge list). No forwarding over the backbone in this
   version: a device whose Edge has no node with a free slot gets the "no capacity" page. The admin
   page warns when an Edge serving tenants with `isolate` rules has no node.
3. **Traffic sources.** Only devices with the OpenSASE client (tunnel address, device ID). Flows
   without a device (Branch Sites, Workload Gateways) get the uninspected outcome for `isolate`
   (`failOpenUninspected`, blocked by default). The TCP 443 fallback is unaffected: the media is UDP
   inside WireGuard, whatever WireGuard runs over.
4. **What the remote Chromium may reach.** The public internet only, through the Edge web path.
   No ZTNA private apps, site networks or tenant zone names (refused at the Edge for session
   traffic). `ask` and step-up decisions become `block` inside a session (no prompt can be shown);
   posture is the device's at session start.
5. **Flow records.** No new fields: the rule is `isolate:<rule id>` in `Decision.RuleID`, the
   session time is Start/End, and the remote Chromium's own flows use a new `Where` value
   `"isolation"` (listed below as a contract change). The node name stays in the Edge logs.

## Who owns a node (decided by the lead)

Isolation nodes belong to the **deployment**, like Edges: the operator enrols and runs them, and
every tenant's sessions share them. Consequences:

- Enrolment, listing and revocation are operator endpoints (the role that manages Edges), not
  tenant-admin endpoints. Node certificates are issued by the deployment CA with a node identity
  (`isolation-node/<name>`), never a tenant identity.
- A session container is never reused, across sessions or tenants; each runs with the tenant ID
  and device ID of the session it serves, and egress is attributed and filtered per that tenant.
- Fairness: with fewer free slots than requests, a tenant may hold at most half the deployment's
  slots while another tenant is waiting (with 2 slots: one each).
- The threat model treats the node as shared infrastructure: a sandbox escape there is a
  cross-tenant risk, which is why gVisor is recommended and the container has no network.
- Tenants see in their admin page whether isolation is available (any node enrolled and up) and
  their own session count, not the node list.
- Tenant-owned nodes (like Connectors) and Private Edge use are later work.

## Contract changes (need the lead's approval)

- `pkg/policy/types.go`: `ActionIsolate` becomes a valid web rule and category rule action (today
  reserved and refused). No new field.
- `pkg/api/types.go`: operator endpoints for isolation node enrolment, listing and revocation
  (like the Edge enrolment endpoints), a tenant-visible isolation status, a node entry in the Edge config (`IsolationNodes` with name, fingerprint, slots),
  and the `FlowRecord.Where` value `"isolation"`.

## Validation

- Control Plane refuses `isolate` when the deployment has no enrolled isolation node, or the
  tenant's `web.inspect` is off; error message names the missing piece.
- Ticket: unsigned, expired, reused, or presented by another device → refused, no session.
- Node link: client certificate pinned to the enrolled node; ALPN must match.

## Security

- New threat-model entry for the isolation node (`THREAT_MODEL.md`) before code: sandbox escape
  from Chromium, node compromise, ticket theft, media injection, egress abuse, resource
  exhaustion.
- Device sees only our viewer bundle, VP8 frames and DTLS; no site bytes.
- Per-session container, no network, tmpfs profile, destroyed at the end; one session never shares
  a container or profile with another, even for the same user.
- Edge relay accepts media only for the session's device and port; a port is freed on teardown.
- Rate limits: one pending session per device, at most 2 concurrent sessions per device.
- Logs never contain tickets, frame data, typed text or URLs' query strings.

## Tests

- Policy: `isolate` validation (no node, no inspection), precedence with block/readonly, nameless
  flows.
- Edge: navigation detection table (navigate, subresource, XHR, POST, WebSocket, missing
  `Sec-Fetch-*`), viewer headers, ticket checks (signature, expiry, reuse, device mismatch), relay
  only for the session's device, no capacity path, teardown frees the port.
- Node agent: slot accounting, container start/stop with a fake runtime, CONNECT tunnelled with
  session attribution, teardown on each timeout.
- Integration (dev stack, new e2e section): an isolated site opens in a headless Chrome on the
  client container, a frame arrives (WebRTC stats show decoded frames), the real site was fetched
  by the node (flow record `where: "isolation"`) and never by the device; a blocked site stays
  blocked inside the session.
- Benchmark: memory and CPU per session on a static page and on a scrolling page; bandwidth.

## Later (out of this version, designed not to be blocked)

- Downloads through malware scanning, uploads through DLP, copy-out with DLP.
- On-prem app isolation: a session whose egress goes to a Connector instead of the internet.
- Privileged sessions (RDP/SSH/VNC in the browser, recording): the same node, viewer, ticket and
  relay, with a different session container.
- Audio (Opus over the same peer).

## Left to the builder

- Exact container runtime integration (Docker API or `podman` CLI), as long as rootless and the
  limits above hold.
- Frame capture method from Xvfb (`XShm`/`ffmpeg`-less Go capture) and encoder binding, as long as
  `libvpx` is used in a separate process or via cgo without GPL parts.
- Viewer UI details (Material-like bar, reconnect, resize handling).
- Port range on the Edge for media relay (default 40000–40999, configurable).
