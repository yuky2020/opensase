# ADR-0059: Isolation node for remote browser isolation

Status: Proposed (2026-12-19), implemented on branch `integration/2026-12-19` for the owner's
review. Builds option A of [ADR-0057](0057-remote-browser-isolation.md). No contract change; one
contract change requested (an `isolate` outcome, see Follow-ups).

## Context

[ADR-0057](0057-remote-browser-isolation.md) chose read-only browsing (option D) for v1.1 and
kept pixel streaming on a separate node (option A) for later, to be revisited when a deployment
asks for it and once its costs are measured. The owner asked to go ahead with isolation. This ADR
records the first slice: what was built, what it costs, and what it does not do yet.

Read-only browsing keeps data from leaving the device but still runs the page's code on the
device. Isolation runs the page somewhere else.

## Decision

### A separate component: the isolation node

`cmd/isolation` (`internal/isolation/node`) runs one Chromium per session and shows it in the
user's own browser:

- **Streaming.** Chrome DevTools Protocol screencast: JPEG frames over a WebSocket to a small
  viewer page (`web/viewer.html`, `viewer.js`, no third-party code). Pointer, wheel, key,
  navigation (back, forward, reload, address) and viewport size messages go back. WebRTC and VP8
  are not used yet: the screencast needs no encoder and no new dependency, and is good enough to
  measure the design. Frame quality is a flag.
- **One browser per session, thrown away at the end.** A session ends when the user ends it,
  after 5 minutes without a viewer, after 30 minutes in any case, or when the node stops. Its
  profile is deleted with it.
- **Launchers.**
  - `docker` (production): one container per session, from an image with DevTools on port 9222
    (`chromedp/headless-shell` works), no capabilities, read-only root, `/tmp` as tmpfs, memory,
    CPU and PID limits, DevTools published on the node's loopback only, optional runtime
    (`-runtime runsc` for gVisor, recommended), a Docker network chosen by the operator.
  - `local` (development and pilots): Chromium processes on the node itself.
    `deploy/dev/Dockerfile.isolation` packages the node this way.
- **Inside the isolated browser.** Downloads are denied. A file chooser is intercepted and never
  answered, so no local file reaches a page. There is no clipboard or file message in the viewer
  protocol, and the viewer keeps copy, cut, paste and drop local. Pop-ups and `target=_blank`
  open in the streamed tab. Every request is paused through the CDP Fetch domain:
  - **Site lock.** Top-level navigations must stay on the ticket's site (the host, its
    subdomains, and the parent of a `www.` host). Sub-resources from other hosts load.
  - **Read-only.** A read-only ticket fails every request with a body or a method other than GET,
    HEAD and OPTIONS, and blocks WebSockets. WebRTC is limited to proxied connections.

### Tickets

A session starts from a ticket (`internal/isolation`): Ed25519-signed JSON with tenant, device,
URL, read-only flag, issue and expiry times (at most two minutes apart), a 128-bit nonce and the
key ID. The node trusts a list of public keys (one per Edge). Each ticket opens at most one
session: the node remembers used nonces until expiry, and refuses new tickets when that cache is
full rather than forgetting. URLs must be `http` or `https` with a host and no user information.

`/open?t=<ticket>` creates the session, sets a 256-bit viewer secret in an HttpOnly, Secure,
path-scoped cookie and redirects to the viewer. One viewer at a time per session. The WebSocket
accepts same-origin upgrades only. Every response carries a strict Content-Security-Policy
(`script-src 'self'`, no framing).

### How users reach it: the read-only page

The Edge offers isolation where read-only browsing already stops something. With
`-isolation-url` and `-isolation-ticket-key`, the page that tells a user a site is read-only links
to `/.well-known/opensase-isolate` on the same host. The Edge answers that path itself, on the
inspected connection:

- only for a user-activated top-level navigation (`Sec-Fetch-Mode: navigate`,
  `Sec-Fetch-Dest: document`, `Sec-Fetch-User: ?1`; page scripts cannot set these), so a hostile
  page cannot mint tickets for itself;
- only for a URL on that host, and only when the Edge's policy makes that URL read-only for the
  device: isolation is a safer way to read a site, not a way around a block;
- at most six tickets a minute per device;
- with a redirect to the node and a one-minute, read-only ticket for the device.

The flow is recorded as `isolate:ticket` (allow) or `isolate:refused` (block).

An operator can also mint a ticket by hand (`isolation ticket -key ... -url ...`), for example to
look at a suspicious link from an admin workstation.

## Measurements

Local launcher, Google Chrome 159, 24-core host, 1280x720, en.wikipedia.org main page
(`TestMeasureSessions`):

| | Measured | ADR-0057 estimate |
|---|---|---|
| Memory (PSS) per session | about 230 MiB per extra session, 290 MiB average including the first | 250 to 500 MB |
| Frame rate while scrolling | about 11 frames/s | 15 to 30 |
| Bandwidth while scrolling | 7 Mbit/s at JPEG quality 40, 9 at 60, 10 at 70 | 0.5 to 3 (VP8) |
| Bandwidth on a still page | close to 0 (frames are sent only when the page changes) | close to 0 |
| CPU while scrolling | about 0.15 core | 0.3 to 1 |

JPEG screencast bandwidth is three to ten times the VP8 estimate: fine on a LAN or for a few
sessions, too much for many users on a slow line. That is the main reason for a WebRTC follow-up.

Sizing: memory decides. A node with 8 GB serves about 25 concurrent sessions; set
`-max-sessions` from it and the docker launcher's `-memory` (768 MB per session by default).

## Security

The node runs hostile code on purpose; THREAT_MODEL.md has its entry point and threats T26 to
T28. In short:

- Run it on its own host, with the docker launcher and gVisor. The local launcher puts every
  session in one container and is for development.
- Give the session containers a Docker network with inter-container traffic off
  (`enable_icc=false`; the node refuses to start otherwise): the `headless-shell` image runs
  Chromium without its own sandbox, so code that escapes a page in one container could
  otherwise drive another session's browser through its DevTools port. The network must reach
  the internet only, never tenant networks, the Control Plane or the Edge's management ports, and set `-proxy` when a filtering
  egress proxy exists. The Edge does not yet filter the node's traffic (Follow-ups).
- Rebuild the Chromium image at least every two weeks.
- The node holds no tenant secret: ticket public keys and its own TLS key. The ticket private key
  lives on the Edge (`0600`, refused otherwise).

## Consequences

- Users on read-only sites get a one-click way to use the site with the page's code kept off
  their device, still read-only.
- Operators get a new, optional component with its own host, image cadence and sizing. Nothing
  changes for deployments that do not set `-isolation-url`.
- Typed text still reaches the isolated site in a read-only session only through GET URLs; form
  posts, uploads and beacons are refused. Phishing pages that read keystrokes over GET can still
  see what the user types: isolation protects the device, not the user's typing.

## Follow-ups

- CONTRACT-CHANGE-REQUEST: an `isolate` outcome for web rules and categories in
  `pkg/policy/types.go`, so the Edge redirects top-level navigations to the node directly
  (ADR-0057 "Fit with policy"), and a per-tenant switch for read-write isolated sessions with DLP.
- Egress through the Edge web path, so web rules, categories, DLP and flow logs apply to what the
  isolated browser fetches.
- WebRTC with VP8 (`pion/webrtc`, `libvpx`) to cut bandwidth; text clipboard from device to
  browser with DLP.
- Admin portal settings (node URL, enable per tenant) and a node health view.
- Orphan container clean-up when a node restarts.
