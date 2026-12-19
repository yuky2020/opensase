# ADR-0057: Remote browser isolation

Status: Proposed (2026-12-15). Option D shipped (read-only browsing, #132); option A is built as
the isolation node of [ADR-0059](0059-isolation-node.md) (2026-12-19). No contract change. Research: [browser isolation](../research/browser-isolation.md), issue #110.

## Context

Remote browser isolation loads a web page in a browser on a server ("isolation node") instead of
on the user's device. The device receives only a rendering of that browser. Page code, including
JavaScript and browser exploits, never runs on the endpoint. If a hostile site exploits the
browser, it compromises a disposable server sandbox rather than the user's machine.

In OpenSASE, the target user is a small company running the platform self-hosted
([ADR-0037](0037-performance-targets.md)). The groups that would use isolation are employees
visiting risky or uncategorised sites and contractors on unmanaged devices who need web access
without putting company data or hostile page code on their own machines.

## Use cases

- Opening uncategorised or newly registered domains that do not yet appear in any category list.
- Opening links from email, where phishing and drive-by exploits commonly arrive.
- Giving unmanaged or BYOD devices (such as contractors) access to internal web apps without
  allowing file downloads or local caching.
- Allowing read-only access to risky categories so users can view pages without submitting forms
  or downloading files.
- Letting an admin investigate a suspicious URL without exposing their own workstation.

## Options

### A. Pixel streaming on a separate isolation node

- **How it works.** A separate isolation node runs a full Chromium instance per session inside
  gVisor (`runsc`). It encodes the browser view with VP8 and streams video to the user's browser
  over WebRTC using `pion/webrtc`. The user's browser sends mouse and keyboard events back.
- **Security.** Strongest option. Only video frames and input events cross to the device. A
  browser exploit compromises the per-session sandbox, not the endpoint.
- **Compatibility.** Every site works because a real Chromium browser renders it. The trade-offs
  are video bandwidth, input latency (one network round trip per keystroke), text that cannot be
  selected or searched locally, poor accessibility (screen readers see a video), blurry text at
  low bitrates, and touch and keyboard mapping on mobile devices.
- **Cost.** High per-session compute and bandwidth (see Costs and effort below), plus a new
  internet-facing component with its own scaling and patch cadence.

### B. DOM reconstruction

- **How it works.** The isolation node loads the page, removes scripts and active content, and
  sends a cleaned DOM (or a vector drawing of it) to the user's browser.
- **Security.** Weaker than pixel streaming. The device still parses HTML, CSS, fonts, and images
  from the site, and browser bugs exist in those parsers too.
- **Compatibility.** Hard. Modern web apps depend on scripts. A cleaned DOM breaks them, or the
  isolation layer must proxy every script event, which is a large and fragile system.
- **Cost.** No mature open-source implementation exists. Building and maintaining one would be a
  multi-year project.

### C. Isolated browser on the Edge host

- **How it works.** Same pixel-streaming design as option A, but Chromium and the video encoder
  run on the Edge host instead of a separate node.
- **Security.** Poor boundary. Running untrusted page code on the Edge widens the blast radius of
  a sandbox escape to the component that terminates tenant tunnels and TLS inspection. It also
  forces Chromium's roughly two-week security patch cadence onto every Edge host.
- **Compatibility.** Same as option A.
- **Cost.** Does not fit [ADR-0037](0037-performance-targets.md). ADR-0037 sizes one Edge at
  2 vCPU and 4 GB RAM for 250 devices (1 Gbit/s plain, 300 Mbit/s inspected, under 5 ms p95 added
  latency). At 250 to 500 MB RAM and 0.3 to 1 vCPU per active session, one Edge-sized host could
  serve only about 4 to 8 concurrent isolated sessions, starving normal Edge traffic.

### D. Read-only browsing (no isolation)

- **How it works.** Reuse TLS inspection ([ADR-0018](0018-tls-inspection.md)) and existing web
  rule matching (`WebRule.Methods`, `WebRule.PathPrefixes`) to apply a read-only mode to
  uncategorised or risky categories:
  - Block form submissions and uploads (`POST`, `PUT`, `PATCH` with a body).
  - Block downloads of executable and archive content types (with malware scanning as a second
    layer). This part is new: `WebRule` matches host, path and method only, and the existing
    download controls (`MalwarePolicy.Downloads`, `DLPRule.Downloads`) scan content rather than
    block a file type. It needs a field in `pkg/policy/types.go` (a contract change).
  - Show a block page explaining read-only mode so an admin can allow the domain if needed.
- **Security.** Stops credential phishing and data exfiltration to unknown hosts, and blocks risky
  downloads. It does not stop browser exploits that run on page load. Current browsers with
  automatic updates reduce that risk, and DNS and category filtering already block known malicious
  sites.
- **Compatibility.** Normal local browsing for reading pages: no video latency, and text
  selection, search, and screen readers work as usual. Sites that require `POST` to navigate break
  until an admin allows them.
- **Cost.** Small. No new component, no per-session browser memory or video encoding, and almost
  no extra load on the Edge.

## Open-source building blocks and licences

If pixel streaming is built later, the candidate open-source parts are:

| Part | Candidate | Licence | Note |
|---|---|---|---|
| Browser | Chromium (headless or headed under Xvfb) | BSD-3 | Needed in any pixel-streaming design. |
| Frame capture | Chrome DevTools Protocol `Page.startScreencast` | (Chromium) | JPEG frames: simple, but high bandwidth and no rate control. |
| Video transport | `pion/webrtc` | MIT | Pure Go, fits the code base; needs an encoder. |
| Encoder (VP8/VP9) | `libvpx` | BSD | Software encoder compatible with Apache-2.0. |
| Encoder (H.264) | `x264` (via GStreamer) | GPL-2.0-or-later | GPL: run in a separate process only, never link into Apache-2.0 binaries. |
| Reference system | `m1k1o/neko` | Apache-2.0 | Chromium in a container with WebRTC and multi-user input; useful as a reference. |
| Sandbox | gVisor (`runsc`) | Apache-2.0 | One sandbox per session; Chromium's own sandbox stays on. |
| Sandbox (alt) | Firecracker | Apache-2.0 | MicroVM alternative for one sandbox per session. |

## Fit with policy and the Edge

If option A is adopted later, it would plug into the existing web policy and inspected path:

- **Policy action.** A new `isolate` action on web rules or categories. This would be a future
  contract change in `pkg/policy/types.go` and is not made by this ADR.
- **Triggers.** Web categories ([ADR-0022](0022-web-categories-ut1.md)) such as "uncategorised",
  "newly registered", or "risky", plus explicit domain lists.
- **Redirect on the inspected path.** On the inspected path ([ADR-0018](0018-tls-inspection.md)),
  the Edge answers a matching top-level navigation with a redirect to the isolation node carrying a
  signed, short-lived ticket bound to the device and the target URL. Non-navigation requests to
  the same host are blocked.
- **TLS inspection requirement.** Without TLS inspection the Edge cannot redirect HTTPS traffic.
  Isolation therefore requires TLS inspection for the tenant. A DNS-level redirect to the
  isolation node would break certificate checks without the inspection root.
- **DLP on uploads.** The isolation node sends file uploads through the existing DLP scanner
  ([ADR-0019](0019-dlp-request-bodies.md)) before the remote browser submits them.
- **Malware scan on downloads.** Downloads are off by default. When allowed, they pass the
  malware scan ([ADR-0020](0020-malware-scanning.md)) before reaching the device.
- **Clipboard defaults.** Device-to-browser paste is allowed with DLP on the text;
  browser-to-device copy is off by default.
- **Egress and logging.** The remote browser's traffic leaves through the Edge web path, so web
  rules, DLP on typed text and form posts, and flow logging apply as today.

## Security

An isolation node is an internet-facing component that runs untrusted code on purpose:

- **Per-session sandbox.** Run one gVisor (or Firecracker) sandbox per session, with Chromium's
  own sandbox kept on.
- **Network confinement.** Give the sandbox no access to tenant networks or the Control Plane;
  all egress must go through the Edge web path.
- **Ticket binding.** Bind each redirect ticket to the requesting device and target URL, with a
  short expiry so tickets cannot be replayed or shared.
- **Session teardown.** Destroy the sandbox and discard browser profile state when the session
  ends or times out.
- **Patch cadence.** Chromium ships security releases about every two weeks. The isolation node
  image must be rebuilt and rolled out on that cadence.
- **Threat model.** Before any implementation starts, the isolation node must get its own entry
  in `THREAT_MODEL.md`.

## Costs and effort

Per-session resource estimates for pixel streaming (to be measured before any commitment):

- **Memory:** 250 to 500 MB per Chromium instance with one tab, more for heavy web apps.
- **CPU:** software VP8 encoding of a 1280x720 view at 15 to 30 frames per second uses about 0.3
  to 1 vCPU while the page moves, and close to 0 when the page is static.
- **Bandwidth:** 0.5 to 3 Mbit/s per active session, depending on content and bitrate.

Rough implementation effort by option:

- **Option D (read-only browsing):** small — one ADR, one small contract field (a category-scoped
  read-only switch in `WebPolicy`), and an Edge change; about 1 to 2 weeks of agent work.
- **Option A (pixel streaming on a separate node):** large — a new component, admin portal
  controls, and operational packaging; about 2 to 3 months.
- **Option B (DOM reconstruction):** not feasible with open-source parts (multi-year project).

## Decision

Proposed:

- Do not build remote browser isolation in v1.1.
- Pursue option D (read-only browsing) as a separate issue and ADR, reusing
  [ADR-0018](0018-tls-inspection.md), [ADR-0019](0019-dlp-request-bodies.md),
  [ADR-0020](0020-malware-scanning.md), and [ADR-0022](0022-web-categories-ut1.md).
- Revisit option A (pixel streaming with Chromium in gVisor, WebRTC via `pion/webrtc` and VP8,
  triggered by an `isolate` web action, with the resource estimates above measured first) when
  either:
  - a deployment asks for it with a concrete risk case, or
  - the project gains a separate isolation node component and a maintainer for its Chromium patch
    cadence.

The project owner decides. This ADR stays `Proposed` until that decision is made.

## Consequences

- Users do not get remote rendering against page-load browser exploits in v1.1; they rely on
  browser auto-updates, DNS and category filtering, and (once built) read-only browsing.
- Operators do not have to deploy, scale, or patch a new Chromium-based component, keeping the
  [ADR-0037](0037-performance-targets.md) self-hosted footprint unchanged.
- Read-only browsing delivers most of the anti-phishing and anti-exfiltration value at low cost
  on the existing inspected path.
- The design path for option A stays open without committing to a contract change now.
