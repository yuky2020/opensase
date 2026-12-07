# Research: remote browser isolation (issue #110)

Date: 2026-12-07. Status: recommendation for the lead. No ADR and no contract change until a
decision.

## Question

Should OpenSASE open risky or uncategorised sites in an isolated remote browser, so that page
code never runs on the user's device? If yes, how, and at what cost?

## What isolation means here

The user's browser does not load the site. A browser on a server ("isolation node") loads
it, and the user sees a rendering of that browser. Two families exist.

### Pixel streaming

The isolation node runs a full Chromium. The user receives a video stream of the page and
sends back mouse and keyboard events.

- Security: strongest. Only video frames and input events cross to the device. A browser
  exploit compromises the isolation container, not the device.
- Compatibility: every site works, because a real browser renders it.
- Drawbacks: video bandwidth, input latency (one network round trip per keystroke), text that
  is not selectable or searchable locally, poor accessibility (screen readers see a video),
  blurry text at low bitrates. Mobile devices need touch and keyboard mapping.

### DOM reconstruction

The isolation node loads the page, removes scripts and active content, and sends a cleaned
DOM (or a vector drawing of it) to the user's browser.

- Security: weaker than pixels. The device still parses HTML, CSS, fonts and images from the
  site, and browser bugs exist in those parsers too.
- Compatibility: hard. Modern web apps depend on scripts; a cleaned DOM breaks them, or the
  isolation layer must proxy every script event, which is a large and fragile system.
- Building blocks: no mature open-source implementation exists. It would be a multi-year
  project.

## Open-source building blocks (pixel streaming)

| Part | Candidate | Licence | Note |
|---|---|---|---|
| Browser | Chromium (headless or headed under Xvfb) | BSD-3 | Needed in any design. |
| Frame capture | Chrome DevTools Protocol `Page.startScreencast` | (Chromium) | JPEG frames: simple, but high bandwidth and no rate control. |
| Video transport | `pion/webrtc` | MIT | Pure Go, fits the code base; needs an encoder. |
| Encoder | libvpx (VP8/VP9), x264 (H.264), via GStreamer | BSD / GPL-2.0 / LGPL | x264 is GPL: link it in a separate process only, or use VP8 (BSD). |
| Reference system | `m1k1o/neko` (Chromium in a container, WebRTC, multi-user) | Apache-2.0 | Good reference for the container and input handling. |
| Sandbox | gVisor (`runsc`) or Firecracker | Apache-2.0 | One sandbox per session; Chromium's own sandbox stays on. |

## Resource cost against ADR-0037

ADR-0037 sizes one Edge at 2 vCPU and 4 GB RAM for 250 devices. Estimates for one active
isolated session (to be measured before any commitment):

- Memory: 250 to 500 MB per Chromium instance with one tab, more for heavy web apps.
- CPU: software VP8 encoding of a 1280x720 view at 15 to 30 frames per second uses about 0.3
  to 1 vCPU while the page moves; close to 0 when the page is static.
- Bandwidth: 0.5 to 3 Mbit/s per active session, depending on the content and bitrate.

So one Edge-sized host serves roughly 4 to 8 concurrent isolated sessions. Isolation cannot
run inside the Edge process or on the Edge host at the ADR-0037 size: it needs its own
component ("isolation node") with its own scaling, and in practice it would be used for a
small share of traffic only (uncategorised or risky sites, not all browsing).

## How policy would trigger it

- A new web rule or category action `isolate` (contract change in `pkg/policy/types.go`).
- Triggers: web categories (ADR-0022) such as "uncategorised", "newly registered" or
  "risky", and explicit domain lists.
- Mechanism: on the inspected path (ADR-0018) the Edge answers a matching top-level
  navigation with a redirect to the isolation node, carrying a signed, short-lived ticket
  for the device and the URL. Non-navigation requests to the same host are blocked.
- Without TLS inspection the Edge cannot redirect HTTPS. Isolation would therefore require
  inspection for the tenant, or a DNS-level redirect to the isolation node, which breaks the
  certificate check without inspection's local root.

## How DLP and malware scanning apply

Pixel streaming gives a clean control point, because nothing reaches the device except video:

- Uploads: the isolation node sends file uploads through the existing DLP scanner (ADR-0019)
  before the remote browser submits them.
- Downloads: off by default; when allowed, they pass the malware scan (ADR-0020) before the
  device receives them.
- Clipboard: device-to-browser paste allowed (with DLP on the text), browser-to-device copy
  off by default.
- Typed text and form posts: the remote browser's traffic leaves through the Edge web path,
  so web rules, DLP and logging apply as today.

## Risks

- A new, large, internet-facing component that runs untrusted code on purpose. It needs its
  own threat model, hardening and patch cadence (Chromium security releases about every two
  weeks).
- Licensing care with encoders (x264 is GPL).
- Users dislike the experience for daily work; isolation is only acceptable for rare,
  risky visits.
- Operating cost per session is high for the target user (a small company self-hosting
  OpenSASE).

## Alternative with most of the benefit: read-only browsing

The Edge already decrypts and controls web traffic (ADR-0018) and can match methods and paths
(`WebRule.Methods`, `WebRule.PathPrefixes`). A "read-only" treatment for uncategorised or
risky sites gives much of the protection at almost no cost:

- Block form submissions and uploads (`POST`, `PUT`, `PATCH` with a body) to those sites, which
  stops credential phishing and data exfiltration to unknown hosts.
- Block downloads of executable and archive content types from them (with the malware scan as
  a second layer).
- Show a block page that explains the read-only mode and lets an admin allow the domain.

It does not stop browser exploits that run on page load, which is the threat full isolation
addresses. Current browsers with automatic updates reduce that risk, and DNS and category
filtering already block known malicious sites.

## Recommendation

**No-go for remote browser isolation in v1.1.**

- The cost per session and the new component do not fit the target deployment (ADR-0037).
- DOM reconstruction is not feasible with open-source parts; pixel streaming is feasible but
  is a separate product-sized project.

**Go for "read-only browsing" as a small follow-up:** a web policy option that applies
method and download restrictions to uncategorised (and selected) categories on the inspected
path. It reuses ADR-0018, ADR-0019, ADR-0020 and ADR-0022 and needs one small contract
addition (a category-scoped read-only switch in `WebPolicy`). It should get its own issue and
ADR.

**Revisit full isolation** when one of these holds: a deployment asks for it with a concrete
risk case; or the project gains a separate "isolation node" component and a maintainer for its
Chromium patch cadence. The starting design would then be pixel streaming with Chromium in
gVisor, WebRTC through `pion/webrtc` and VP8, triggered by an `isolate` web action, with the
estimates above measured first.
