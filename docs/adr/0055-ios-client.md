# ADR-0055: iOS client

Status: Proposed (2026-12-07), deferred by the owner (2026-12-08). Refs issue #30. Builds on ADR-0002 (PQ tunnel), ADR-0012
(Android client first), ADR-0034 (device mesh) and ADR-0035 (device posture). No code yet.

## Context

The Android app (ADR-0012), the Linux client and the Windows client (ADR-0032) share one Go
core (`mobile.Engine`) and one Flutter app (`clients/mobile`). Issue #30 asks for an iOS
client with the same feature set: the PQ WireGuard session, on-device policy from the signed
snapshot, and enrolment by QR code or deep link.

iOS differs from Android in ways that change the design:

- A VPN runs as a **Network Extension** (`NEPacketTunnelProvider`) in its own process, not in
  the app process. The app and the extension share data only through an App Group container,
  the keychain (with a shared access group) and provider messages.
- The extension has a **hard memory limit** (about 50 MB on current iOS). Going above it
  kills the tunnel without warning.
- iOS does **not tell a packet tunnel which app sent a packet**. There is no equivalent of
  `ConnectivityManager.getConnectionOwnerUid`.
- Building, signing and running need **Xcode on macOS** and an **Apple Developer Program**
  membership. Packet tunnels do not run in the iOS Simulator.

## Decision (proposed)

### 1. Architecture

```
Flutter app (Dart UI, same code)          Packet tunnel extension (Swift, thin)
  MethodChannel eu.opensase/engine  ──▶   NETunnelProviderManager / provider messages
  Swift plugin: enrol, status, rules      NEPacketTunnelProvider
                                            └─ OpenSASECore.xcframework (gomobile)
                                                 mobile.Engine: PQ session, wireguard-go,
                                                 FilteringTUN, DNS filter, snapshot, flow log
        └──────── App Group container: state dir (certs, cached snapshot) ────────┘
                  Keychain (shared access group): device private key
```

- **Go core via gomobile**: `gomobile bind -target=ios,iossimulator` produces an xcframework
  from `./mobile`, like the Android `.aar`. The core stays the only place for crypto, packet
  parsing and policy evaluation. Swift code only bridges.
- **The engine runs in the extension.** `startTunnel` calls `TunnelConfig()` (session setup),
  applies `NEPacketTunnelNetworkSettings` (addresses, DNS, `includedRoutes` = default IPv4 and
  IPv6 routes, MTU), then `Start(fd, networkType)`. The fd is the extension's `utun` socket,
  found the same way the reference WireGuard iOS app does (scan fds for a `utun` control
  socket). On Darwin, wireguard-go opens it with `tun.CreateTUNFromFile`.
- **The app does not run an engine.** Enrolment, status, rules and flows go to the extension
  through `sendProviderMessage` when it runs, and to the shared state dir when it does not.
  Enrolment runs in the app (it needs the network before the tunnel exists) and writes to the
  shared container; the extension reads it on start.
- **Own traffic does not loop**: traffic of the extension process is not routed into its own
  tunnel, so `Platform.Protect` is a no-op that returns `true`.
- **Memory**: the extension sets `debug.SetMemoryLimit` (about 35 MB) through a small Go helper,
  caps the flow ring buffer and the DNS cache, and loads blocklists in the compact form only.
  A CI test measures the core's heap under the iOS limits on Linux (see Testing).

### 2. Platform differences and how the core handles them

| Android feature | iOS | Plan |
|---|---|---|
| Per-app rules (`ConnectionOwnerUID`, package names) | No owning app for packets | `ConnectionOwnerUID` returns -1; per-app rules do not apply on iOS. The UI hides the Apps screen and the policy editor marks per-app rules as "Android and desktop only". Later: per-app VPN with MDM (`NEAppRule`) for managed devices. |
| Network type wifi / cellular / roaming | `NWPathMonitor` gives wifi, cellular, wired | Same strings; "roaming" is not reported (no public API). |
| Always-on VPN, lockdown | On-demand rules for all devices; always-on only for supervised (MDM) devices; `includeAllNetworks` for fail-closed | On-demand "connect on any network" by default. `includeAllNetworks` and `enforceRoutes` as a tenant option, with known side effects (AirDrop, local network) documented. |
| Boot start, quick tile | On-demand rules; Control Center has no VPN tile API before iOS 18 controls | On-demand covers start at boot. A Control widget (iOS 18+) is optional. |
| Posture (ADR-0035) | `os=ios`, OS version, screen lock via `LAContext.canEvaluatePolicy(.deviceOwnerAuthentication)`; disk encryption is always on when a passcode is set; "managed" from MDM managed app configuration | No API change needed: the `Posture` type already lists `ios`. |
| Mesh LAN candidates (ADR-0034) | `getifaddrs` works in the extension | Pass addresses with `SetLocalAddrs` from `NWPathMonitor` updates, as on Android. |
| Flow log, DNS filter, cloud decisions, PSK rotation, snapshot long-poll | Same | Unchanged Go code. |

No change to the contract files is expected: the `Platform` interface already works from Swift
(gomobile generates an Objective-C protocol). If the implementation shows that a field is
missing, it will be raised as a contract change request, not forked.

### 3. What the Flutter app reuses

- **All Dart UI and logic**: screens, Riverpod state, go_router, l10n (en, it), the policy
  editor, the enrolment link parser (`enrollment_code.dart`) and the SSO flow (system browser
  plus `opensase://enroll` callback, registered as a URL scheme).
- **The engine abstraction**: `MethodChannelEngine` talks to `eu.opensase/engine` and
  `eu.opensase/events`. iOS implements the same channel names and methods in a Swift plugin,
  so the Dart side needs only platform checks (hide Apps screen, no roaming, iOS settings
  link).
- **New Dart work**: QR scanning (a camera plugin; Android today uses links), Cupertino-aware
  details where Material 3 looks wrong on iOS (sheets, back gesture), and an iOS onboarding
  step that explains the VPN permission dialog.
- **New native work** (Swift, about 1 500 lines): the extension, the channel plugin, keychain
  and App Group helpers, `NWPathMonitor`, posture collection.

### 4. Distribution and Apple account

- **Apple Developer Program, organization account** (99 USD per year, needs a D-U-N-S
  number). App Store Review Guideline 5.4 requires VPN apps to come from an organization
  account. A personal account is enough for development and TestFlight internal testing only.
- **Entitlements**: Network Extensions (`packet-tunnel-provider`), App Groups, Keychain
  sharing. They are self-service for paid accounts.
- **Channels**, in order:
  1. **TestFlight** for the dev stack and early tenants (up to 10 000 external testers, builds
     expire after 90 days).
  2. **App Store**, public listing. Needs a privacy policy, the App Privacy labels (flow log
     and device data are collected for the tenant) and a demo tenant for App Review.
  3. **Custom apps through Apple Business Manager** for tenants that want a private listing.
- **Apple Developer Enterprise Program**: not used. It is for in-house apps of the account
  holder only, so OpenSASE cannot ship to customers with it, and Apple approves few new
  accounts. Tenants that need in-house builds can sign their own build with their own account.

### 5. Build and test without a Mac in CI

- **Linux CI (today, unchanged)**: the Go core with `-race`, the Dart unit and widget tests
  (they do not need iOS). New: a `GOOS=ios` cross-compile check of `./mobile` (`go vet` and
  `go build` with `CGO_ENABLED=0` where possible) so Darwin-only files do not rot, and a Go test
  that runs the engine with an in-memory TUN and asserts heap stays under the memory budget.
- **macOS CI on GitHub-hosted runners** (free for public repositories): `gomobile bind
  -target=ios,iossimulator`, `flutter build ios --no-codesign`, and `xcodebuild test` of the
  Swift unit tests and the Flutter app on the simulator (UI and channel, without the tunnel).
  Runs on pull requests that touch `mobile/` or `clients/mobile/ios`, and nightly.
- **Signing**: in a release-only job with the certificate and profile as encrypted secrets,
  never in pull request jobs.
- **End-to-end tunnel tests need a real device**, because the simulator cannot run a packet
  tunnel. A manual checklist (enrol, connect, block rule, DNS block, flow log, PSK rotation,
  network change, memory in Instruments) runs before each iOS release on one owner device
  against the dev stack. A device cloud can automate it later if needed.

### 6. Effort

Rough estimate for one engineer who knows Swift, with the Go core and Flutter UI already done:

| Work | Estimate |
|---|---|
| gomobile xcframework, Darwin TUN open, memory limit helper | 3-4 days |
| Packet tunnel extension and Swift channel plugin | 6-8 days |
| Dart platform adjustments, QR scan, iOS onboarding | 3-4 days |
| Posture, NWPathMonitor, on-demand settings | 2-3 days |
| macOS CI, signing, TestFlight pipeline | 2-3 days |
| Device testing, memory tuning, App Review round trips | 4-6 days |
| **Total** | **about 4-6 weeks** |

## Risks

1. **Memory limit of the extension** (high). Go runtime, wireguard-go, blocklists and the flow
   buffer must fit in about 50 MB. Mitigation: memory limit, compact blocklists, a CI budget
   test, Instruments on a device. If it does not fit, move large DNS blocklists to the Edge
   resolver (it already enforces DNS policy, ADR-0012 point 5).
2. **No per-app rules** (medium, product). Tenants that rely on per-app rules get weaker
   control on iOS. The Edge still enforces all rules that do not depend on device-only
   attributes. Needs a product decision on how the portal shows this.
3. **App Store review** (medium). VPN apps get extra review; rejection delays releases.
   Mitigation: organization account, clear privacy labels, demo tenant, TestFlight first.
4. **No Mac locally** (medium). Every iOS change waits for macOS CI and a device test.
   Mitigation: keep Swift thin; test all logic in Go and Dart on Linux.
5. **Account cost and identity** (low). 99 USD per year and a D-U-N-S number for the
   organization; the account owner must be the project owner, not an agent.
6. **`includeAllNetworks` side effects** (low). Breaks some local-network features; off by
   default and documented.

## Alternatives considered

- **Native Swift client without the Go core**: rewrites crypto, packet parsing and policy
  evaluation; two implementations to keep in sync. Rejected.
- **`NEAppProxyProvider` (per-app proxy) instead of a packet tunnel**: gives the app identity
  per flow, but only for MDM-managed per-app VPN and at flow level, not IP level. Possible
  later addition for managed devices, not the base client.
- **DNS-only client (`NEDNSProxyProvider` or DNS settings)**: no tunnel, no firewall. Rejected
  for the base client.

## Owner decision (2026-12-08): deferred

iOS is deferred. The project has no Apple Developer account for now, and no iOS work
(including per-app rules) is planned. This ADR stays Proposed and records the evaluation so
the work can start from it later. To resume, the project first needs an organization Apple
Developer account (question 1 below); questions 2 and 3 are answered at that point.

## Open questions for the owner

1. Will the project get an organization Apple Developer account, and who holds it?
2. Is "no per-app rules on iOS" acceptable for the first iOS release?
3. Is one owner device for manual end-to-end tests enough, or should a device cloud be budgeted?
