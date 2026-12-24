# ADR-0043: Client update notice and Windows self-update

Status: Accepted (2026-12-07). Tracks issue #102. Contract changes approved by the lead
(`pkg/api/types.go` and `mobile/api.go`). Extended by
[ADR-0065](0065-client-updates-from-the-console.md): updates requested from the console, and
installation from the app on Linux and Android.

## Context

Clients do not know when a newer OpenSASE release exists. `PosturePolicy.MinClientVersion`
(ADR-0035, `pkg/api/types.go`) can only refuse enrolment or restrict an outdated device; it
does not tell the user where to get an update or help install it. Because OpenSASE supports
only the latest release (ADR-0038), devices need a clear update path.

## Decision

- **Recommended version from the Control Plane.** Each tenant has a `RecommendedClientVersion`
  setting. When empty, it defaults to the Control Plane's own version. The Control Plane also
  provides the release base URL, defaulting to
  `https://github.com/yuky2020/opensase/releases/download/v<version>/`; an operator flag
  `-client-release-url` overrides it for internal mirrors.
- **Delivery in `DeviceEdges`.** The Control Plane returns the recommended client version, the
  release base URL, and the tenant's auto-update schedule in `DeviceEdges` (`GET /v1/edges`),
  which Clients already refresh.
- **Contract changes (need the lead's approval):**
  - `pkg/api/types.go`: add `RecommendedClientVersion`, `ClientReleaseURL`, and `AutoUpdate`
    fields to `DeviceEdges` and the matching tenant configuration fields.
  - `mobile/api.go`: expose the recommended client version and release URL from the Client core
    so the apps can read them.
- **Update notice on all platforms.** Android, Linux, and Windows apps compare their own
  version against the recommended version. When a newer version is available, the app shows a
  non-blocking notice ("OpenSASE X is available") with a link to the download page. The notice
  appears once per version and is dismissible.
- **Windows self-update.** On Windows, the `opensased` service (`cmd/opensased`, installed as
  the `OpenSASE` service by `deploy/desktop/windows/opensase.wxs`) can install updates itself:
  1. Download `opensase-<v>-x64.msi`, `SHA256SUMS`, and `SHA256SUMS.sigstore.json` from the
     release base URL.
  2. Verify the keyless cosign signature in `SHA256SUMS.sigstore.json` against the repository
     release workflow identity
     (`^https://github.com/yuky2020/opensase/.github/workflows/release.yml@refs/tags/v`) and
     the GitHub Actions OIDC issuer (`https://token.actions.githubusercontent.com`), matching
     `.github/workflows/release.yml`.
  3. Verify the SHA-256 checksum of `opensase-<v>-x64.msi` against `SHA256SUMS`.
  4. Run `msiexec /i <file> /qn /norestart` from the `opensased` service.
  Updates run either when the user presses "Update now" in the app, or automatically during a
  tenant maintenance window configured by `AutoUpdate` (`off` or a local-time window
  `HH:MM-HH:MM`; `off` by default). The MSI restarts the service during install, and
  the tunnel reconnects after the upgrade. The kill switch is off while the service restarts
  (corrected by ADR-0065).
- **Linux and Android** (replaced by ADR-0065)**.** Linux shows the notice only; updates come from the system package
  manager (`.deb`, `.rpm`, or Arch package). Android shows the notice only with a link to the
  APK; Play Store distribution is out of scope.
- **Fallback for older Control Planes.** When the Control Plane returns no recommended version,
  apps can optionally check the latest GitHub release themselves. This switch lives in Settings
  and is off by default because it contacts GitHub directly.
- **Enforcement.** `PosturePolicy.MinClientVersion` remains the only enforcement point. Update
  notices and self-update do not block traffic on their own.

## Consequences

- Users learn about new releases inside the app without waiting for posture restrictions to
  lock them out.
- Windows devices can stay current with no manual installer download, while keeping signature
  verification anchored to the release workflow's keyless cosign bundle.
- Operators in restricted networks can point `-client-release-url` at an internal mirror that
  hosts the MSI, `SHA256SUMS`, and `SHA256SUMS.sigstore.json`.
- Additive fields on `DeviceEdges` stay backward compatible with older Clients, which ignore
  unknown JSON fields.

- The release workflow signs `SHA256SUMS` with `cosign sign-blob --new-bundle-format`
  (Sigstore protobuf bundle), which `sigstore-go` verifies. Releases up to 1.0.3 carry the
  legacy cosign bundle, so the first release a device can update to by itself is the first
  one signed in the new format.

## Not decided here

- Staged rollouts by percentage of devices.
- Delta or binary-diff updates.
- Linux self-update outside system package managers.
- Signature verification library choice: `sigstore-go` as a Go dependency versus invoking the
  `cosign` binary (`sigstore-go` is preferred, to be confirmed during implementation).
