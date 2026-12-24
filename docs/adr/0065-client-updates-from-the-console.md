# ADR-0065: Client updates from the console and from the app

Status: Accepted (2026-12-24). Extends [ADR-0043](0043-client-updates.md). The lead approved the
contract changes (`pkg/api/types.go` and `mobile/api.go`) and chose the three options marked below.

## Context

With ADR-0043 an administrator recommends a version, and Windows can install it from the app or in a
maintenance window. Linux and Android only show a link. The administrator cannot see which version a
device runs, cannot start an update and does not learn how one ended.

## Decision

### Request and outcome

- An administrator asks **chosen devices** to update. A device has at most one open request; a new
  one replaces it. A request ends when the device runs the requested version or a newer one, when it
  is cancelled, or after 30 days.
- `ClientUpdate` in `GET /v1/edges` gains `request {id, postponeHours}`. While a request is open, the
  device is offered the version of the request instead of the tenant's.
- **No new connection.** The Control Plane issues a new snapshot for the chosen devices. The open
  long-poll delivers it, and the client then refreshes `/v1/edges`, after a random delay of up to 30
  seconds and at most once a minute. A connected device usually learns of a request in under two
  minutes and at worst in about two and a half, the others when they next connect.
- Devices report to `POST /v1/update-status` (mTLS), not in the posture report: the Control Plane
  refuses unknown JSON fields, so a newer client would lose its posture report on an older Control
  Plane. The error text comes from the device: it is cut to 200 bytes, cleaned of control characters
  and shown as plain text.

### When it installs

- (Chosen by the lead) On Windows and Linux the user can postpone for up to 24 hours from the moment
  the device receives the request. Then the service installs, also with the app closed.
- A failed attempt is repeated at least 6 hours later, three attempts in all.
- On Android an update never installs by itself: the user always starts it.

### Who installs

- **Windows:** the service, with the signed MSI, as in ADR-0043.
- **Linux** (chosen by the lead): a separate root service, `opensase-update`. `opensased` keeps its
  sandbox and can only write a small request file with a version and a release address. The updater
  checks both again, downloads and verifies the package in a directory that `opensased` cannot write,
  and calls the package manager that owns `/usr/bin/opensased`, without a shell. Loose binaries are
  not updated.
- **Android** (chosen by the lead): the app asks for the permission to install apps. The core
  downloads and verifies the APK, and Android's `PackageInstaller` installs it. Android also refuses
  a different signing key and an older version.
- On every platform the check of ADR-0043 applies: the Sigstore signature of `SHA256SUMS`, pinned to
  our release workflow and the exact tag, then the SHA-256 of the file. A version that is not newer
  is refused.
- The maintenance window now covers Windows **and Linux**.

### Kill switch during the installation

ADR-0043 says that the kill switch stays active while the service restarts. It did not: its rules
ended with the service. While an update installs, a second copy of the rules stays in place until the
new version is connected, and for 2 minutes at most, so a failed update cannot leave a device offline.

- **Linux:** a second nftables table whose block the kernel itself ends.
- **Windows:** a copy of the service that holds the filters. It is written but not released: it needs
  a test on a real machine first. Until then the kill switch is off for the seconds in which the
  service restarts.

## Consequences

- Whoever controls the Control Plane or an administrator account can offer only a genuine and newer
  release. The worst case is an unwanted update and a short interruption.
- Clients up to 1.3.0 do not know requests. They need one update in today's way; the console shows
  "Update by hand" for them.
- After the upgrade, a tenant that already has a maintenance window also updates its Linux devices in
  it.
- A device must reach the release address and Sigstore. If the tenant's policy blocks or inspects
  them, the update fails with a message. We do not open them automatically, because that would weaken
  the policy for every app.

## Rejected

- **A separate push channel:** one more long-lived connection per device, for a gain of seconds.
- **Installing at once:** it would interrupt the user without warning.
- **Official apt and dnf repositories:** more standard, but one more signing key and service to run.
  They can still be added.
- **Letting `opensased` install packages:** it would lose the sandbox that limits a compromised client.

## Not decided here

- Automatic return to the previous version when the new one installs but cannot connect. It needs an
  exception to the no-downgrade rule and its own decision.
- Rollouts by percentage, and updates of Connectors, Edges and the Control Plane.
