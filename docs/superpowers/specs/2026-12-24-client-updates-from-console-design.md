# Client updates from the console and from the app — design

Status: approved by the lead on 2026-12-24, including the contract changes. The three options marked
*chosen by the lead* are the lead's; the rest is a proposal the lead accepted. Decision record to
write: ADR-0065, which extends ADR-0043.

## Intent

An administrator sees which client version each device runs and starts an update from the console,
for one device, some or all. A user can also install the update from the app, on every platform.

Today (1.3.0) the console sets a recommended version and an automatic window per tenant. Windows
can install from the app or in the window. Linux and Android only show a link. The console does not
list versions, cannot start an update and does not learn how one ended.

## Goals

- The device list shows the client version and the state of the last update.
- A tenant admin requests an update for selected devices. Connected devices learn of it in under a
  minute, the others when they next connect.
- "Update now" in the app works on Windows, Linux packages (`.deb`, `.rpm`, Arch, Alpine) and
  Android.
- A failed update leaves the installed version running and is visible in the console.

## Non-goals

- Automatic return to the previous version when the new one installs but cannot connect. This is
  the second step, with its own design: it needs an exception to the no-downgrade rule.
- Connectors, Branch Connectors, Edges and the Control Plane. They are updated by the operator.
- Loose binaries, macOS, iOS, MDM, percentage rollouts, delta updates, apt and dnf repositories.

## Anti-goals

- A way for the Control Plane, or whoever controls it, to run software that our release workflow
  did not sign, or to install an older release.
- An update that ends a user's work without warning.
- A device left offline because an update failed.

## Approaches

**How a request reaches the device**

1. *(chosen)* Reuse the open snapshot long-poll as the wake-up. The Control Plane stores the request
   and issues a new snapshot for the selected devices; a client that applies a snapshot also
   refreshes `GET /v1/edges`, which carries the request. No new connection.
2. Wait for the hourly `GET /v1/edges`. Simplest, but "Update" would seem to do nothing for an hour.
3. A separate push channel. Immediate, but one more long-lived connection per device.

**What happens when the admin presses Update**

1. *(chosen by the lead)* The user can postpone for up to 24 hours, then Windows and Linux install.
2. Install at once, dropping the tunnel for some seconds without warning.

**Who installs on Linux**

1. *(chosen by the lead)* A small separate system service that verifies the signature and calls the
   package manager. `opensased` keeps its sandbox.
2. Official apt and dnf repositories: more standard, but hosting and a GPG key to manage.

**Android**

1. *(chosen by the lead)* The app asks for the permission to install apps.
2. Keep the download link.

## Design

### Request

- A request has an ID, a target version, the requesting admin, a creation time and an expiry
  (30 days). A device has at most one; a new one replaces it.
- The target defaults to the tenant's effective version. The admin may type another version, to try
  it on a few devices without changing the recommendation.
- While a request is open, the device is offered the request's version instead of the tenant's.
- The request closes when the device reports a version equal to or newer than the target, when it
  expires or when the admin cancels it. Cancelling does not stop an installation already started.
- Revoked devices are refused.

### API (contract change: `pkg/api/types.go`, needs the lead's approval)

| Endpoint | Who | Purpose |
|---|---|---|
| `POST /v1/admin/tenants/{t}/client-updates/requests` | tenant admin, super-admin | `{deviceIds, version}`; at most 500 devices per call. `version` empty means the effective version |
| `DELETE /v1/admin/tenants/{t}/client-updates/requests/{id}` | same | Cancel |
| `GET /v1/admin/tenants/{t}/client-updates/devices` | every tenant role | Version, request and last outcome per device |
| `POST /v1/update-status` | device (mTLS) | `{requestId, version, phase, error, canInstall}` |

- `ClientUpdate` gains `request: {id, postponeHours}`, omitted when there is none.
- The device reports to a separate endpoint and not in `Posture`: the Control Plane rejects unknown
  JSON fields, so a newer client would lose its posture report on an older Control Plane. A 404 on
  the new endpoint is ignored.
- `error` is untrusted text: at most 200 bytes, control characters removed, shown as plain text.
  Reports are rate-limited per device, as posture reports are.
- The existing admin audit log records who called and the path. The Control Plane also logs the
  request ID, the version and the device IDs.

### Storage

Migration `0039_client_update_requests`, SQLite and PostgreSQL: `client_update_requests` (open
request per device) and `client_update_status` (last report per device). Rows go when the device or
the tenant is erased; both tables join the backup copy list and the user export.

### Client core

- After applying a new snapshot, refresh `/v1/edges` after a random delay of 0 to 30 seconds, at
  most once a minute, so a policy change for many devices does not produce a burst.
- `mobile/api.go` (contract change, needs the lead's approval) gains
  `ReportUpdate(statusJSON string) error` and
  `DownloadUpdate(destDir string) (path string, err error)`, which downloads and verifies the APK.
- `internal/selfupdate` is generalised from "the MSI" to "the file for this platform". The
  signature check, the version pin and the refusal of downgrades stay as they are.

### Postponement on Windows and Linux

- The 24 hours start when the device first receives the request, so a laptop that was off still
  gives its user the full time. The daemon stores that moment by request ID; a time in the future
  (clock moved back) counts as now.
- The app shows "Your administrator requested an update", the time of installation, **Update now**
  and **Later**. **Later** hides the notice for 4 hours; in the last hour it stays visible.
- At the deadline the daemon installs, also when the app is closed or nobody is signed in. If the
  tenant's window comes first, it installs then.
- Three failed attempts per request, at least 6 hours apart, then the request is marked failed.
- The daemon saves the attempt to disk before starting the installer. After the restart it compares
  its version with the target and reports success or failure.

### Windows

As today: verified MSI, `msiexec`, service restart, tunnel reconnects. Windows Installer restores
the installed version when the installation itself fails.

### Linux

- New root service `opensase-update.service` (oneshot), started by `opensase-update.path` when
  `opensased` writes a request file. On Alpine an OpenRC service does the same, started by
  `opensased`.
- The request file holds only the version and the release URL, both validated again. The updater
  downloads and verifies the package itself, in a directory that `opensased` cannot write, so a
  compromised daemon cannot have its own package installed.
- It finds the package manager that owns `/usr/bin/opensased` and installs the local file with
  `apt-get`, `dnf`, `pacman -U` or `apk`, without a shell. With no owner it reports
  `canInstall: false` and the app shows the link.
- It waits up to 5 minutes for another package operation to finish. It has its own cgroup, so it
  survives the restart of `opensased`.
- Fix included: the `.deb` does not restart `opensased` on upgrade, so the old version keeps
  running. The `.rpm` and Arch packages already restart it. Check Alpine too.

### Android

- New permission `REQUEST_INSTALL_PACKAGES`. The app explains why before opening the system screen.
  Refusing it keeps the download link.
- A request shows a notification and the banner. **An installation never starts by itself on
  Android**: the user taps **Update now**, also after 24 hours.
- The core verifies the signed checksums and the APK; Android then checks that the signing key is the
  same and the version is not older. The app installs with `PackageInstaller` and asks for no
  confirmation where the system allows it (Android 12 and later, once the app has installed itself
  before). It always handles the case where the system asks anyway.
- After the update the VPN reconnects if it was on, also when "connect at boot" is off.
- From 2027 Google extends developer verification to all countries. Registering is the lead's task;
  it does not block this work.

### Kill switch during the update

Today it drops while the service restarts, on Windows and Linux, and a guide says that it stays.
When it is on, a second copy of its rules stays in place during the installation:

- Linux: the existing hold table, left in place by `opensased` and removed when the new version is
  connected.
- Windows: a copy of the old `opensased.exe`, run from the protected update folder, holds the rules.
- In both cases it lasts at most 2 minutes. After that the device behaves as it does today when the
  tunnel is down, so a failed update cannot leave it offline.

The Windows part must first be proved on the test VM. If it does not work, the guide is corrected
and the gap is documented.

### Console

```
Devices                                          [ Update selected (2) ]
[x] Name        Platform  Version   Update                        Posture
[x] pc-anna     windows   1.4.0     Installs by 25 Dec, 15:10     Compliant
[x] srv-build   linux     1.4.0     Failed: package manager busy  Compliant
[ ] pixel-luca  android   1.4.1     Up to date                    Compliant
[ ] old-laptop  linux     1.3.0     Update by hand                Compliant
```

- The confirmation dialog shows the version, the number of devices, those that cannot install by
  themselves and what users will see. Filter: "not up to date".
- The automatic window in Settings covers Windows **and Linux**. After the upgrade, a tenant that
  already has a window also updates its Linux devices in it. The release notes say so.
- `opensasectl client-updates` gains `request`, `cancel` and `devices`.

## Security

| Threat | Answer |
|---|---|
| Stolen admin session or compromised Control Plane | Can only offer a genuine, newer release. Worst case: an unwanted update to it and a short interruption |
| Modified file or mirror | Sigstore signature pinned to our release workflow and the exact tag, then SHA-256 |
| Return to a vulnerable version | Refused by the client on every platform |
| Compromised `opensased` on Linux | Cannot choose the file: the updater downloads and verifies it |
| Local user | Members of the `opensase` group can only start the offered update |

A compromised GitHub repository or release workflow stays outside this protection, as today.

## Limits to document

- Clients up to 1.3.0 do not know requests. Going to 1.4 uses today's ways: the app or the window on
  Windows, a manual install on Linux and Android. The console shows "Update by hand" for them.
- The device must reach GitHub and Sigstore, or the operator's mirror and Sigstore. If the tenant's
  policy blocks or inspects those hosts the update fails with a clear message. We do not open them
  automatically, because that would weaken the policy for every app.
  A device restricted by posture (for example, client too old) needs them among the remediation
  domains; the console warns when a minimum client version is set without them.
- MSI builds of a release candidate and its final release have the same Windows Installer version,
  so candidates still need a manual uninstall.

## Work order

One pull request each, merged when its checks are green:

1. `.deb` restart fix, with an upgrade test in `scripts/test-linux-packages.sh`.
2. Control Plane: contract, storage, endpoints, `opensasectl`.
3. Client core and Windows: requests, postponement, outcome.
4. Linux updater and packages.
5. Android.
6. Console, with the version column and the requests.
7. Kill switch during the update.
8. ADR-0065, guides and project map (each pull request also updates its own rows).

## Tests

- Unit: request life cycle, roles, tenant isolation, expiry, deadlines with clock changes, refusal of
  downgrades and wrong signatures, retry limit, invalid request files for the Linux updater.
- Packages: upgrade in containers for each distribution, checking that the new version is running.
- End to end on the dev stack: request, wake-up, report. Windows on the VM, Android on the emulator,
  including a refused permission and an interrupted download.
- A full signed update can only be tested between two published releases. Before that, tests use a
  test verifier that release builds do not contain; the first real one is 1.4.0 to the next release.

## Left to the builder

Names of internal types, column layout, wording of the notices (English and Italian), and how the
Alpine service is started, within the limits above.
