# Release quality bar

This document defines the release quality bar every OpenSASE release meets since 1.0. It is written for maintainers preparing releases and for users deciding whether a release is production-ready. The quality criteria record the decisions taken in planning issue #37 (1.0 [roadmap map](https://github.com/yuky2020/opensase/issues/36)) and the 1.1 roadmap ([issue #111](https://github.com/yuky2020/opensase/issues/111)).

!!! note "Release candidates"
    Release candidates (`X.Y.0-rc.N`) are for testing. Only final releases meet every criterion on this page.

## Stable contracts

Since 1.0, OpenSASE commits to semantic versioning. Any breaking change to a stable public contract requires a major release (2.0).

Stable public contracts under semantic versioning:

- **Tenant policy**: The tenant policy JSON and its JSON Schema (`docs/schema/tenant-policy.schema.json`).
- **Data-plane and control APIs**: The client, Edge, and Connector APIs under `/v1`.
- **Enrolment format**: The enrolment URI scheme and QR code format.
- **Administrative tooling**: The admin API and the `opensasectl` CLI.

Internal implementation details (may change across any release):

- **Database and state formats**: The database schema and on-disk state files are internal and may change between releases.
- **Automatic migrations**: State and database migrations are forward-only and run automatically at startup.

## Upgrade path

- **In-place upgrade**: Every 1.x release upgrades in place from the previous minor's latest release (1.1 from 1.0.3) without re-enrolling devices and without losing policy configuration or PKI state.
- **Automated verification in CI**: The `e2e` workflow installs the baseline release, enrols a device, upgrades, and checks the device keeps working without intervention. Historically, 0.9 was the baseline for 1.0.
- **Early releases**: There is no upgrade compatibility promise from early releases 0.1 through 0.8.

## Security assurance

The following security assurance gates are required for every release:

- **Security test suite**: The automated security test suite (`test/security`) must pass completely.
- **Fuzzing**: Continuous fuzz testing across input parsers and protocol handlers.
- **Threat model**: A published threat model documenting trust boundaries and attack surfaces.

An independent community review is planned for 2.0 and is not a gate for 1.x.

## Test matrix

Every release must satisfy both automated continuous integration and a manual platform checklist.

### Automated in CI

- End-to-end (`e2e`) tests and the security test suite running on the Compose stack.
- A Helm install test against a local cluster.
- Builds of the Android, Windows, and Linux client applications.
- Install, start and uninstall of the Linux packages in containers of Debian, Ubuntu, Fedora, Rocky Linux, openSUSE, Arch Linux and Alpine.
- Microbenchmark regression gate on `pkg/policy`, `pkg/dnsfilter`, `pkg/firewall`, and `pkg/packet` (ADR-0037).

### Manual checklist

A manual checklist executed by the maintainer on one machine prior to release:

- **Test environments**:
    - Debian in a virtual machine
    - Fedora in a virtual machine
    - Windows in a virtual machine
    - Arch Linux natively
    - Alpine Linux in a container or virtual machine
    - Android on the emulator
- **Verification steps** (executed on each environment):
    1. **Install**: Install the platform package.
    2. **Enrol**: Enrol the device against the Control Plane.
    3. **Tunnel up**: Bring the tunnel up and verify traffic flow.
    4. **Kill switch**: Trigger the kill switch and verify that non-tunnel traffic is blocked.
    5. **Uninstall**: Uninstall the package cleanly.
- **Pre-release load test**: Run `test/tools/loadgen` against the dev stack and record the measured numbers in `docs/testing/manual-checklist.md` against the Edge targets (ADR-0037).

## Resolved for 1.0

The following items were resolved before tagging 1.0 (latest 1.0.3, 2026-12-06):

- **Release signatures** (done, issue #72): Sign container images and `SHA256SUMS` with keyless cosign, and publish an SBOM and build provenance. Windows code signing is not required for 1.0: the MSI ships unsigned, so SmartScreen warns, and is verified through the signed `SHA256SUMS`.
- **Android APK signing** (done, issue #82): release APKs are signed with the project key kept as repository secrets; the release fails if the APK carries the debug certificate.
- **Windows kill switch** (done, issue #78): dynamic WFP filters, verified on Windows 11.
- **Real install testing** (done, issue #54): the manual checklist passed on Debian 13, Fedora 45 and Windows 11 after the fixes it found.
- **Linux display driver defect** (issue #32, closed for now: the test environment that reproduced it was not valid; the `opensase-app` launcher still uses the Mesa EGL driver when installed).
- **Edge high availability** (done, issues #70 #71: failover measured at about 25 s in the dev failover test): Deploy at least two Edges with client failover within 30 seconds, and Edge selection by region and latency.
- **Control Plane availability** (done, issues #65 #66, ADR-0033): Support several Control Plane replicas on PostgreSQL. A single Control Plane on SQLite stays the default for single-node installs, with backup and restore tested.

## State of 1.1

One check is still pending: the TCP 443 fallback on a real Windows PC. It is a known gap since 1.1.0, not a blocker.

- **Roadmap features**: Done. Every feature of issue #111 has an accepted ADR and is in a 1.1 release candidate, including read-only browsing (ADR-0057) and browser isolation (ADR-0059).
- **Alpine package signing**: Done. The release workflow signs the package with the project key, and a final release fails without it.
- **Android network changes on Android 10 and 11** (issue #128): Done. Fixed and verified on Android 10, 11 and 15 (emulator).
- **TCP 443 fallback on a real Windows PC** (ADR-0056): Verified on the dev stack and Android; a test on a real Windows PC is pending.
- **Kill switch while settings change on Windows** (ADR-0054): Done. Verified on Windows 11 with 1.1.0-rc.3 ([results](testing/manual-checklist.md#release-sign-off-results-table-template)).

## Packages

Every release produces the following packages:

- **Linux client**: Packaged as `.deb`, `.rpm`, and an Arch Linux package.
- **Alpine Linux client**: `.apk` package (from 1.1).
- **Windows client**: Windows MSI (not code-signed), listed in the signed `SHA256SUMS`.
- **Android client**: Signed Android release APK.
- **Container images**: Container images for the central components and the all-in-one quick start.

## Required documentation

The following documentation must be published and current for every release:

- **Installation guides**: Install guides for Compose and Helm.
- **Admin guide**: Operational documentation for tenant, PKI, and policy administration.
- **User guides**: A user guide per client platform (Android, Linux, and Windows).
- **Upgrade notes**: Upgrade notes published with every release.
- **API and policy reference**: Complete reference documentation for `/v1` APIs and `docs/schema/tenant-policy.schema.json`.
- **Public threat model**: Published threat model document.
- **Security policy**: Up-to-date vulnerability reporting instructions in `SECURITY.md`.

## Release rules

Every release must adhere to the following release rules:

- **No open vulnerabilities**: No open High or Critical security issue.
- **No disabled tests**: No disabled e2e or security test.
- **Transparent limitations**: Every remaining known limit must be listed in the release notes.
- **Support policy**: Only the latest release is supported; fixes go into a new release with no backports (ADR-0038).

## Release gate

The release gate verifies commit integrity before publication:

- The release workflow publishes artifacts only when the CI and e2e workflows (where e2e includes the security suite) have succeeded on the tagged commit.
- This gate applies to every release, release candidates included.

## Version sequence

Each minor release follows this sequence:

1. **`X.Y.0-rc.N`**: Release candidates dedicated to testing and stabilisation.
2. **`X.Y.0`**: Final minor release meeting every criterion on this page.
3. **`X.Y.Z`**: Patch releases carrying fixes only (ADR-0038).

- **History**: The road to 1.0 went through `0.x` feature releases, `0.9` feature freeze (the 1.0 upgrade baseline), `1.0.0-rc.N`, and `1.0.0` (latest 1.0.3, 2026-12-06).
- **Current**: `1.4.0-rc.1` (2026-12-25) is the release candidate for `1.4.0`. The stable release is `1.3.0` (2026-12-24), without its own release candidate; the packages went through the manual checklist before the tag. Before it, `1.2.0` (2026-12-23, also without one) and `1.1.0` (2026-12-23), after `rc.1` (2026-12-12), `rc.2` (2026-12-21) and `rc.3` (2026-12-22).
