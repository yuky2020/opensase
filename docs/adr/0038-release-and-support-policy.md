# ADR-0038: Release and support policy

Status: Accepted (2026-12-04)

## Context

OpenSASE is approaching 1.0 and needs a clear release and support policy that a single
maintainer can sustain. Users need to know how versions are numbered, which releases receive
fixes, and how security issues are handled.

## Decision

- Releases are made when ready; there is no fixed calendar.
- Versions follow semantic versioning from 1.0.0, covering the stable contracts in
  `docs/release-quality-bar.md`.
- Only the latest release is supported. Security fixes and bug fixes go into a new release;
  there are no backports to older versions.
- Users must upgrade to receive fixes. In-place upgrade from the previous minor version is
  tested in CI (upgrade test) and described in `docs/operations/upgrade.md`.
- Security advisories are published as GitHub Security Advisories in the repository, and
  each fix is listed in `CHANGELOG.md` under Security.
- Vulnerability reports follow `SECURITY.md`: private reporting, acknowledgement within 3
  working days, and disclosure normally within 90 days.
- Every release must pass the release gate and the manual checklist
  (`docs/release-quality-bar.md`).

## Consequences

- Low maintenance cost for a single maintainer.
- Administrators must keep up with releases.
- The upgrade path must stay smooth.
