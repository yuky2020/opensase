# Security policy

OpenSASE is security software, so we take reports seriously.

## Reporting a vulnerability

**Do not open a public issue.** Use GitHub's private vulnerability reporting:
<https://github.com/yuky2020/opensase/security/advisories/new>.

Please include the affected component (client, Control Plane, Edge, Connector, portal), the
version or commit, reproduction steps and the impact you see. We aim to acknowledge within
3 working days and to agree a disclosure date with you, normally within 90 days.

## Supported versions

Only the latest release receives security and bug fixes (ADR-0038). There are no backports
to older versions; users must upgrade to receive fixes. Security fixes are announced as
GitHub Security Advisories in this repository and listed in `CHANGELOG.md` under Security.

## Scope

All code in this repository and the published packages and container images. Release candidates
(`-rc.N`) are for testing. The project has had internal security reviews, which are in
`docs/security/`, but no independent audit yet.
