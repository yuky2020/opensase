<div align="center">

<img src="docs/assets/banner.svg" alt="OpenSASE: post-quantum SASE, open source" width="100%">

[![Release](https://img.shields.io/github/v/release/yuky2020/opensase?include_prereleases&label=release)](https://github.com/yuky2020/opensase/releases) [![CI](https://github.com/yuky2020/opensase/actions/workflows/ci.yml/badge.svg)](https://github.com/yuky2020/opensase/actions/workflows/ci.yml) [![Docs](https://github.com/yuky2020/opensase/actions/workflows/docs.yml/badge.svg)](https://yuky2020.github.io/opensase/) [![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE) ![PQ](https://img.shields.io/badge/TLS%201.3-X25519MLKEM768%20only-6f42c1.svg)

**[Documentation](https://yuky2020.github.io/opensase/) · [Download](https://yuky2020.github.io/opensase/download/) · [Quick start](#try-it-in-two-minutes) · [Architecture](#architecture) · [What's new](https://yuky2020.github.io/opensase/whats-new/)**

</div>

---

OpenSASE connects users, sites and workloads to the internet and to private apps through Edges
that enforce one policy per tenant. Every tunnel and every API uses post-quantum hybrid key
exchange, with no classic fallback.

## Why OpenSASE

<table>
<tr>
<td width="33%" valign="top">

**🔐 Post-quantum everywhere**

Every TLS 1.3 listener requires `X25519MLKEM768`, and every WireGuard tunnel derives a hybrid post-quantum pre-shared key.

There is no classic fallback.

</td>
<td width="33%" valign="top">

**🧭 Zero trust, no inbound ports**

An outbound-only Connector exposes private apps without opening inbound ports on your network.

Signed per-tenant policy is enforced on the device and at the Edge.

</td>
<td width="33%" valign="top">

**🛠️ Yours to run**

Apache-2.0 licensed, self-hosted and multi-tenant from day one.

Run the Control Plane on SQLite for a single node or PostgreSQL for multiple replicas.

</td>
</tr>
</table>

## Screenshots

<table>
<tr>
<td align="center" valign="bottom">

<img src="docs/assets/screenshots/admin/overview.png" alt="Admin portal overview" width="540">

*Admin portal overview*

</td>
<td align="center" valign="bottom">

<img src="docs/assets/screenshots/android/home.png" alt="Android client connected over post-quantum WireGuard" width="200">

*Android client connected over PQ WireGuard*

</td>
</tr>
<tr>
<td align="center" valign="bottom">

<img src="docs/assets/screenshots/admin/web_inspection.png" alt="Admin portal web inspection, DLP and malware controls" width="540">

*Web inspection, DLP and malware controls*

</td>
<td align="center" valign="bottom">

<img src="docs/assets/screenshots/android/stats.png" alt="Android client tunnel statistics" width="200">

*Android client tunnel statistics*

</td>
</tr>
</table>

## Try it in two minutes

> **Trials and demos only:** `opensase-quickstart` runs both the Control Plane and an Edge inside one container with all keys in `/data`; use the separate component images in [docs/containers.md](docs/containers.md) for production deployments.

```bash
docker run -d --name opensase --restart unless-stopped \
  --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID \
  --device /dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 \
  -p 9443:9443 -p 8443:8443 -p 8444:8444 -p 51820:51820/udp \
  -e OPENSASE_PUBLIC_HOST=<host-or-ip> \
  -v opensase-data:/data \
  ghcr.io/yuky2020/opensase-quickstart:1.0.4
```

Read the generated enrollment details and admin token from `/data/quickstart.env` and `/data/admin-token` with `docker exec opensase cat ...`, then open `https://<host-or-ip>:9443/admin/` — see [docs/containers.md](docs/containers.md#read-secrets-and-configuration) for full steps.

**Connect a device:** get the client from the [download page](docs/download.md) (or [GitHub Releases](https://github.com/yuky2020/opensase/releases)) and follow the setup guide for [Android](docs/user/android.md), [Windows](docs/user/windows.md) or [Linux](docs/user/linux.md).

## Features

<table>
<tr>
<th width="33%" align="left">Connect</th>
<th width="33%" align="left">Protect</th>
<th width="34%" align="left">Operate</th>
</tr>
<tr>
<td valign="top">

- **Clients (Android, Windows, Linux)** — PQ WireGuard tunnels, on-device firewall and kill switch ([ADR-0002](docs/adr/0002-client-tunnel-wireguard-pq-psk.md), [ADR-0012](docs/adr/0012-android-client-first.md), [ADR-0032](docs/adr/0032-windows-client.md))
- **ZTNA private apps** — outbound-only Connector and Edge broker with synthetic DNS ([ADR-0013](docs/adr/0013-ztna-connector.md))
- **Private Edge** — single-tenant Edge on premises with signed offline cache and local flow log ([ADR-0014](docs/adr/0014-private-edge.md))
- **Workload Gateway** — headless Linux gateway routing IPv4 and IPv6 subnets through the PQ tunnel ([ADR-0015](docs/adr/0015-workload-gateway-mvp.md))
- **Device mesh** — device-to-device traffic via Edge relay or direct PQ WireGuard links ([ADR-0034](docs/adr/0034-device-mesh.md))
- **Sites and Branch Connector** (1.1) — whole offices without clients, with a standby pair and two Internet lines ([ADR-0041](docs/adr/0041-branch-sites-ha-per-host-policy.md))
- **Forwarding** (1.1) — chosen traffic leaves through a Connector or a site ([ADR-0060](docs/adr/0060-forwarding-control.md))

</td>
<td valign="top">

- **DNS filtering and web categories** — forced tunnel DNS, UT1 categories and SafeSearch ([ADR-0022](docs/adr/0022-web-categories-ut1.md), [ADR-0025](docs/adr/0025-safesearch.md))
- **SaaS control** — SNI and Host policy without decryption, SaaS catalog and shadow-IT discovery ([ADR-0017](docs/adr/0017-web-saas-control-sni.md), [ADR-0030](docs/adr/0030-ech-and-http3.md))
- **Opt-in TLS inspection** — per-tenant CA, URL path and method rules, header injection and HTTP/2 ([ADR-0018](docs/adr/0018-tls-inspection.md), [ADR-0023](docs/adr/0023-http2-inspected-path.md))
- **DLP** — uploads and downloads, Office/PDF/ZIP/OCR, exact data match and fingerprints ([ADR-0019](docs/adr/0019-dlp-request-bodies.md), [ADR-0021](docs/adr/0021-dlp-documents-downloads.md), [ADR-0024](docs/adr/0024-dlp-legacy-office-ocr.md), [ADR-0026](docs/adr/0026-pdf-structure-cid-images.md), [ADR-0029](docs/adr/0029-dlp-exact-data-match.md))
- **Malware scanning** — ClamAV or ICAP on inspected uploads and file downloads ([ADR-0020](docs/adr/0020-malware-scanning.md))
- **Intrusion prevention** (1.1) — Suricata at the Edge ([ADR-0046](docs/adr/0046-edge-ips.md))
- **Isolated browser and read-only browsing** (1.1) — for risky sites ([ADR-0059](docs/adr/0059-pixel-streaming-browser-isolation.md), [ADR-0057](docs/adr/0057-remote-browser-isolation.md))
- **Device posture** — OS, disk encryption, screen lock and firewall checks ([ADR-0035](docs/adr/0035-device-posture.md))

</td>
<td valign="top">

- **Multi-tenant Control Plane** — per-tenant CA, tenant roles, SQLite or multi-replica PostgreSQL ([ADR-0016](docs/adr/0016-tenant-admin-tokens.md), [ADR-0027](docs/adr/0027-tenant-roles.md), [ADR-0033](docs/adr/0033-postgresql-and-replicas.md))
- **Admin portal** — Flutter web UI bundled at `/admin/`
- **OIDC, SAML (1.1) and SCIM** — SSO for the portal and device enrollment, SCIM 2.0 users and groups ([ADR-0031](docs/adr/0031-portal-oidc-sign-in.md))
- **Audit log** — hash-chained, verifiable record of every admin write ([ADR-0028](docs/adr/0028-audit-hash-chain.md))
- **Per-tenant data retention** — configurable flow and experience TTLs, user export and erasure ([ADR-0036](docs/adr/0036-user-data-export-and-erasure.md), [ADR-0039](docs/adr/0039-per-tenant-retention.md))
- **Digital experience monitoring** — client RTT, packet loss and tunnel DNS latency probes
- **Prometheus metrics** — `/metrics`, `/healthz` and `/readyz` on the ops listener

</td>
</tr>
</table>

## Platforms

| Platform | Package | Status |
|---|---|---|
| **Android** | Release-signed APK (Flutter app + Go core) | Available ([guide](docs/user/android.md)) |
| **Windows** | MSI installer (desktop app + `OpenSASE` service) | Available ([guide](docs/user/windows.md)) |
| **Linux** | `.deb`, `.rpm`, Arch `.pkg.tar.zst` (desktop app + `opensased` service) and headless Workload Gateway | Available ([guide](docs/user/linux.md)) |
| **iOS** | — | Deferred ([#30](https://github.com/yuky2020/opensase/issues/30)) |

## Architecture

```mermaid
flowchart LR
    subgraph Users
      A[📱 Android client]
      L[💻 Windows and Linux client]
    end
    subgraph Site["Workload subnet"]
      W[Workloads] --> G[🖥️ Workload Gateway]
    end
    subgraph CP["Control Plane (multi-tenant)"]
      API[Admin API + portal]
      PKI[PKI · per-tenant CA]
      POL[Policy · signed snapshots]
    end
    subgraph Edges
      E[🌐 Public Edge]
      PE[🏢 Private Edge<br/>single tenant]
    end
    C[🔌 Connector<br/>outbound only] --> APP[(Private apps)]

    A -- PQ WireGuard --> E
    L -- PQ WireGuard --> E
    G -- PQ WireGuard --> PE
    E -- broker mTLS --- C
    PE -- broker mTLS --- C
    E --> NET((Internet))
    PE --> NET
    E -. peers · decide · flows .-> CP
    PE -. peers · decide · flows .-> CP
    A -. enroll · renew .-> CP
    C -. enroll · config .-> CP
```

| Component | What it does | Code |
|---|---|---|
| **Control Plane** | Tenants, users, devices, PKI, policy, decisions, flow logs, admin API and portal | `cmd/controlplane`, `internal/controlplane` |
| **Edge** | PQ WireGuard termination, policy enforcement, DNS filter, NAT breakout, ZTNA broker. Public or private | `cmd/edge`, `internal/edge` |
| **Connector** | Outbound-only link from a private network to the Edge broker | `cmd/connector`, `internal/connector` |
| **Linux client / Workload Gateway** | Headless client; `-gateway CIDRS` forwards whole subnets | `cmd/opensase-client` |
| **Android client** | Flutter app plus Go core (`gomobile`) | `clients/mobile`, `mobile/` |
| **Admin portal** | Flutter web, served by the Control Plane at `/admin/` | `clients/admin` |
| **CLI** | Admin and diagnostics (`opensasectl`, including `pq-check`) | `cmd/opensasectl` |

> [!NOTE]
> **Stable release (`1.0.4`, 2026-12-20).**
> Every release is tested against CI and the [manual release checklist](docs/testing/manual-checklist.md).
> Only the latest release is supported with fixes and security updates ([ADR-0038](docs/adr/0038-release-and-support-policy.md), [`SECURITY.md`](SECURITY.md)).

## For developers

### Quick start (dev stack)

To run pre-built container images, see [deploy/release/README.md](deploy/release/README.md).

Requirements: Docker with Compose, Go (see `go.mod`), and OpenSSL ≥ 3.5 for the security suite.
To build the mobile client and the portal you also need Flutter, the Android SDK and NDK, and
`gomobile`.

```bash
# 1. PKI, admin token, Control Plane, Edge, a tenant, a user, a policy, a Connector
deploy/dev/bootstrap.sh

# 2. End-to-end checks: tunnel, DNS, policy, ZTNA, Workload Gateway, offline Edge, revocation
make e2e

# 3. Look around
docker compose -f deploy/dev/docker-compose.yml run --rm ctl flows -tenant acme
```

`bootstrap.sh` is idempotent: running it again keeps the PKI and the data and issues a fresh
provisioning key. Secrets stay in `deploy/dev/.env` (mode 0600) and are never printed.

> [!TIP]
> `e2e.sh` revokes the Connector at the end. Run `deploy/dev/bootstrap.sh` again before
> `make sectest`.

<details>
<summary><b>Android client on the emulator</b></summary>

```bash
CONTROL_HOST=10.0.2.2 EDGE_HOST=10.0.2.2 deploy/dev/bootstrap.sh
make apk                                   # Go core .aar + debug APK
adb install clients/mobile/build/app/outputs/flutter-apk/app-debug.apk
```
</details>

<details>
<summary><b>Admin portal</b></summary>

```bash
make portal          # Flutter web build, bundled (no CDN)
# served by the Control Plane at https://<control-host>/admin/
```
</details>

<details>
<summary><b>Tenant admin tokens</b></summary>

```bash
# As the super-admin: give tenant acme its own admin (token written to a 0600 file)
opensasectl admin-token add -tenant acme -name "acme ops" -valid-for 720h -token-out acme.token
OPENSASE_ADMIN_TOKEN=$(cat acme.token) opensasectl whoami     # tenant admin of acme
opensasectl admin-token list -tenant acme
opensasectl audit -tenant acme                                # who changed what
```
</details>

<details>
<summary><b>Private Edge and Workload Gateway</b></summary>

```bash
# Bind an Edge to one tenant, then start it with an offline cache and a local flow log
opensasectl edge add -id site-milan -tenant acme
edge -tenant acme -state-dir /var/lib/opensase-edge -flow-log /var/log/opensase/flows.jsonl ...

# Put a workload subnet behind the tunnel (service user's provisioning key)
opensase-client -gateway 10.30.0.0/24 -enroll -control https://cp.example -key-file key ...
```

The dev stack runs both: the `edge` service keeps its state in `deploy/dev/edge-state`, and the
`gateway` and `workload` services form the `vpc` network (`10.30.0.0/24`).
</details>

### Testing

| Command | What it runs |
|---|---|
| `make test` | Go unit and integration tests with `-race` |
| `make lint` | `golangci-lint` |
| `make app-test` / `make portal-test` | Flutter analyze + tests (mobile app / admin portal) |
| `make e2e` | End-to-end checks against the dev stack |
| `make sectest` | Security suite: black-box scripts plus Go attacks against the dev stack |
| `make sectest-unit` | The Go security checks that need no stack (runs in CI) |

CI runs `go vet`, `go test -race`, `govulncheck`, `golangci-lint`, and the Flutter tests plus an
APK build on every push.

#### Security suite

The [security-tester agent](.claude/agents/security-tester.md) attacks the stack the way a hostile
client, a compromised tenant, a stolen device or a network attacker would. Each attack is saved in
[`test/security/`](test/security/README.md) and prints `PASS`, `FAIL`, `KNOWN-FAIL` or `SKIP` with
a stable ID such as `SEC-AUTH-003`. Every `PASS` has a positive control, so a broken test cannot
pass by accident.

```bash
make sectest                                   # full suite
test/security/run.sh 10-tls 70-deploy          # selected areas
SECTEST_DESTRUCTIVE=1 make sectest             # also floods (local docker network only)
SECTEST_SLOW=1 make sectest                    # also waits ~12 min for superseded tunnels to die
```

Coverage areas:
- authentication and role isolation;
- tenant isolation and Private Edge scoping;
- PQ-only TLS, SPIFFE IDs, foreign roots and expired certificates;
- input handling and rate limits;
- data-plane bypasses: DNS, IPv6, metadata, spoofing and ZTNA;
- the offline cache;
- container hardening.

Latest run ([report](docs/security/sectest-2026-11-20.md)): **106 pass · 0 fail · 0 known
failures**. The run found 10 issues, ST-01 to ST-10, and all of them are fixed. The earlier review
is in [`docs/security/review-2026-11-19.md`](docs/security/review-2026-11-19.md).

<details>
<summary><b>Repository layout</b></summary>

```
cmd/            entrypoints: controlplane, edge, connector, opensase-client, opensased, opensase, opensasectl, ocrd
internal/       private logic: controlplane, edge, connector
pkg/            shared libraries: api, policy, pki, store, firewall, dnsfilter, packet, pqsession, peek, saas, dlp, categories, oidc, metrics, geneve, safesearch, tunneladdr
mobile/         gomobile bridge for the Android client
clients/mobile  Flutter client app (Android, Windows and Linux)
clients/admin   Flutter web admin portal
deploy/         dev stack, release container configs, Helm charts, desktop packaging, observability
test/security   repeatable security suite (shell + Go)
docs/           architecture, component specs, ADRs, security reports (the docs site)
mkdocs.yml      docs site config (GitHub Pages)
```
</details>

### Documentation

Everything below is also published as a searchable site at
**[yuky2020.github.io/opensase](https://yuky2020.github.io/opensase/)** (built from `docs/` by
`.github/workflows/docs.yml`; preview locally with `make docs-serve`).

- [`CONTEXT.md`](CONTEXT.md): domain glossary. Use these terms in code and docs.
- [`docs/architecture.md`](docs/architecture.md): components, principles, traffic flows and technology.
- [`docs/components/`](docs/components): one page per component (Edge, Control Plane, Connector, Workload Gateway, SWG, CASB, DLP, …).
- [`docs/adr/`](docs/adr/README.md): architecture decisions. The index shows the state of each.
- [`docs/security/`](docs/security): security review and security test reports.

## Roadmap

Version 1.0.4 is the stable release and 1.1.0 is in the release candidate phase. The
[project map](docs/project-map.md) lists every feature and what comes next;
[What's new](docs/whats-new.md) explains each version. Known issues are tracked as
[GitHub issues](https://github.com/yuky2020/opensase/issues), for example:

- Linux desktop app on the NVIDIA EGL driver: the launcher uses Mesa EGL as a workaround; upstream report pending ([#32](https://github.com/yuky2020/opensase/issues/32)).

## Contributing and security

Contributions are welcome. Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md) first. To report a vulnerability, follow
[`SECURITY.md`](SECURITY.md), and do not open a public issue.

## Licence

Copyright 2026 The OpenSASE Authors. Licensed under the [Apache License, Version 2.0](LICENSE); see
also [`NOTICE`](NOTICE). Contributions are accepted under the same licence (inbound = outbound,
Apache-2.0 section 5). No CLA is required.
