---
hide:
  - navigation
  - toc
---

<div class="os-hero" markdown>

<div markdown>

# OpenSASE

<p class="os-tagline">Post-quantum SASE. Open source. Yours to run.</p>

<div class="os-pills">
  <span>1.0.3</span>
  <span>X25519MLKEM768</span>
  <span>Apache-2.0</span>
</div>

OpenSASE connects users, sites and workloads to the internet and to private apps through Edges
that enforce one policy per tenant. Every tunnel and every API uses post-quantum hybrid key
exchange. There is no classic fallback.

[Get started](getting-started.md){ .md-button .md-button--primary }
[Download](download.md){ .md-button }
[GitHub](https://github.com/yuky2020/opensase){ .md-button }

</div>

<div class="os-shot os-carousel">

<div class="os-carousel-tabs" role="tablist" aria-label="Client screenshots">
  <button type="button" role="tab" aria-selected="true" data-slide="0">Android</button>
  <button type="button" role="tab" aria-selected="false" data-slide="1">Windows</button>
  <button type="button" role="tab" aria-selected="false" data-slide="2">Linux</button>
</div>

<div class="os-carousel-track" tabindex="0" aria-label="Client screenshots, scroll sideways">
<figure class="os-slide os-slide--phone">
  <a href="assets/screenshots/android/home.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/home.png" alt="OpenSASE Android client home screen" width="1080" height="2400"></a>
  <figcaption>Android: connected over post-quantum WireGuard</figcaption>
</figure>
<figure class="os-slide">
  <a href="assets/screenshots/desktop/windows_home.png" target="_blank" rel="noopener"><img src="assets/screenshots/desktop/windows_home.png" alt="OpenSASE Windows client home screen" loading="lazy" width="1255" height="712"></a>
  <figcaption>Windows 11: version 1.0.3 connected to an Edge</figcaption>
</figure>
<figure class="os-slide">
  <a href="assets/screenshots/desktop/linux_home.png" target="_blank" rel="noopener"><img src="assets/screenshots/desktop/linux_home.png" alt="OpenSASE Linux client home screen" loading="lazy" width="1280" height="720"></a>
  <figcaption>Linux desktop app (demo data)</figcaption>
</figure>
</div>

</div>

</div>

!!! note "Stable release"
    Current release: **1.0.3** (2026-12-06). Every release is tested with the
    [manual checklist](testing/manual-checklist.md). Only the latest release is supported: see the
    [release and support policy](adr/0038-release-and-support-policy.md) and the
    [security policy](security-policy.md).

## Why OpenSASE

<div class="grid cards" markdown>

-   :material-shield-key-outline:{ .lg .middle } __Post-quantum everywhere__

    ---

    TLS 1.3 with `X25519MLKEM768` on every listener and hybrid post-quantum pre-shared keys on
    every WireGuard tunnel. No classic downgrade.

    [:octicons-arrow-right-24: Architecture](architecture.md)

-   :material-door-closed-lock:{ .lg .middle } __Zero trust, no inbound ports__

    ---

    Private apps sit behind an outbound-only Connector and are published by domain name and port.
    Edges check user entitlement on every flow.

    [:octicons-arrow-right-24: Private apps](admin/private-apps.md)

-   :material-server-security:{ .lg .middle } __Yours to run__

    ---

    Self-hosted on Linux and Docker under the Apache-2.0 licence. Start with one container for
    trials, or split Control Plane and Edges in production.

    [:octicons-arrow-right-24: Getting started](getting-started.md)

</div>

## Try it

=== "Quick start container"

    Run Control Plane and Edge in one container for trials and demos. Replace `<host-or-ip>` with
    the address clients use to reach this host.

    ```bash
    docker run -d --name opensase --restart unless-stopped \
      --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID \
      --device /dev/net/tun \
      --sysctl net.ipv4.ip_forward=1 \
      -p 9443:9443 -p 8443:8443 -p 8444:8444 -p 51820:51820/udp \
      -e OPENSASE_PUBLIC_HOST=<host-or-ip> \
      -v opensase-data:/data \
      ghcr.io/yuky2020/opensase-quickstart:1.0.3
    ```

    See [Run the container images](containers.md) for secrets, admin portal access, enrolment and
    production component images.

=== "Dev stack"

    Run the local Docker Compose stack and the end-to-end checks from a checkout of the repository.

    ```bash
    # 1. PKI, admin token, Control Plane, Edge, a tenant, a user, a policy, a Connector
    deploy/dev/bootstrap.sh

    # 2. End-to-end checks: tunnel, DNS, policy, ZTNA, Workload Gateway, offline Edge, revocation
    make e2e

    # 3. Look around
    docker compose -f deploy/dev/docker-compose.yml run --rm ctl flows -tenant acme
    ```

    See [Getting started](getting-started.md) for prerequisites, emulator builds and the security
    test suite.

=== "Clients"

    | Platform | Package | Links |
    |---|---|---|
    | **Android** | APK | [Download](download.md) · [Android guide](user/android.md) |
    | **Windows** | MSI installer | [Download](download.md) · [Windows guide](user/windows.md) |
    | **Linux** | `.deb`, `.rpm`, Arch | [Download](download.md) · [Linux guide](user/linux.md) |
    | **Workload Gateway** | Headless Linux client | [Download](download.md) · [Workload Gateway](components/workload-gateway.md) |
    | **iOS** | Planned | — |

## See it

=== "Admin portal"

    <div class="os-gallery">
    <figure><a href="assets/screenshots/admin/overview.png" target="_blank" rel="noopener"><img src="assets/screenshots/admin/overview.png" alt="Overview: devices, Connectors and verdicts by layer" loading="lazy"></a><figcaption>Overview: devices, Connectors and verdicts by layer</figcaption></figure>
    <figure><a href="assets/screenshots/admin/policy.png" target="_blank" rel="noopener"><img src="assets/screenshots/admin/policy.png" alt="Policy page: default action, tenant rules and DNS" loading="lazy"></a><figcaption>Policy: default action, tenant rules and DNS</figcaption></figure>
    <figure><a href="assets/screenshots/admin/private_apps.png" target="_blank" rel="noopener"><img src="assets/screenshots/admin/private_apps.png" alt="Private apps published through a Connector group" loading="lazy"></a><figcaption>Private apps published through a Connector group</figcaption></figure>
    <figure><a href="assets/screenshots/admin/web_inspection.png" target="_blank" rel="noopener"><img src="assets/screenshots/admin/web_inspection.png" alt="Web inspection: TLS inspection, URL rules, DLP and request headers" loading="lazy"></a><figcaption>Web inspection: TLS inspection, URL rules and DLP</figcaption></figure>
    <figure><a href="assets/screenshots/admin/saas.png" target="_blank" rel="noopener"><img src="assets/screenshots/admin/saas.png" alt="SaaS apps by category" loading="lazy"></a><figcaption>SaaS apps by category</figcaption></figure>
    <figure><a href="assets/screenshots/admin/activity.png" target="_blank" rel="noopener"><img src="assets/screenshots/admin/activity.png" alt="Activity: recent flows with verdict, layer and rule" loading="lazy"></a><figcaption>Activity: recent flows with verdict, layer and rule</figcaption></figure>
    </div>

=== "Android client"

    <div class="os-gallery">
    <figure><a href="assets/screenshots/android/home.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/home.png" alt="Home screen connected" loading="lazy"></a><figcaption>Home screen connected</figcaption></figure>
    <figure><a href="assets/screenshots/android/rules.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/rules.png" alt="Firewall rules list" loading="lazy"></a><figcaption>Firewall rules list</figcaption></figure>
    <figure><a href="assets/screenshots/android/apps.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/apps.png" alt="Per-app policy list" loading="lazy"></a><figcaption>Per-app policy list</figcaption></figure>
    <figure><a href="assets/screenshots/android/activity.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/activity.png" alt="Activity tab" loading="lazy"></a><figcaption>Activity log</figcaption></figure>
    <figure><a href="assets/screenshots/android/dns.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/dns.png" alt="DNS tab" loading="lazy"></a><figcaption>DNS tab</figcaption></figure>
    <figure><a href="assets/screenshots/android/stats.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/stats.png" alt="Statistics tab" loading="lazy"></a><figcaption>Statistics tab</figcaption></figure>
    </div>

=== "Desktop client"

    <div class="os-gallery os-gallery--wide">
    <figure><a href="assets/screenshots/desktop/windows_home.png" target="_blank" rel="noopener"><img src="assets/screenshots/desktop/windows_home.png" alt="Windows client home screen connected" loading="lazy"></a><figcaption>Windows 11: version 1.0.3 connected to an Edge</figcaption></figure>
    <figure><a href="assets/screenshots/desktop/linux_home.png" target="_blank" rel="noopener"><img src="assets/screenshots/desktop/linux_home.png" alt="Linux client home screen connected" loading="lazy"></a><figcaption>Linux desktop app, dark theme (demo data)</figcaption></figure>
    </div>

## Documentation

<div class="grid cards" markdown>

-   :material-rocket-launch-outline:{ .lg .middle } __Getting started__

    ---

    Run the dev stack, test the full path end to end, or download release packages and container images.

    [:octicons-arrow-right-24: Getting started](getting-started.md) · [Download](download.md) · [FAQ](faq.md)

-   :material-shield-account-outline:{ .lg .middle } __Admin guide__

    ---

    Set up a tenant, edit policies, configure DNS, publish private apps, manage web security, mesh, and posture.

    [:octicons-arrow-right-24: Admin guide](admin/index.md) · [Onboarding](admin/onboarding.md)

-   :material-devices:{ .lg .middle } __User guides__

    ---

    Install, enrol, connect, and manage the OpenSASE client on desktop and mobile devices.

    [:octicons-arrow-right-24: Android](user/android.md) · [Windows](user/windows.md) · [Linux](user/linux.md)

-   :material-cog-outline:{ .lg .middle } __Operations__

    ---

    Monitor health and metrics, upgrade in place, back up and restore state, rotate certificates, and troubleshoot failures.

    [:octicons-arrow-right-24: Monitoring](operations/monitoring.md) · [Upgrading](operations/upgrade.md) · [Troubleshooting](operations/troubleshooting.md)

-   :material-book-open-variant:{ .lg .middle } __Reference__

    ---

    Exact flags, HTTP API endpoints, operational metrics, and the tenant policy JSON schema.

    [:octicons-arrow-right-24: CLI](reference/cli.md) · [API](reference/admin-api.md) · [Policy](reference/policy.md) · [Metrics](reference/metrics.md)

-   :material-lock-check-outline:{ .lg .middle } __Security__

    ---

    Vulnerability reporting policy, threat model, and the automated security test suite.

    [:octicons-arrow-right-24: Security policy](security-policy.md) · [Threat model](security/threat-model.md) · [Test suite](security/test-suite.md)

</div>

## Key capabilities

<div class="grid cards" markdown>

-   :material-shield-key:{ .lg .middle } __Post-quantum by default__

    ---

    TLS 1.3 with `X25519MLKEM768` only, on every listener. WireGuard tunnels get a hybrid PQ
    pre-shared key.

    [:octicons-arrow-right-24: ADR-0002](adr/0002-client-tunnel-wireguard-pq-psk.md)

-   :material-door-closed-lock:{ .lg .middle } __Zero-trust private access__

    ---

    Private apps behind an outbound-only Connector, reached through the Edge broker. Nothing
    is exposed inbound.

    [:octicons-arrow-right-24: ADR-0013](adr/0013-ztna-connector.md)

-   :material-cellphone-lock:{ .lg .middle } __Android client__

    ---

    Flutter UI on a Go core with an on-device firewall, signed policy snapshots and full
    traffic capture.

    [:octicons-arrow-right-24: ADR-0012](adr/0012-android-client-first.md)

-   :material-office-building-cog:{ .lg .middle } __Private Edge__

    ---

    The same Edge on premises, bound to one tenant, starting offline from a signed cache.

    [:octicons-arrow-right-24: ADR-0014](adr/0014-private-edge.md)

-   :material-server-network:{ .lg .middle } __Workload Gateway__

    ---

    Whole subnets behind the PQ tunnel, with DNS diverted to the Edge and a fail-closed kill
    switch.

    [:octicons-arrow-right-24: ADR-0015](adr/0015-workload-gateway-mvp.md)

-   :material-web-check:{ .lg .middle } __Web and SaaS control__

    ---

    Hostname from TLS SNI or HTTP Host, enforced without decryption; SaaS catalog with
    one-click blocking and discovery.

    [:octicons-arrow-right-24: ADR-0017](adr/0017-web-saas-control-sni.md)

-   :material-magnify-scan:{ .lg .middle } __Opt-in TLS inspection__

    ---

    Per-tenant inspection root, URL path and method rules, request header injection, bypass
    list; fail closed.

    [:octicons-arrow-right-24: ADR-0018](adr/0018-tls-inspection.md)

-   :material-shield-lock-outline:{ .lg .middle } __DLP on uploads__

    ---

    Checksum-validated card, IBAN and tax-code detectors, private keys and custom patterns on
    inspected uploads; counts only, never the data.

    [:octicons-arrow-right-24: ADR-0019](adr/0019-dlp-request-bodies.md)

-   :material-shape-outline:{ .lg .middle } __Web categories__

    ---

    The public UT1 category list, refreshed by the Control Plane, enforced by Edges on DNS and
    SNI.

    [:octicons-arrow-right-24: ADR-0022](adr/0022-web-categories-ut1.md)

-   :material-virus-off-outline:{ .lg .middle } __Malware scanning__

    ---

    Uploads and file downloads scanned by ClamAV next to the Edge; fail open or closed per
    tenant.

    [:octicons-arrow-right-24: ADR-0020](adr/0020-malware-scanning.md)

-   :material-account-key:{ .lg .middle } __Multi-tenant, audited__

    ---

    Per-tenant CA, a super-admin plus tenant-scoped admin tokens, and an audit log of every
    admin write.

    [:octicons-arrow-right-24: ADR-0016](adr/0016-tenant-admin-tokens.md)

</div>

## Architecture

Devices (Android, Windows, and Linux), Branch Connectors, and Workload Gateways connect to Public or Private Edges over post-quantum WireGuard tunnels (`X25519MLKEM768` PSK), while outbound-only Connectors expose TCP and UDP private apps without inbound ports. The Control Plane issues certificates, signed snapshots, DB-IP country/ASN data, and client update notices, integrates with an OIDC or SAML identity provider, and exports logs to SIEM or webhooks; Edges support dedicated per-tenant egress IPs, and Windows clients fetch signed updates from GitHub Releases.

```mermaid
flowchart LR
    subgraph Users["User devices"]
        A["Android · Windows · Linux clients"]
    end
    subgraph Site["Branches & workloads"]
        L["Branch LAN"] --> B["Branch Connector<br/>NAT or routed"]
        W["Workloads"] --> G["Workload Gateway<br/>IPv4 & IPv6 · GENEVE"]
    end
    subgraph CP["Control Plane (multi-tenant)"]
        API["Admin API · portal · PKI"]
        POL["Policy · snapshots · geo/ASN"]
    end
    subgraph Edges["Edges"]
        E["Public Edge<br/>dedicated / shared egress IPs"]
        PE["Private Edge<br/>single tenant"]
    end
    IdP["Identity Provider<br/>OIDC / SAML"]
    SIEM["SIEM (syslog TLS)<br/>or webhook"]
    Geo["DB-IP<br/>country & ASN"]
    Rel["GitHub Releases"]
    C["Connector<br/>outbound only"] -- "TCP & UDP" --> APP[("Private apps")]

    A -- "PQ WireGuard" --> E
    B -- "PQ WireGuard" --> E
    G -- "PQ WireGuard" --> PE
    E <-- "broker mTLS (TCP & UDP)" --> C
    PE <-- "broker mTLS (TCP & UDP)" --> C
    E --> NET(("Internet / SaaS"))
    PE --> NET
    E -. "peers · geo · flows" .-> CP
    PE -. "peers · geo · flows" .-> CP
    A -. "enrol · snapshots · updates" .-> CP
    A -. "signed Windows update" .-> Rel
    C -. "enrol · config" .-> CP
    CP -. "portal · SSO · step-up" .-> IdP
    CP -. "log export" .-> SIEM
    Geo -. "weekly" .-> CP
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

## What works today

| Area | State |
|---|---|
| PQ tunnel (WireGuard + hybrid PSK) | ✅ |
| Enrollment, 24h certificate renewal, revocation, certificate serial pinning | ✅ |
| Signed policy snapshots, on-device firewall, Edge decisions (`allow` / `deny` / `ask`) | ✅ |
| DNS policy (third-party DNS, DoT and DoH bypass blocked), IPv6 leak protection | ✅ |
| ZTNA through the Connector | ✅ |
| Private Edge: tenant binding, signed offline cache, local flow log | ✅ |
| Workload Gateway (routed subnet, NAT, DNS divert, MSS clamp, kill switch) | ✅ |
| Admin portal (tenants, users, policy, private apps, SaaS apps, web categories, web inspection, infrastructure, admin tokens, audit, activity, security events) | ✅ |
| Tenant-scoped admin tokens: super-admin plus per-tenant admins ([ADR-0016](adr/0016-tenant-admin-tokens.md)) | ✅ |
| Admin audit log: every admin write, with its actor and result, hash-chained and verifiable ([ADR-0028](adr/0028-audit-hash-chain.md)) | ✅ |
| Pinned control URL for enrollment QR codes (`GET /v1/admin/info`), policy ETags against lost updates | ✅ |
| Web and SaaS control without decryption: TLS SNI / HTTP Host enforcement, SaaS catalog, app discovery ([ADR-0017](adr/0017-web-saas-control-sni.md)) | ✅ |
| Opt-in TLS inspection: URL rules (path, method), request header injection, bypass list, HTTP/2 ([ADR-0018](adr/0018-tls-inspection.md), [ADR-0023](adr/0023-http2-inspected-path.md)) | ✅ |
| DLP on uploads: card numbers, IBANs, tax codes, private keys, custom patterns ([ADR-0019](adr/0019-dlp-request-bodies.md)) | ✅ |
| Malware scanning of uploads and file downloads with ClamAV ([ADR-0020](adr/0020-malware-scanning.md)) | ✅ |
| DLP inside Office, PDF and ZIP files, and on file downloads ([ADR-0021](adr/0021-dlp-documents-downloads.md)) | ✅ |
| Web categories from the public UT1 list, enforced on DNS and SNI ([ADR-0022](adr/0022-web-categories-ut1.md)) | ✅ |
| DLP on legacy Office (.doc/.xls/.ppt), RTF and images with OCR ([ADR-0024](adr/0024-dlp-legacy-office-ocr.md)) | ✅ |
| SafeSearch for Google, YouTube, Bing and DuckDuckGo, with bypass protection ([ADR-0025](adr/0025-safesearch.md)) | ✅ |
| DLP on scanned PDFs (OCR) and PDFs with CID fonts ([ADR-0026](adr/0026-pdf-structure-cid-images.md)); brotli and zstd bodies | ✅ |
| Roles inside a tenant: admin, policy-editor, viewer ([ADR-0027](adr/0027-tenant-roles.md)) | ✅ |
| DLP exact data match and document fingerprints ([ADR-0029](adr/0029-dlp-exact-data-match.md)) | ✅ |
| OIDC for the portal, cloud GENEVE ingress for the gateway | 🗺️ planned |

## Roadmap

1. **SWG and CASB, next slice:** opt-in TLS interception with tenant CAs (URL paths, tenant restrictions), then DLP.
2. Roles inside a tenant, OIDC sign-in for the portal, and audit shipping to an append-only store.
3. Control Plane `GET /v1/admin/info` (pinned control URL for the portal's enrollment QR) and policy ETags.
4. Policy language decision ([ADR-0005](adr/README.md), proposed).
5. Workload Gateway for the cloud: GENEVE ingress, metadata-based identity, per-workload flows.

## Licence

Copyright 2026 The OpenSASE Authors. Licensed under the
[Apache License, Version 2.0](https://github.com/yuky2020/opensase/blob/main/LICENSE). No CLA is
required: contributions are accepted under the same licence.
