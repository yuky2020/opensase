# OpenSASE — Architecture Overview (draft v0.1)

Working name: **OpenSASE**. Status: pre-alpha. The first slices run end to end (see "What works today" on the [home page](index.md)); the sections below are the target design.

## Goal

An open-source SASE platform that can be self-hosted or run as a multi-tenant SaaS,
covering the same building blocks as commercial offerings (ZTNA, SWG, CASB, FWaaS, DLP)
with these deployable entities:

| Entity | Runs where | Role |
|---|---|---|
| **Client** | User endpoint (Win/macOS/Linux/iOS/Android) | Steers user traffic to the nearest Edge; posture checks; user identity |
| **Connector** | Customer DC / VPC, next to private apps | Dials *outbound* to Edges; exposes private apps without inbound ports |
| **Workload Gateway** | Customer VPC/VNet (workloads, not users) | Forwards workload-to-internet / workload-to-workload traffic into the fabric |
| **Edge (public)** | Provider PoPs | Multi-tenant data plane: ZTNA broker, SWG, FWaaS, inline CASB/DLP |
| **Private Edge** | Customer premises | Same Edge binary, single-tenant mode, local breakout, works if cloud is unreachable (cached policy) |
| **Control Plane** | Provider cloud (or self-hosted) | Tenants, identity, policy authoring/compilation, config distribution, enrollment PKI, logs, API/UI |

## Core design principles

1. **Zero trust, deny by default.** Every flow is authorized per user/device/app/context.
2. **Outbound-only connectors.** App/Workload Gateways never accept inbound connections.
3. **One Edge binary, many roles.** Public Edge, Private Edge and ZTNA broker are the same
   software with different config; reduces effort and drift.
4. **Control plane / data plane split.** Data plane keeps working on the last good policy
   snapshot when the control plane is unreachable.
5. **Policy compiled centrally, evaluated locally.** Policies are authored once, compiled into
   versioned, signed snapshots, pushed to Edges/Connectors, evaluated in-process (no RPC per flow).
6. **Strong workload identity.** Every component enrolls with a one-time token and gets a
   short-lived mTLS certificate (SPIFFE-style IDs) from the tenant CA.
7. **Multi-tenancy from day one.** Tenant ID in every object, cert, log line and policy snapshot.
8. **Quantum safe by default.** All key exchanges are hybrid (X25519 + ML-KEM-768). There is no classic-only downgrade (ADR-0002).
9. **Standards over invention.** WireGuard / MASQUE (HTTP/3 CONNECT-IP/UDP), OIDC/SAML, SCIM,
   OpenTelemetry, ICAP.

## Traffic flows

User devices (Android, Windows, and Linux), Branch Connectors, and Workload Gateways connect to Public or Private Edges over post-quantum WireGuard tunnels (`X25519MLKEM768` PSK), while the Control Plane manages PKI, signed policy snapshots, DB-IP country/ASN tables, client update notices, and the admin portal backed by SQLite or PostgreSQL. Edges enforce firewall, DNS, country/ASN, TLS inspection (SWG, DLP, ClamAV malware scanning, and OCR), dedicated per-tenant egress IPs, and TCP/UDP ZTNA brokering to outbound-only Connectors; the Control Plane integrates with an OIDC or SAML identity provider, exports logs to SIEM or webhooks, and Windows clients fetch signed updates from GitHub Releases.

```mermaid
flowchart LR
    subgraph Clients["User devices"]
        D1["Android · Windows · Linux"]
        D2["Peer device (same tenant)"]
    end
    subgraph Sites["Sites & workloads"]
        LAN["Branch LAN"] --> BC["Branch Connector<br/>NAT or routed"]
        GW["Workload Gateway<br/>IPv4/IPv6 · GENEVE"]
    end
    subgraph Edge["Edge (Public / Private)"]
        FW["Firewall · DNS · Geo/ASN"]
        SWG["TLS inspection · SWG<br/>DLP · ClamAV · OCR"]
        ZTNA["ZTNA broker (TCP & UDP)"]
        Egress["Dedicated / shared egress IPs"]
    end
    subgraph CP["Control Plane"]
        API["API · Admin portal · PKI<br/>Signed snapshots"]
        DB[("SQLite / PostgreSQL")]
    end
    IdP["Identity Provider<br/>OIDC / SAML"]
    SIEM["SIEM (syslog TLS)<br/>or webhook"]
    Geo["DB-IP country / ASN"]
    Rel["GitHub Releases"]
    Conn["Connector<br/>outbound only"] -- "TCP & UDP" --> Apps[("Private apps")]

    D1 -- "PQ WireGuard (X25519MLKEM768)" --> FW
    D2 -- "PQ WireGuard" --> FW
    D1 <-. "Direct mesh (mesh.directLinks)" .-> D2
    BC -- "PQ WireGuard" --> FW
    GW -- "PQ WireGuard" --> FW
    FW --> SWG --> Egress --> Net(("Internet / SaaS"))
    FW --> ZTNA
    ZTNA <-- "outbound PQ mTLS (TCP & UDP)" --> Conn
    Edge -. "mTLS · peers · geo · flows" .-> CP
    Clients -. "enrol · snapshots · updates" .-> CP
    D1 -. "signed Windows update" .-> Rel
    CP -. "portal · SSO · step-up" .-> IdP
    CP -. "log export" .-> SIEM
    Geo -. "weekly" .-> CP
    API --- DB
```

- **ZTNA (private apps):** Client → nearest Edge → policy check → Edge stitches the flow onto
  an existing outbound tunnel from a Connector that can reach the app → app.
  Apps are addressed by FQDN; the Client resolves them to synthetic IPs (DNS interception).
- **Internet/SaaS:** Client or Workload Gateway → Edge → SWG (TLS inspection optional) →
  URL/category/CASB/DLP policy → egress.
- **Workloads:** Workload Gateway routes VPC egress (via cloud route tables / GWLB GENEVE) into Edge.

## Proposed technology baseline (to be confirmed via ADRs)

| Area | Proposal | Alternatives |
|---|---|---|
| Language (control plane, edge, connectors) | Go | Rust for data-plane hot path later |
| Client tunnel | WireGuard (wireguard-go + gVisor netstack) with post-quantum hybrid PSK (ADR-0002) | MASQUE over QUIC (Phase 2 fallback) |
| Connector ↔ Edge | Outbound mTLS over HTTP/2 or QUIC, multiplexed streams | WireGuard |
| SWG proxy | Custom Go proxy (forward + transparent, TLS MITM) | Envoy + ext_authz |
| Policy language | OPA/Rego for authoring, compiled to Go decision tables | Cedar |
| Config distribution | gRPC streaming (xDS-like), NATS JetStream internally | etcd watch |
| Primary DB | PostgreSQL | — |
| Logs/analytics | ClickHouse via OpenTelemetry collector | OpenSearch |
| Identity | External IdP via OIDC/SAML + SCIM; Keycloak bundled for self-host | — |
| UI | React + TypeScript admin portal | — |
| Deployment | Kubernetes (Helm) for control plane & public edge; single binary/VM image for connectors & private edge | — |

## Repository layout (planned monorepo)

```
cmd/            edge, connector, workload-gateway, controlplane, client (CLI/daemon)
pkg/            tunnel, policy, pki, enroll, proxy, dns, telemetry, configbus
clients/        desktop (Go daemon + per-OS UI), mobile (Swift/Kotlin wrappers)
web/            admin portal
deploy/         helm, terraform (AWS/Azure/GCP), packer images
docs/           architecture, components, adr
```

See `docs/components/` for per-component specs and `docs/effort-estimate.md` for sizing.
