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

Two kinds of connections. **Thick arrows carry user traffic**, always inside a post-quantum
tunnel (WireGuard with an `X25519MLKEM768` PSK, or PQ mTLS for Connectors). **Dashed arrows are
control traffic**: HTTPS with `X25519MLKEM768`, never user traffic. Arrows start at the side that
opens the connection.

### User traffic

```mermaid
flowchart TB
    subgraph Clients["User devices"]
        D1["Device<br/>Android · Windows · Linux"]
        D2["Peer device<br/>same tenant"]
    end
    subgraph Sites["Sites & workloads"]
        LAN["Branch LAN"] ==> BC["Branch Connector<br/>NAT or routed · 1 or 2 uplinks"]
        WL["Workloads"] ==> GW["Workload Gateway<br/>IPv4/IPv6 · GENEVE"]
    end
    subgraph Edge["Edge · Public or Private"]
        FW["Firewall · DNS · IPS<br/>country / ASN"]
        SWG["TLS inspection · SWG<br/>DLP · ClamAV · OCR"]
        ZTNA["ZTNA broker<br/>TCP & UDP"]
        Egress["Dedicated / shared<br/>egress IPs"]
    end
    E2["Other Edge"]
    Conn["Connector<br/>outbound only"]
    Apps[("Private apps")]
    Net(("Internet / SaaS"))

    D1 == "PQ WireGuard" ==> FW
    D2 == "PQ WireGuard" ==> FW
    D1 == "direct link (optional)" ==> D2
    BC == "PQ WireGuard" ==> FW
    GW == "PQ WireGuard" ==> FW
    FW ==> SWG ==> Egress ==> Net
    FW ==> ZTNA
    Conn == "PQ mTLS" ==> ZTNA
    Conn ==> Apps
    FW == "backbone · PQ WireGuard" ==> E2
```

- Every device, Branch Connector and Workload Gateway has **one** tunnel to one Edge. Traffic
  between devices and sites goes through the Edge, which checks the mesh rules
  ([ADR-0034](adr/0034-device-mesh.md), [ADR-0053](adr/0053-reach-hosts-in-a-site.md)); two
  devices that can reach each other directly (same LAN or simple NAT) may use a direct link
  instead.
- When the two ends use different Edges, the Edges forward the traffic over the backbone and the
  receiving Edge checks it again ([ADR-0050](adr/0050-edge-backbone.md)).
- **ZTNA (private apps):** Client → nearest Edge → policy check → Edge stitches the flow onto
  an existing outbound tunnel from a Connector that can reach the app → app.
  Apps are addressed by FQDN; the Client resolves them to synthetic IPs (DNS interception).
- **Internet/SaaS:** Client or Workload Gateway → Edge → SWG (TLS inspection optional) →
  URL/category/CASB/DLP policy → egress.
- **Workloads:** Workload Gateway routes VPC egress (via cloud route tables / GWLB GENEVE) into Edge.

### Control

```mermaid
flowchart LR
    D["Devices · Branch Connectors<br/>Workload Gateways"]
    Conn["Connectors"]
    E["Edges"]
    subgraph CP["Control Plane"]
        API["API · admin portal · PKI<br/>signed policy snapshots"]
        DB[("SQLite / PostgreSQL")]
    end
    IdP["Identity Provider<br/>OIDC / SAML"]
    SIEM["SIEM (syslog TLS)<br/>or webhook"]
    Geo["DB-IP country / ASN"]
    Rel["GitHub Releases"]

    D -. "enrol · signed policy · update notices" .-> API
    D -. "tunnel key exchange" .-> E
    Conn -. "enrol · config" .-> API
    E -. "mTLS · peers · locations · flow logs" .-> API
    API --- DB
    API -. "portal · SSO · step-up" .-> IdP
    API -. "log export" .-> SIEM
    API -. "weekly download" .-> Geo
    D -. "signed Windows update" .-> Rel
```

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
