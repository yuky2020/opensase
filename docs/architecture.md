# Architecture

This page describes how the parts of OpenSASE fit together, for engineers and operators. For a
short introduction, read [How it works](how-it-works.md).

## Components

| Component | Runs where | Role |
|---|---|---|
| [**Client**](components/client.md) | Android, Windows and Linux devices | Sends the device's traffic to an Edge, applies the on-device firewall, reports device posture |
| [**Edge**](components/edge.md) | Servers of the operator | Ends the tunnels and applies the policy: firewall, DNS, web security, DLP, private apps, egress |
| **Private Edge** | A tenant's own premises | The same Edge program bound to one tenant. It can start without the Control Plane from a signed cache ([ADR-0014](adr/0014-private-edge.md)) |
| [**Control Plane**](components/control-plane.md) | One server, or several with PostgreSQL | Tenants, identity, certificates, policy, logs, API and [admin portal](components/admin-portal.md) |
| [**Connector**](components/connector.md) | Next to private apps | Connects out to the Edges and opens connections to the published apps and internal DNS servers |
| [**Branch Connector**](components/branch-connector.md) | An office | Gateway of a site: routed or NAT, optional standby pair, one or two Internet lines |
| [**Workload Gateway**](components/workload-gateway.md) | A server subnet or cloud network | Sends the traffic of servers through the Edge, without a client on each |
| [**Isolation node**](operations/isolation-nodes.md) | A Linux host of the operator | Runs disposable browsers for isolated sites |

## Principles

1. **Every flow is checked** against the user, the device, the destination and the context.
2. **Connectors only connect out.** Private networks need no inbound port.
3. **The Edge is not assumed to be in the company network.** Whoever needs to reach internal
   systems installs a Connector.
4. **Control and traffic are separate.** The Control Plane never carries user traffic, and Edges and
   clients keep working with the last policy when it is unreachable.
5. **Policy is compiled centrally and evaluated locally.** The Control Plane signs a policy snapshot
   for each device; client and Edge evaluate it without a request per flow. Only `ask` rules need a
   decision from the Control Plane.
6. **Short-lived identities.** Every component enrols with a one-time key and gets a certificate
   from its tenant's CA.
7. **Tenants are separate** in every object, certificate, log line and policy.
8. **Post-quantum only.** Every key exchange is hybrid (`X25519MLKEM768`), with no classic fallback
   ([ADR-0002](adr/0002-client-tunnel-wireguard-pq-psk.md)).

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

## Technology

| Area | Choice |
|---|---|
| Control Plane, Edge, Connectors, client core | Go, one repository |
| Client tunnel | WireGuard with a post-quantum pre-shared key; over TLS when UDP is blocked ([ADR-0056](adr/0056-wireguard-over-tls-443.md)) |
| Connector to Edge | Post-quantum mutual TLS with HTTP/2, opened by the Connector ([ADR-0013](adr/0013-ztna-connector.md)) |
| Policy | JSON rules, compiled and signed by the Control Plane ([ADR-0005](adr/0005-policy-language.md), [reference](reference/policy.md)) |
| Database | SQLite for one server, PostgreSQL for several ([ADR-0033](adr/0033-postgresql-and-replicas.md)) |
| Admin portal and client apps | Flutter |
| Deployment | Container images, Helm charts, Linux packages, Windows installer, Android APK |

The [decisions (ADRs)](adr/README.md) explain why each choice was made. The repository layout is in
[Development setup](development.md#repository-layout).
