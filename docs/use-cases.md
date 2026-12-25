# Use cases

This page walks through common ways organisations deploy OpenSASE 1.1, from securing remote workers and branch offices to integrating identity providers, SIEM log pipelines, and high-availability clusters. Each section pairs a short summary with a diagram of the exact components, protocols, and endpoints involved.

## 1. Remote worker reaches the Internet safely

Remote employees on Android, Windows, or Linux often work from untrusted Wi-Fi or mobile networks where malicious domains and DNS tampering are common. The OpenSASE client steers all traffic through a post-quantum WireGuard tunnel (`X25519MLKEM768` PSK) with a fail-closed kill switch on desktop clients. The Edge resolver (`100.64.0.1`) blocks known malware lists, UT1 web categories, and bypass attempts over DoT or DoH, while the Edge firewall and hostname check enforce the tenant's signed Policy Snapshot before egress.

```mermaid
flowchart LR
    Dev["Android · Windows · Linux<br/>on-device firewall & kill switch"]

    subgraph Edge["OpenSASE Edge"]
        DNS["Edge DNS resolver (100.64.0.1)<br/>blocklists · UT1 categories · SafeSearch"]
        FW["Edge firewall & SNI/Host check"]
        NAT["Egress NAT"]
    end

    CP["Control Plane<br/>signed snapshots · /v1/edge/categories"]

    Dev -- "PQ WireGuard (UDP 51820)" --> DNS
    Dev -- "PQ WireGuard (UDP 51820)" --> FW
    DNS -- "Blocked / DoT / DoH" --> Block1["NXDOMAIN / drop"]
    DNS -- "Allowed" --> UpDNS(("Upstream DNS"))
    FW -- "Blocked" --> Block2["Drop / TCP RST"]
    FW -- "Allowed" --> NAT --> Net(("Internet"))
    Dev -. "POST /v1/session (TCP 8443)" .-> Edge
    Dev -. "GET /v1/snapshot" .-> CP
    Edge -. "GET /v1/edge/peers & categories" .-> CP
```

Read more: [DNS management](admin/dns.md), [DNS security](operations/dns-security.md), [Policy editor](admin/policy.md), [FWaaS](components/fwaas.md), [ADR-0002](adr/0002-client-tunnel-wireguard-pq-psk.md), [ADR-0022](adr/0022-web-categories-ut1.md).

## 2. Remote worker opens an internal web app

Remote staff need access to internal web applications hosted in a private data centre or VPC without opening inbound firewall ports or exposing the whole internal subnet. An outbound-only Connector maintains a post-quantum mTLS broker link (`TCP 8444`, inverted HTTP/2) to each Edge, while the Edge answers entitled private app names with synthetic IP addresses (`100.96.0.0/12` or `fd7a:5a5e:5::/96`). Both the Edge and the Connector verify entitlement against their signed policy and configuration before bridging the TCP stream with `POST /v1/dial`.

```mermaid
sequenceDiagram
    participant C as Client device
    participant E as Edge
    participant K as Connector
    participant A as Internal web app

    K->>E: Outbound PQ mTLS TCP 8444 (ALPN opensase-broker/1)
    Note over E,K: Inverted HTTP/2 channel (Edge is client, Connector is server)

    C->>E: DNS query for intranet.corp.internal
    E-->>C: Synthetic IP 100.96.0.5 (from 100.96.0.0/12)

    C->>E: TCP SYN to 100.96.0.5 port 443 over PQ WireGuard
    E->>E: REDIRECT to TCP 15001, verify PrivateAppAccess in snapshot
    E->>K: HTTP/2 POST /v1/dial (X-Opensase-Target intranet.corp.internal:443)
    K->>K: Verify name and port in ConnectorConfig.Apps
    K->>A: TCP dial intranet.corp.internal port 443
    K-->>E: 200 OK (full-duplex byte stream)
    E-->>C: TCP connection bridged
```

Read more: [Private apps](admin/private-apps.md), [Connector](components/connector.md), [ADR-0013](adr/0013-ztna-connector.md).

## 3. Internal UDP service through the Connector

Teams often run internal UDP services—such as private DNS resolvers, VoIP gateways, RADIUS, or NTP—inside networks that must remain closed to inbound connections. A private app can publish `udpPorts` alongside or instead of TCP ports; the Edge intercepts UDP packets addressed to synthetic app IPs via `TPROXY` (`UDP 15002`) and verifies the device's entitlement. Each UDP flow opens an HTTP/2 `POST /v1/dial-udp` stream over the Connector's existing outbound link, carrying datagrams framed with a 2-byte big-endian length prefix up to 8192 bytes.

```mermaid
sequenceDiagram
    participant C as Client device
    participant E as Edge
    participant K as Connector
    participant U as Internal UDP service

    K->>E: Outbound PQ mTLS TCP 8444 (inverted HTTP/2)

    C->>E: DNS query for voice.corp.internal
    E-->>C: Synthetic IP 100.96.0.8 (from 100.96.0.0/12)

    C->>E: UDP datagram to 100.96.0.8 port 5060 over PQ WireGuard
    E->>E: TPROXY to UDP 15002, verify PrivateAppAccessUDP
    E->>K: HTTP/2 POST /v1/dial-udp (2-byte length-framed datagrams)
    K->>K: Verify name and UDP port in ConnectorConfig.Apps
    K->>U: Send UDP datagram to internal service
    U-->>K: UDP reply datagram
    K-->>E: Length-framed reply datagram on HTTP/2 stream
    E-->>C: Transparent UDP reply from 100.96.0.8
```

Read more: [Connector](components/connector.md), [Edge](components/edge.md), [Private apps](admin/private-apps.md), [ADR-0049](adr/0049-connector-udp.md).

## 4. Branch office without a client on every host

Branch offices, retail stores, and labs contain printers, IoT equipment, guest networks, and servers that cannot run an endpoint client. A single Branch Connector sits as the LAN gateway and forwards subnet traffic over a post-quantum WireGuard tunnel with a fail-closed kill switch, running in NAT mode or routed mode. In routed mode, real LAN source IP addresses are preserved so the Edge can enforce per-host source rules (`srcCidrs`) and record per-host flows for both Internet egress and private apps.

```mermaid
flowchart LR
    subgraph LAN["Branch LAN"]
        H1["Workstations & servers"]
        H2["Printers & IoT hosts"]
    end

    BC["Branch Connector<br/>NAT or routed mode<br/>fail-closed kill switch"]

    subgraph Edge["OpenSASE Edge"]
        FW["Firewall & DNS<br/>per-host srcCidrs rules"]
        SWG["SWG / TLS inspection"]
        ZTNA["ZTNA broker (TCP & UDP)"]
    end

    CP["Control Plane<br/>enrol · snapshots · routes"]
    Conn["Connector<br/>outbound PQ mTLS"] -- "TCP & UDP" --> Apps[("Private apps")]

    H1 --> BC
    H2 --> BC
    BC -- "PQ WireGuard (UDP 51820)" --> FW
    BC -. "mTLS · snapshots" .-> CP
    FW --> SWG --> Net(("Internet / SaaS"))
    FW --> ZTNA
    ZTNA <-- "HTTP/2 broker" --> Conn
```

For branch high availability, deploy two Branch Connectors on separate Linux hosts in the same site sharing a VRRP virtual IP (`keepalived`) as the LAN default gateway. Both connectors keep their tunnels up to the Edge; if the active connector or its tunnel fails (`/healthz`), the standby takes over the virtual IP in about 3 seconds and calls `POST /v1/site/active` to move routed site subnets to itself.

```mermaid
flowchart LR
    LAN["Branch LAN hosts<br/>default gateway = VRRP VIP"]
    VIP(("Shared VRRP VIP<br/>e.g. 192.168.10.1/24"))

    subgraph Pair["Active/standby Branch Connectors (two hosts)"]
        A["Primary connector (Active)<br/>keepalived priority 150<br/>holds VIP & site routes"]
        B["Backup connector (Standby)<br/>keepalived priority 100<br/>monitors /healthz & peer"]
    end

    E["OpenSASE Edge"]
    CP["Control Plane<br/>site routes (last claim wins)"]

    LAN --> VIP
    VIP -->|"Normal path"| A
    VIP -.->|"Failover (~3 s) when Active fails"| B
    A <-->|"VRRP multicast / unicast"| B
    A -->|"PQ WireGuard (active routes)"| E
    B -.->|"PQ WireGuard (standby tunnel)"| E
    B -.->|"POST /v1/site/active on MASTER"| CP
    CP -.->|"GET /v1/edge/peers (route move)"| E
```

Read more: [Branch Connector](components/branch-connector.md), [Workload Gateway](components/workload-gateway.md), [ADR-0040](adr/0040-branch-connector-packaging.md), [ADR-0041](adr/0041-branch-sites-ha-per-host-policy.md).

## 5. Server subnet or cloud VPC

Infrastructure teams need consistent DNS filtering, egress firewall rules, and ZTNA access for servers, VMs, and containers without managing an agent on every workload. The Workload Gateway (`opensase-client -gateway`) accepts directly routed subnet traffic or GENEVE-encapsulated packets (`UDP 6081`) from a cloud gateway load balancer through its `osase-gnv` interface while exposing `GET /healthz` (`:8080`) for load-balancer health probes. It diverts workload DNS (port 53) to the Edge resolver (`100.64.0.1`), clamps TCP MSS, and forwards traffic fail-closed over PQ WireGuard in NAT or routed mode.

```mermaid
flowchart LR
    subgraph VPC["Cloud VPC / server subnet"]
        W1["Cloud workloads"] --> GWLB["Cloud Gateway LB"]
        W2["Directly routed<br/>server subnet"]
    end

    GW["Workload Gateway<br/>osase-gnv TUN · NAT or routed<br/>DNS divert · kill switch"]

    subgraph Edge["OpenSASE Edge"]
        FW["Firewall · DNS (100.64.0.1)<br/>SWG · ZTNA broker"]
    end

    CP["Control Plane<br/>service user · device routes"]
    Conn["Connector<br/>outbound PQ mTLS"] --> Apps[("Private apps")]

    GWLB -- "GENEVE (UDP 6081)<br/>healthz (HTTP 8080)" --> GW
    W2 -- "Default route" --> GW
    GW -- "PQ WireGuard (UDP 51820)" --> FW
    GW -. "mTLS · snapshots" .-> CP
    FW --> Net(("Internet / SaaS"))
    FW <-- "HTTP/2 broker" --> Conn
```

Read more: [Workload Gateway](components/workload-gateway.md), [ADR-0015](adr/0015-workload-gateway-mvp.md).

## 6. On-premises Edge for one tenant

Sites with strict data-residency rules, low-latency local breakout, or unreliable WAN links must keep enforcing policy even when the cloud Control Plane cannot be reached. A Private Edge runs the standard Edge binary bound to a single tenant (`-tenant`) and caches its signed PKI bundle, peer feed (`state.json`), web categories (`categories.cache`), and inspection intermediate (`inspect-<tenant>.cache`) in `-state-dir`. During a Control Plane outage, the Private Edge can start from its verified local cache, keep serving enrolled devices and local Connectors, and record flows to a rotating local JSONL file (`-flow-log`).

```mermaid
flowchart LR
    Dev["On-premises devices"]

    subgraph PE["Private Edge (single tenant)"]
        DP["Firewall · DNS · SWG · ZTNA"]
        Cache["Signed local cache<br/>state.json · categories · inspect CA"]
        Log["Local flow log<br/>(flows.jsonl)"]
    end

    Conn["Local Connector<br/>outbound PQ mTLS"] --> Apps[("On-prem apps")]
    CP["Remote Control Plane<br/>(may be unreachable)"]

    Dev -- "PQ WireGuard (UDP 51820)" --> DP
    DP --> Local(("Local breakout / LAN"))
    DP <-- "HTTP/2 broker" --> Conn
    DP --- Cache
    DP --> Log
    PE -. "Sync when reachable<br/>tenant-scoped peers & flows" .-> CP
```

Read more: [Edge](components/edge.md), [ADR-0014](adr/0014-private-edge.md).

## 7. Device-to-device access (mesh)

Engineers and support staff sometimes need SSH, remote desktop, or file sharing directly between enrolled devices without opening host ports to untrusted networks. Device-to-device traffic is off by default and enabled per direction, protocol, and port with `mesh.rules`, using stable tunnel IPs and `<device>.<user>.<zone>` DNS names. By default flows relay through the Edge; when `mesh.directLinks` is enabled, devices discover candidates through the Control Plane, derive a PQ WireGuard PSK over TCP `meshPort+1` (`ALPN opensase-mesh/1`), and connect directly over UDP `51821` while falling back to the Edge if no handshake completes in 5 seconds.

```mermaid
sequenceDiagram
    participant A as Device A (smaller ID)
    participant CP as Control Plane
    participant E as Edge
    participant B as Device B

    A->>CP: POST /v1/mesh/candidates and GET /v1/mesh/peers
    B->>CP: POST /v1/mesh/candidates and GET /v1/mesh/peers

    alt mesh.directLinks enabled and candidate reachable
        A->>B: TCP meshPort+1 PQ mTLS (ALPN opensase-mesh/1)
        Note over A,B: Derive direct WireGuard PSK from TLS exporter
        A->>B: Direct WireGuard UDP 51821 (B enforces MeshInbound)
    else Direct links off or no handshake within 5 s
        A->>E: PQ WireGuard traffic to B tunnel IP
        E->>E: Check B MeshInbound rules in snapshot
        E->>B: Forward over PQ WireGuard
    end
```

Read more: [Device mesh (admin)](admin/mesh.md), [Device mesh (operations)](operations/mesh.md), [DNS security](operations/dns-security.md), [ADR-0034](adr/0034-device-mesh.md).

## 8. Onboarding with single sign-on

Organisations want employees to enrol laptops and phones using their existing corporate directory login, while keeping QR codes and provisioning keys for kiosks, servers, and tenants without an identity provider. With OIDC or SAML configured, the client opens `/v1/enroll/oidc/{tenant}/start` (automatically redirecting to `/v1/enroll/saml/{tenant}/start` for SAML tenants), authenticates at the identity provider, and receives a 5-minute single-use provisioning key via a loopback URL on desktop or `opensase://enroll` on Android. The client generates a fresh key pair and CSR, exchanges the provisioning key at `POST /v1/enroll` for a 24-hour device certificate signed by the tenant CA, and downloads its first signed Policy Snapshot.

```mermaid
sequenceDiagram
    participant D as Device (Android / Desktop)
    participant IdP as Identity Provider (OIDC / SAML)
    participant CP as Control Plane

    alt SSO enrolment (OIDC or SAML)
        D->>CP: GET /v1/enroll/oidc/{tenant}/start (or /saml/)
        CP-->>D: Redirect to IdP sign-in
        D->>IdP: User authenticates
        IdP-->>CP: OIDC callback or SAML POST /acs
        CP-->>D: Redirect with 5-min key (127.0.0.1 or opensase://enroll)
    else Provisioning key or Android QR code
        Note over D: Scan QR code or read key file + pinned root CA
    end

    Note over D: Generate ECDSA P-256 key pair and CSR
    D->>CP: POST /v1/enroll (provisioning key + CSR)
    CP-->>D: 24h device cert (tenant CA) + trust bundle
    D->>CP: GET /v1/snapshot (mTLS)
    CP-->>D: First signed Policy Snapshot
```

Read more: [Onboarding](admin/onboarding.md), [Users, sign-in and provisioning](operations/identity.md), [Android client](user/android.md), [Windows client](user/windows.md), [Linux client](user/linux.md), [ADR-0031](adr/0031-portal-oidc-sign-in.md), [ADR-0047](adr/0047-saml.md).

## 9. Sensitive app needs a recent sign-in

Because device certificates renew automatically every 24 hours, long-lived devices can remain connected long after a user last proved their identity. Adding `authMaxAge` (at least 300 seconds) to an allow rule compares the current time against `Snapshot.AuthAt` on both the Client and the Edge; when the sign-in is stale or absent, the flow evaluates to `ask` (`stepup:<rule id>`) and is blocked. The client app displays a re-authentication banner, calls `POST /v1/device/reauth` for a forced IdP sign-in (OIDC `prompt=login` and `max_age=0`, or SAML `ForceAuthn`), and receives a freshly compiled snapshot with an updated `AuthAt`.

```mermaid
sequenceDiagram
    participant D as Client app
    participant E as Edge
    participant CP as Control Plane
    participant IdP as Identity Provider

    D->>E: Flow to sensitive app (AuthAt older than authMaxAge)
    Note over D,E: Evaluates to ask (stepup:rule-id), flow blocked
    Note over D: Banner prompts user to sign in again

    D->>CP: POST /v1/device/reauth (mTLS, ReturnTo)
    CP-->>D: Forced-login IdP URL (max_age=0 / ForceAuthn)
    D->>IdP: User completes fresh sign-in
    IdP-->>CP: Callback (verify device owner and auth time)
    CP-->>D: Redirect ReturnTo?result=ok&code=...
    D->>CP: POST /v1/device/reauth/complete (mTLS, code)
    CP->>CP: Update Snapshot.AuthAt and re-sign snapshot
    CP-->>D: Wake /v1/snapshot
    CP-->>E: Updated snapshot via /v1/edge/peers
    D->>E: Retry flow to sensitive app (allowed)
```

Read more: [Policy editor](admin/policy.md), [Users, sign-in and provisioning](operations/identity.md), [ADR-0048](adr/0048-step-up-auth.md).

## 10. Only healthy devices get full access

Security teams want to keep outdated, unencrypted, or unlocked endpoints away from corporate resources until the user fixes the issue. Clients periodically send advisory posture signals (`osVersion`, `clientVersion`, `diskEncryption`, `screenLock`, `firewall` on Windows, `managed`, and `bootTime`) to `POST /v1/posture` over mTLS. When a device fails the tenant's `PosturePolicy` and `posture.restrict` is enabled, the Control Plane pushes a restricted signed snapshot that drops private apps and mesh access, allows only DNS, the Control Plane, and `remediationDomains`, and lists `PostureFailing` so the app guides remediation.

```mermaid
flowchart LR
    Dev["Client device<br/>collects OS & security signals"] -- "POST /v1/posture (mTLS)" --> CP["Control Plane<br/>evaluates PosturePolicy"]
    CP --> Check{"All checks<br/>pass?"}
    Check -- "Yes" --> Full["Normal signed snapshot<br/>rules · private apps · mesh"]
    Check -- "No (restrict on)" --> Rest["Restricted signed snapshot<br/>default block · PostureFailing"]
    Full -. "/v1/snapshot & /v1/edge/peers" .-> Enf["Client & Edge enforcement"]
    Rest -. "/v1/snapshot & /v1/edge/peers" .-> Enf
    Rest --> Rem["Reachable only: DNS · Control Plane<br/>and remediationDomains"]
```

Read more: [Device posture (admin)](admin/posture.md), [Device posture (operations)](operations/posture.md), [Android client](user/android.md), [ADR-0035](adr/0035-device-posture.md).

## 11. Stop data leaks in uploads

Organisations must prevent sensitive data—such as payment cards, IBANs, tax codes, private keys, customer tables, or confidential documents—and malware from crossing HTTP/HTTPS uploads or downloads. With opt-in TLS inspection enabled (`web.inspect`), devices trust the tenant's inspection root while each Edge obtains a 7-day inspection intermediate (`POST /v1/edge/inspection-ca`) and keyed 64-bit exact-data-match hash datasets (`GET /v1/edge/dlp-datasets`). On the inspected path (`TCP 15002`, with QUIC refused to force TCP), the Edge scans payloads with ClamAV (`:3310`) or an ICAP server (`:1344`), extracts text from documents and images via isolated `ocrd` (`:8090`), evaluates DLP rules, and blocks violations with HTTP 403 while logging only metadata.

```mermaid
flowchart LR
    Admin["Tenant admin"] -- "PUT .../dlp-datasets/{name}" --> CP["Control Plane<br/>64-bit keyed HMACs only<br/>tenant inspection root"]
    Dev["Device<br/>(trusts inspection root)"] -- "HTTPS upload (TCP 443)" --> TLS["Edge TLS inspection<br/>TCP 15002 · 7-day intermediate"]
    TLS --> AV["Malware scan<br/>ClamAV (:3310) / ICAP (:1344)"]
    AV --> DLP["DLP engine<br/>detectors · RE2 · EDM hashes"]
    DLP <-. "images & scanned PDFs" .-> OCR["Isolated OCR<br/>(ocrd :8090)"]
    CP -. "POST /v1/edge/inspection-ca<br/>GET /v1/edge/dlp-datasets" .-> TLS
    DLP -- "Violation" --> Blk["HTTP 403 block<br/>counts logged, never data"]
    DLP -- "Clean" --> Up["Upstream TLS"] --> Web(("Web / SaaS"))
```

Read more: [Web and SaaS security](admin/web-security.md), [SWG](components/swg.md), [DLP](components/dlp.md), [ADR-0018](adr/0018-tls-inspection.md), [ADR-0019](adr/0019-dlp-request-bodies.md), [ADR-0020](adr/0020-malware-scanning.md), [ADR-0024](adr/0024-dlp-legacy-office-ocr.md), [ADR-0029](adr/0029-dlp-exact-data-match.md).

## 12. Control SaaS use and shadow IT

Security teams need to see which cloud applications employees actually use, block unsanctioned SaaS apps without deploying decryption certificates, and restrict approved SaaS logins to corporate tenants. The Control Plane compiles `TenantPolicy.saas` into DNS blocklists and tags every stored flow with its catalog `saasApp` for discovery in the admin portal. Without decryption, the Edge blocks SaaS apps on DNS and on the TLS SNI or HTTP Host of every TCP flow; when TLS inspection is enabled, it also injects tenant restriction headers (`web.headers`) and enforces path and method rules (`web.rules`).

```mermaid
flowchart LR
    Dev["Client device"] -- "DNS & TCP flows" --> Check["Edge DNS & SNI/Host check<br/>(no decryption needed)"]
    Check -- "Blocked SaaS app / category" --> Blk["NXDOMAIN / TCP RST"]
    Check -- "Allowed (inspect on)" --> Insp["Edge TLS inspection<br/>web.headers & web.rules"]
    Insp -- "Tenant restriction header" --> SaaS(("SaaS apps"))
    Check -- "Allowed (inspect off)" --> SaaS
    Check -. "POST /v1/flows" .-> CP["Control Plane<br/>tags FlowRecord.SaaSApp"]
    CP --> Portal["Admin portal<br/>SaaS discovery & block switches"]
```

Read more: [Web and SaaS security](admin/web-security.md), [CASB](components/casb.md), [SWG](components/swg.md), [ADR-0017](adr/0017-web-saas-control-sni.md), [ADR-0018](adr/0018-tls-inspection.md).

## 13. Block traffic to some countries or networks

Tenants often need firewall rules that block or restrict traffic by destination country (`match.countries`) or autonomous system number (`match.asns`) without maintaining huge CIDR lists by hand. Each Control Plane replica downloads the DB-IP Lite country and ASN CSV datasets weekly (IP geolocation by DB-IP), tags `FlowRecord.Country` on stored flows, and serves only the referenced country and ASN subsets to Edges at `GET /v1/edge/geo`. Devices do not download geolocation databases: when a rule with country or ASN criteria would otherwise match on a device, the device evaluates it to `ask` and queries `POST /v1/decide` on the Control Plane, while the Edge enforces the rule locally against its cached subset.

```mermaid
sequenceDiagram
    participant DBIP as DB-IP Lite CSVs
    participant CP as Control Plane
    participant E as Edge
    participant D as Client device

    DBIP->>CP: Weekly HTTPS download (country and ASN tables)
    E->>CP: GET /v1/edge/geo (referenced countries and ASNs, ETag)
    CP-->>E: Filtered IP range subset

    Note over D: Flow matches rule with countries or asns, returns ask
    D->>CP: POST /v1/decide (mTLS, Flow.DstIP)
    CP->>CP: Lookup DstIP in DB-IP tables and evaluate rule
    CP-->>D: Decision (block or allow + TTL)

    D->>E: Permitted flow transits Edge
    E->>E: Enforce country/ASN locally from cached subset
    E->>CP: POST /v1/flows (Control Plane tags FlowRecord.Country)
```

Read more: [FWaaS](components/fwaas.md), [Policy editor](admin/policy.md), [ADR-0044](adr/0044-geo-asn-criteria.md).

## 14. SaaS allowlist by source IP

Organisations sharing a public multi-tenant Edge often connect to external SaaS apps or partner APIs that allowlist traffic by source IP address. A super-admin assigns dedicated IPv4 and/or IPv6 egress addresses to a tenant on each Edge via `PUT /v1/admin/edges/{edge}/egress`, and the Control Plane delivers those mappings in `EdgePeers.Egress`. The Edge applies per-tenant `SNAT` rules in its `OPENSASE-EGRESS` chain ahead of shared `MASQUERADE` for forwarded packets and binds `LocalAddr` for proxied web traffic and upstream DNS queries, while tenant admins view their egress addresses across all Edges via `GET /v1/admin/tenants/{t}/egress`.

```mermaid
flowchart LR
    SA["Super-admin"] -- "PUT /v1/admin/edges/{e}/egress" --> CP["Control Plane"]
    TA["Tenant admin"] -- "GET /v1/admin/tenants/{t}/egress" --> CP

    subgraph Edge["Public Edge"]
        T1["Tenant A traffic<br/>OPENSASE-EGRESS SNAT<br/>& proxy / DNS LocalAddr"]
        T2["Other tenants<br/>shared MASQUERADE"]
    end

    CP -. "GET /v1/edge/peers (Egress)" .-> Edge
    T1 -- "Dedicated IP (e.g. 198.51.100.10)" --> Allow(("SaaS with IP allowlist"))
    T2 -- "Shared Edge IP" --> Net(("Internet / SaaS"))
```

Read more: [Edge](components/edge.md), [Admin API](reference/admin-api.md), [ADR-0045](adr/0045-tenant-egress-ip.md).

## 15. Send logs to the SOC

Security operations teams need OpenSASE flow verdicts (firewall, DNS, web, DLP, and malware) and admin audit records delivered continuously to their own SIEM or webhook receiver. Each tenant can configure up to four export destinations (`/v1/admin/tenants/{t}/exports`) using RFC 5424 syslog over TLS 1.2+ (RFC 5425 octet-counting framing) or HTTPS NDJSON webhooks signed with `X-OpenSASE-Signature` (HMAC-SHA256). A shipper on the leader Control Plane replica polls per-destination cursors every 5 seconds with at-least-once delivery, exponential backoff on failure, and connect-time SSRF validation.

```mermaid
flowchart LR
    Src["Edges & devices"] -- "POST /v1/flows" --> DB[("Control Plane DB<br/>flows · admin_audit<br/>export_cursors")]
    Adm["Admin writes"] -- "audited" --> DB
    DB --> Ship["Leader Control Plane<br/>shipper (every 5 s, up to 500/batch)<br/>connect-time SSRF guard"]
    Ship -- "RFC 5424 over TLS 1.2+<br/>(RFC 5425 framing)" --> Syslog["SIEM (syslog TLS)"]
    Ship -- "HTTPS POST NDJSON<br/>X-OpenSASE-Signature (HMAC-SHA256)" --> Hook["Webhook receiver"]
```

Read more: [Observability](components/observability.md), [Activity, events and audit](admin/activity.md), [ADR-0042](adr/0042-log-export-siem.md).

## 16. Keep clients up to date

Because OpenSASE supports only the latest release, administrators need a dependable way to inform users about upgrades and keep Windows endpoints current without manual installer distribution. Each tenant's recommended version and optional local-time maintenance window (`PUT /v1/admin/tenants/{t}/client-updates`) are delivered in `GET /v1/edges` (`DeviceEdges.Update`), prompting a non-blocking notice on Android, Linux, and Windows. On Windows, the `opensased` service downloads `SHA256SUMS`, `SHA256SUMS.sigstore.json`, and the MSI from GitHub Releases (or an operator mirror), verifies the keyless release signature and SHA-256 digest, and runs a silent `msiexec` upgrade on demand or during the maintenance window.

```mermaid
sequenceDiagram
    participant Admin as Tenant admin
    participant CP as Control Plane
    participant Win as Windows service (opensased)
    participant Rel as GitHub Releases / mirror

    Admin->>CP: PUT /v1/admin/tenants/{t}/client-updates (version, window)
    Win->>CP: GET /v1/edges (mTLS)
    CP-->>Win: DeviceEdges.Update (version, releaseUrl, autoUpdate window)
    Note over Win: All apps show a non-blocking update notice
    Note over Win: User clicks Update now or maintenance window opens
    Win->>Rel: HTTPS GET SHA256SUMS, SHA256SUMS.sigstore.json, MSI
    Rel-->>Win: Signed checksums and MSI installer
    Win->>Win: Verify keyless signature and MSI SHA-256 checksum
    Win->>Win: Run silent msiexec upgrade and reconnect tunnel
```

An administrator can also ask chosen devices to update from the console. On Windows and Linux the user can wait up to 24 hours, then the update installs by itself; on Android the user starts it.

Read more: [How to manage client updates](kb/manage-client-updates.md), [Client](components/client.md), [Upgrading](operations/upgrade.md), [ADR-0043](adr/0043-client-updates.md), [ADR-0065](adr/0065-client-updates-from-the-console.md).

## 17. Admin delegation and audit

Growing teams need least-privilege access for auditors, policy editors, and automation scripts alongside tamper-evident proof of every administrative change. Tenant operators sign in through OIDC or SAML (mapping directory groups to `admin`, `policy-editor`, or `viewer` for 1-hour tokens) or use scoped `osa_` admin tokens, enforced by tenant-scope and role middleware that returns `404` across tenants and `403` on insufficient roles. Every admin write—including refused attempts—is appended to a SHA-256 hash-chained `admin_audit` log that super-admins can verify with `GET /v1/admin/audit/verify` and pin via its periodic head hash.

```mermaid
flowchart LR
    SA["Super-admin token"] --> MW["Control Plane<br/>tenant scope & role middleware"]
    SSO["Admin via OIDC / SAML<br/>(1h osa_ token)"] --> MW
    Tok["Scoped osa_ token<br/>admin · policy-editor · viewer"] --> MW

    MW -- "Other tenant" --> R404["HTTP 404"]
    MW -- "Role denied" --> R403["HTTP 403"]
    MW -- "Permitted" --> API["Tenant API & portal"]
    R403 --> Chain["Hash-chained admin_audit<br/>SHA-256(prev_hash + entry)"]
    API --> Chain
    SA -. "GET /v1/admin/audit/verify" .-> Chain
    Chain -. "head hash logged every 10 m" .-> Witness["External log / witness"]
```

Read more: [Users, sign-in and admin tokens](admin/identity.md), [Activity, events and audit](admin/activity.md), [ADR-0016](adr/0016-tenant-admin-tokens.md), [ADR-0027](adr/0027-tenant-roles.md), [ADR-0028](adr/0028-audit-hash-chain.md).

## 18. Privacy requests and retention

Organisations must respond to data subject access and erasure requests and avoid keeping personal network flow history longer than required. Tenant admins can export all data stored for a user (`POST /v1/admin/tenants/{t}/users/{u}/export`) or erase the user, devices, posture, flows, and experience samples in one transaction (`DELETE /v1/admin/tenants/{t}/users/{u}` or SCIM `DELETE /Users/{id}`), immediately cutting off the erased devices at every Edge. Tenants also configure per-tenant retention for flows and experience samples (`PUT /v1/admin/tenants/{t}/retention`, 1–365 days), pruned every 10 minutes by the leader while global audit logs remain retained for 365 days with `audit_anchor` preserving hash-chain verification.

```mermaid
flowchart LR
    Adm["Tenant admin / SCIM"] -- "POST .../users/{u}/export" --> CP["Control Plane"]
    CP -- "UserExport JSON (audited)" --> Adm
    Adm -- "DELETE .../users/{u}<br/>or SCIM DELETE" --> CP
    CP -- "Delete flows, experience,<br/>user & devices" --> DB[("Control Plane DB")]
    CP -. "wake peer sync" .-> Edge["Edges drop revoked devices"]
    Adm -- "PUT .../retention (1-365 d)" --> CP
    Leader["Leader maintenance loop<br/>(every 10 min)"] -- "prune expired flows &<br/>prefix audit via audit_anchor" --> DB
```

Read more: [Users, sign-in and admin tokens](admin/identity.md), [Backup and restore](operations/backup.md), [ADR-0036](adr/0036-user-data-export-and-erasure.md), [ADR-0039](adr/0039-per-tenant-retention.md).

## 19. High availability of the Control Plane and Edge failover

Production deployments need the Control Plane to survive replica restarts and client devices to stay connected if an Edge PoP becomes unavailable. Multiple Control Plane replicas run behind a load balancer against PostgreSQL—serializing writes with `pg_advisory_xact_lock`, waking long-polls across replicas with `LISTEN`/`NOTIFY`, sharing one PKI secret (`ca-kek.key` and signing keys), and electing a single leader for background jobs with takeover in about 15 seconds. Devices refresh their Edge list hourly via `GET /v1/edges`, pick the lowest-priority lowest-latency Edge, keep the same tunnel IP across Edges, fail over to the next Edge within about 30 seconds on an outage, and return after 5 minutes of stable service.

```mermaid
flowchart LR
    subgraph CPHA["Control Plane HA"]
        LB["Load balancer"] --> CP1["CP Replica 1 (Leader)<br/>retention · re-sign · export"]
        LB --> CP2["CP Replica 2 (Follower)<br/>leader takeover ~15 s"]
        CP1 -- "pg_advisory_xact_lock<br/>LISTEN / NOTIFY" --> PG[("PostgreSQL")]
        CP2 -- "pg_advisory_xact_lock<br/>LISTEN / NOTIFY" --> PG
        PKI["Shared PKI secret<br/>(ca-kek.key · keys)"] -.-> CP1
        PKI -.-> CP2
    end

    Dev["Client device<br/>same tunnel IP on every Edge"] -- "Primary PQ WireGuard" --> E1["Edge 1 (priority 0)"]
    Dev -. "Failover ~30 s<br/>return after 5 min" .-> E2["Edge 2 (priority 1)"]
    Dev -. "GET /v1/edges · /v1/snapshot" .-> LB
    E1 -. "peers · sessions" .-> LB
    E2 -. "peers · sessions" .-> LB
```

Read more: [Control Plane](components/control-plane.md), [Install on Kubernetes](kubernetes.md), [Upgrading](operations/upgrade.md), [Monitoring](operations/monitoring.md), [ADR-0033](adr/0033-postgresql-and-replicas.md).

## 20. Detect and block network attacks (IPS)

Organisations need signature-based detection and inline blocking for exploits and command-and-control patterns in forwarded tunnel traffic beyond DNS, firewall, and web inspection rules. Operators run optional Suricata sidecars (`suricata-ips` and `suricata-ids`) next to the Edge, and tenant admins select `off`, `detect`, or `prevent` in `TenantPolicy.IPS.Mode`. When a tenant has not set a mode, `detect` is the default. The Edge steers forwarded tunnel packets in `mangle/FORWARD` (`OPENSASE-IPS`) to `NFQUEUE` (inline verdict in `prevent` mode, failing open with `--queue-bypass` unless `-ips-fail-closed` is set) or to a second `NFQUEUE` with alert-only rules that always fails open (`detect` mode), reads EVE JSON alerts from `/run/opensase-ips/eve.sock`, maps each alert to its device, deduplicates it for 60 seconds, and ships it as a flow record (`layer: "ips"`, `ruleId: "ips:<sid>"`) to the Control Plane and the portal **Activity** page.

```mermaid
flowchart LR
    Dev["Client device"] -->|"PQ WireGuard (UDP 51820)"| EdgeIn["Edge (mangle/FORWARD)<br/>OPENSASE-IPS chain"]

    EdgeIn -->|"prevent: NFQUEUE (queue 0)"| SIPS["suricata-ips sidecar<br/>inline ET Open drop rules"]
    EdgeIn -.->|"detect: NFQUEUE (queue 1, bypass)"| SIDS["suricata-ids sidecar<br/>ET Open alert rules only"]

    SIPS -->|"Verdict: drop"| Blk["Packet dropped"]
    SIPS -->|"Verdict: accept"| Out(("Internet egress"))
    EdgeIn -->|"detect: forward continues"| Out

    SIPS -.->|"EVE JSON (/run/opensase-ips/eve.sock)"| EVE["Edge EVE reader<br/>maps tunnel IP · dedupe 60 s"]
    SIDS -.->|"EVE JSON (/run/opensase-ips/eve.sock)"| EVE
    EVE -->|"POST /v1/flows (layer: ips)"| CP["Control Plane<br/>flows DB & SIEM export"]
    CP --> Portal["Admin portal<br/>Activity (IPS alerts, ips:sid)"]
```

Read more: [Edge](components/edge.md#intrusion-prevention-suricata), [Activity, events and audit](admin/activity.md), [How to turn on intrusion prevention](kb/turn-on-intrusion-prevention.md), [ADR-0046](adr/0046-edge-ips.md).
