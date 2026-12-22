# Edge

## Purpose
The Edge is the primary data-plane component of OpenSASE, deployed across provider PoPs in public multi-tenant mode or on customer premises as a single-tenant Private Edge. It terminates WireGuard tunnels from Clients and Workload Gateways, terminates multiplexed mTLS tunnels from Connectors, and dynamically stitches ZTNA Microtunnels to private applications. Operating with in-process policy evaluation against locally cached, cryptographically signed Policy Snapshots, it enforces FWaaS, SWG, and inline CASB/DLP controls with sub-millisecond overhead. Even during prolonged Control Plane disconnects, it guarantees uninterrupted traffic forwarding, tenant isolation, and autonomous local breakout.

## Responsibilities
- Terminate inbound WireGuard tunnels from Clients and Workload Gateways with multi-tenant session segregation.
- Terminate inbound multiplexed mTLS connections (HTTP/2 or QUIC) from Connectors across diverse Connector Groups.
- Function as a high-performance ZTNA broker, dynamically stitching client connection requests into Microtunnels routed to healthy Connectors.
- Enforce FWaaS policies (Layer 3/4 stateful filtering, protocol validation, and geo-IP restrictions) on all transit traffic.
- Enforce SWG policies including domain/URL categorization, threat intelligence lookups, and selective TLS MITM inspection.
- Execute inline CASB controls (tenant restriction headers, SaaS cloud application activity enforcement) and invoke DLP inspections.
- Receive, cryptographically verify, and locally cache immutable Policy Snapshots pushed from the Control Plane via streaming gRPC.
- Maintain strict multi-tenant isolation across policy rule tables, connection state, memory pools, and dedicated per-tenant egress IP allocations.
- Support horizontal scaling behind L4 load balancers using consistent 5-tuple hashing to maintain WireGuard session affinity.
- Enable Anycast BGP announcements and GeoDNS routing for global PoP selection and automatic traffic migration.
- Operate in Private Edge mode for single tenants with local internet breakout and completely autonomous cached policy evaluation.
- Stream rich structured flow logs, security incident records, and performance metrics to the Control Plane via OpenTelemetry.

## Interfaces
| Peer | Protocol | Direction | Purpose |
|---|---|---|---|
| Client | WireGuard over UDP | Inbound | Client data-plane tunnel for steered application and internet traffic |
| Workload Gateway | WireGuard (or IPsec) over UDP | Inbound | Workload data-plane tunnel for cloud egress and ZTNA forwarding |
| Connector | HTTP/2 or QUIC over mTLS | Inbound | Multiplexed transport for Microtunnel stitching and application reachability |
| Control Plane | gRPC over mTLS | Outbound | Registration, Policy Snapshot synchronization, PKI distribution, telemetry export |
| Internet / SaaS Destinations | Native IP (TCP/UDP) | Outbound | Egress delivery for inspected internet and cloud application traffic |
| DLP Engine / ICAP Server | ICAP / gRPC | Outbound | Streaming content payload offloading for inline data loss prevention |
| External Identity Provider | HTTPS / OIDC (JWKS) | Outbound | Real-time cryptographic validation of end-user identity tokens |
| L4 Load Balancer (PoP) | TCP/UDP Probes / BGP | Bidirectional | Health check monitoring, Anycast routing, and flow distribution |

## Key design decisions
- **Binary architecture and deployment model**: Proposed: Single unified Go binary configurable via flags and environment variables to operate as a public multi-tenant edge or private single-tenant edge. Alternative: Multiple discrete specialized microservices (separate ZTNA broker binary, SWG proxy binary, and FWaaS packet filter).
- **Policy evaluation engine**: Proposed: In-process compiled Go decision tables generated from signed Policy Snapshots, executing evaluations without inter-process or network RPC latency. Alternative: Embedded Open Policy Agent (OPA) / Rego engine compiled to WebAssembly evaluated dynamically per flow.
- **Client tunnel termination stack**: Proposed: Userspace WireGuard (wireguard-go) integrated with optimized network ring buffers and direct tenant session mapping. Alternative: Linux kernel-space WireGuard combined with eBPF TC (traffic control) filters for packet classification.
- **SWG and TLS inspection engine**: Proposed: Custom high-performance Go forward proxy with selective TLS MITM based on policy categories, tenant intermediate CAs, and ALPN negotiation. Alternative: Embedded Envoy proxy managed via dynamic xDS configuration push.
- **PoP traffic distribution and clustering**: Proposed: BGP Anycast combined with ECMP routing to L4 load balancers (e.g., Maglev/IPVS) providing consistent 5-tuple session affinity. Alternative: GeoDNS routing directing clients directly to specific Edge IP addresses without Anycast.
- **Microtunnel stitching model**: Proposed: Userspace zero-copy pipe stitching between Client WireGuard streams and Connector multiplexed sessions. Alternative: Kernel-level socket splicing (splice/vmsplice) requiring host kernel access.

## Security considerations
- Multi-tenancy assurance: Tenant ID is embedded into every cryptographic certificate, memory context, routing table, and log line to prevent cross-tenant information disclosure.
- Egress IP segregation: Outbound internet traffic routes through dedicated per-tenant egress IP pools or strictly partitioned NAT gateways to prevent cross-tenant IP reputation contamination.
- TLS inspection security: Per-tenant intermediate CA private keys are kept strictly in memory with zero persistence to disk and protected against memory-dump extraction.
- Snapshot validation: Incoming Policy Snapshots must pass ed25519 signature checks against known Control Plane root keys before being committed to active memory.
- Multi-tenant resource quotas: Enforces hard limits per tenant for maximum concurrent sessions, bandwidth consumption, and buffer allocations to prevent noisy-neighbor denial of service.
- Ephemeral payload handling: Inspected plaintext data buffers during SWG/DLP processing are immediately overwritten in memory upon flow completion.

## Failure modes & HA
- **Node failure in PoP**: External L4 load balancer detects node failure within sub-second thresholds and redistributes WireGuard flows across surviving nodes; clients rekey seamlessly.
- **PoP-wide outage**: Anycast BGP routes withdraw automatically from upstream transit providers, causing global internet routing to divert client traffic to the nearest surviving PoP.
- **Control Plane disconnection**: Edge continues full forwarding and inspection operations indefinitely using its last valid cached Policy Snapshot; telemetry spools locally.
- **Connector disconnection**: If a Connector drops connection, active Microtunnels terminate with TCP resets, and new sessions dynamically route to alternate connectors in the group.
- **Private Edge disconnection**: Operates completely stand-alone on customer premises, performing local internet breakout and ZTNA brokering without internet connectivity.
- **Memory pressure / buffer exhaustion**: Enforces graceful flow shedding by rejecting new low-priority sessions while preserving active Microtunnels and critical flows.

## Private Edge (ADR-0014)

The same binary runs as a Private Edge on customer premises:

```
opensasectl edge add -id site-1 -tenant acme      # bind the Edge to one tenant
edge -tenant acme -state-dir /var/lib/opensase-edge -flow-log /var/lib/opensase-edge/flows.jsonl -allow-private ...
```

- **Tenant binding.** The Control Plane scopes the peer feed, decisions, flow ingestion and session
  reports of a bound Edge to its tenant. It tells only that tenant's devices and connectors about
  the Edge. `-tenant` makes the Edge enforce the same binding locally: it trusts only that tenant's
  CA and drops other tenants from the feed.
- **Offline start.** `-state-dir` caches the last good PKI bundle and peer feed in `state.json`
  (mode 0600). If the Control Plane is unreachable at startup, the Edge verifies the cache like a
  live response (CA chain, snapshot signatures) and serves from it.
- **Local logging.** `-flow-log` appends every flow record as JSONL, rotated to `FILE.1` at 64 MiB.
- **Limits.** Device certificates (24h) still need the Control Plane to renew. Enrollments, policy
  changes and revocations wait until it is reachable again.

## TLS inspection (ADR-0018)

```
edge -inspect-listen 0.0.0.0:15002 ...          # dev compose: EDGE_INSPECT_PORT (default 15002)
opensasectl inspection-ca -tenant acme -o acme-inspection.crt   # root to install on devices
edge -clamd clamav:3310 ...                     # malware scanning (ADR-0020); dev: --profile av
edge -icap icap://scanner:1344/avscan ...       # or an ICAP engine (RFC 3507, issue #25)
```

- The kernel REDIRECTs tunnel TCP to ports 80 and 443 of the devices whose policy needs it (the
  `OSASE_INSPECT` chain, kept by the Edge, issue #22) to the listener. Bypassed hosts are
  spliced unchanged; other devices do not go through the listener at all.
- For inspecting tenants the Edge terminates TLS with leaves signed by its own 7-day
  intermediate, which it gets from the Control Plane for a key that never leaves the Edge.
  It applies `web.rules` and `web.headers` per request and verifies the upstream certificate.
- HTTP/2 is negotiated with browsers and servers that offer it (ADR-0023).
- Without a valid intermediate it refuses inspected connections (fail closed). QUIC and IPv6 web
  traffic of inspecting devices are refused so that browsers use the inspected path.

## Dedicated egress addresses (ADR-0045)

By default, all tenants sharing a public Edge egress through the host's primary address via the
entrypoint's `MASQUERADE` rule. Operators can give a tenant dedicated source IPv4 and/or IPv6
addresses per Edge so external SaaS allowlists and firewalls only permit that tenant's traffic:

```
# 1. Configure the extra address(es) on the Edge host (example on eth0):
ip addr add 198.51.100.10/32 dev eth0
ip -6 addr add 2001:db8::10/128 dev eth0

# 2. Assign them to the tenant on that Edge (super-admin):
opensasectl egress set -edge edge-eu -tenant acme -addresses 198.51.100.10,2001:db8::10
opensasectl egress get -edge edge-eu
opensasectl egress rm -edge edge-eu -tenant acme

# 3. Inspect a tenant's addresses across every Edge (any tenant role):
opensasectl egress tenant -tenant acme
```

- **Forwarded traffic.** The Edge owns an `OPENSASE-EGRESS` chain in the `nat` table, jumped from
  position 1 of `POSTROUTING` (`-I POSTROUTING 1 -j OPENSASE-EGRESS`) ahead of the shared
  `MASQUERADE`. Each device belonging to a tenant with a dedicated address gets one rule
  (`-s <device-tunnel-ip>/32 -j SNAT --to-source <tenant-address>`), and so does each subnet
  routed behind a gateway or site device. Traffic that leaves through the tunnel or the backbone
  keeps its source. When the rule list changes, the Edge fills a second chain
  (`OPENSASE-EGRESS-A` or `-B`) and switches to it in one step, so no packet passes without the
  rules, and a failed update leaves the old ones. Devices of
  tenants without an assignment fall through to `MASQUERADE`. On hosts without `CAP_NET_ADMIN`,
  NAT commands fail gracefully: the Edge logs once and continues.
- **Inspected web traffic and DNS.** Outbound TCP dials from the TLS inspection / web proxy
  (including bypassed spliced connections) bind `net.Dialer.LocalAddr` to the tenant's address of
  the matching IP family. Upstream UDP and TCP queries made by the Edge DNS resolver on behalf of
  a tenant's device bind `LocalAddr` the same way. Control Plane and Connector broker connections
  are unaffected.
- **IPv6.** Each assignment accepts 1 or 2 global unicast addresses (at most one IPv4 and one
  IPv6; RFC 1918 private addresses are accepted for Edges behind 1:1 NAT). When IPv6 is enabled
  on the Edge, it maintains the `ip6tables` `OPENSASE-EGRESS` twin with `/128` SNAT rules and
  binds IPv6 proxy and DNS sockets to the tenant's IPv6 address.
- **Failover.** Addresses are assigned per Edge. When a device fails over to another Edge, its
  outbound source IP becomes that Edge's assignment (or shared address). Tenants should add the
  addresses of every Edge listed in the Admin Portal (**Settings → Egress addresses**) or
  `GET /v1/admin/tenants/{t}/egress` to their SaaS allowlists.
- **Missing-address reporting.** On every peer refresh, the Edge checks assigned addresses
  against the host's configured interface addresses. Any address absent from the host is not used
  for SNAT or socket binding and is reported in `EdgeSessions.EgressMissing`, visible in
  `GET /v1/admin/edges/{edge}/egress` and `opensasectl egress get`. Once the address is added to
  the host, the next peer refresh activates it and clears the warning.

## UDP applications

Private applications with `udpPorts` configured (ADR-0049, issue #108) are brokered to Connectors over the same outbound PQ mTLS HTTP/2 channel as TCP private apps:

```
edge -ztna-udp-listen 0.0.0.0:15002 ...   # default 0.0.0.0:15002; empty or "off" disables
```

- **How it works.** When a device sends UDP to a synthetic PrivateApp address (`100.96.0.0/12` or `fd7a:5a5e:5::/96`), the Edge filter lets datagrams for UDP-enabled apps pass to the kernel, where `TPROXY` delivers them to the Edge's transparent UDP listener (`IP_TRANSPARENT` + `IP_RECVORIGDSTADDR`, and the IPv6 equivalents). The Edge extracts the original synthetic destination from the socket control message, tracks flows by `(client src addr:port, original dst addr:port)`, checks device entitlement (`UDPPorts`), tenant/user policy rules, and picks a live Connector. Allowed flows open `POST /v1/dial-udp` (falling back to a second Connector on transport error), frame datagrams with a 2-byte big-endian length prefix, and return responses via a per-flow `IP_TRANSPARENT` UDP socket bound to the original synthetic destination. On flow end, one `api.FlowRecord` (`protocol: "udp"`, `layer: "ztna"`, `ruleId: "ztna:<app>"`) is recorded with payload byte counts.
- **Required host settings (Linux only).** The UDP listener requires Linux, `CAP_NET_ADMIN`, the `TPROXY` iptables/ip6tables target, policy routing, and firewall acceptance of marked synthetic UDP packets. `deploy/dev/edge-entrypoint.sh` installs these before dropping privileges; the Edge also attempts them once at startup (ignoring `File exists` and logging once without `CAP_NET_ADMIN`):

```
iptables -t mangle -A PREROUTING -i wg0 -d 100.96.0.0/12 -p udp \
  -j TPROXY --on-port 15002 --on-ip 0.0.0.0 --tproxy-mark 0x1/0x1
ip rule add fwmark 0x1/0x1 lookup 100
ip route replace local 100.96.0.0/12 dev lo table 100
ip route replace 100.64.0.0/10 dev wg0 table 100

# IPv6 (when enabled on the Edge):
ip6tables -t mangle -A PREROUTING -i wg0 -d fd7a:5a5e:5::/96 -p udp \
  -j TPROXY --on-port 15002 --on-ip :: --tproxy-mark 0x1/0x1
ip -6 rule add fwmark 0x1/0x1 lookup 100
ip -6 route replace local fd7a:5a5e:5::/96 dev lo table 100
ip -6 route replace fd7a:5a5e::/64 dev wg0 table 100
```

  Table 100 must also route the tunnel prefix back to the tunnel: on hosts with `net.ipv4.conf.all.src_valid_mark=1` (set by WireGuard and Tailscale) the reverse-path check uses the mark, and with only a local default route the device's address looks local and every datagram is dropped as martian.

  If the host runs a restrictive `INPUT` policy (like `OSASE_IN` / `OSASE_IN6`), accept tunnel UDP to the synthetic prefix carrying mark `0x1/0x1`. With TLS inspection on, also accept tunnel UDP to the Edge tunnel address on the browser isolation relay ports (`-isolation-ports`, default `40000-40999`, ADR-0059); the container entrypoint does both.
- **Limits and metrics.** Datagrams larger than `8192` bytes (`api.BrokerMaxDatagram`) are dropped; each device is capped at `256` concurrent UDP flows (excess flows are dropped and recorded with rule `ztna:udp-limit`); at most `16` datagrams are queued per flow while its Connector stream is opening; denied keys are rate-limited to one log/flow record per 10 seconds; datagrams of a flow that matches an `ask` rule are dropped until the Control Plane has decided (reason `undecided`); idle flows expire after `60s` (`30s` for destination port `53`), swept every `5s`. Prometheus counters `opensase_edge_ztna_udp_flows_total{result}` and `opensase_edge_ztna_udp_dropped_total{reason}` are exported on `/metrics`.
- **Head-of-line blocking.** Because UDP datagrams are framed over the Connector's TCP/HTTP/2 broker connection, TCP loss between the Edge and Connector introduces head-of-line delay across concurrent streams. This transport targets DNS, NTP, RADIUS, Syslog, and moderate-rate internal UDP services; native unreliable datagrams over QUIC/HTTP/3 are deferred.

## Intrusion prevention (Suricata)

The Edge integrates with Suricata sidecars for signature-based intrusion detection and prevention (ADR-0046, issue #105):

```
edge -ips-queue 0 -ips-detect-queue 1 -ips-eve-socket /run/opensase-ips/eve.sock ...
# Pass -ips-eve-socket "" to disable IPS completely (no OPENSASE-IPS chain, no EVE listener).
# Pass -ips-fail-closed to drop queued packets instead of failing open when Suricata is down.
```

- **Modes.** Configured per tenant in `TenantPolicy.IPS.Mode` (Admin Portal **Policy → Intrusion prevention**). A tenant without an explicit mode runs in `detect`; only an explicit `off` disables IPS:
  - `off`: tunnel traffic is not sent to Suricata.
  - `detect` (default): the Edge queues forwarded packets of that tenant's devices to a second `NFQUEUE` (`-ips-detect-queue`, default `1`, always with `--queue-bypass`) in the `mangle` table's `OPENSASE-IPS` chain (jumped from position 1 of `FORWARD`, and the `ip6tables` twin when IPv6 is active). `suricata-ids` has only alert rules and runs with `exception-policy=ignore`, so it never drops, and traffic passes when it is down. It emits alerts (`decision.action = "allow"`, `decision.log = true`).
  - `prevent`: the Edge queues forwarded packets inline to `NFQUEUE` (`-ips-queue`, default `0`) in `OPENSASE-IPS`. `suricata-ips` inspects packets inline and drops traffic matching `drop` rules (`decision.action = "block"`).
- **Routed subnets.** The mode of a gateway or site device also covers the subnets behind it. `OPENSASE-IPS` changes in one step, like `OPENSASE-EGRESS`.
- **Deployment.** Suricata runs as two optional sidecar containers (`suricata-ips` on NFQUEUE `-q <queue>` and `suricata-ids` on NFQUEUE `-q <detect-queue>`, image `jasonish/suricata:8.0.8`) sharing the Edge's network namespace and a `/run/opensase-ips` volume. Detect mode does not use NFLOG because this image is built without NFLOG support. The socket is not under `/run/suricata`, because the image declares that path as a volume, which would hide the shared one:
  - **Docker Compose:** enable with `--profile ips` (`docker compose --profile ips up -d` in `deploy/dev`; copy the `suricata-ips`/`suricata-ids` services and `deploy/suricata/` next to your own Edge deployment). Default deployments without `--profile ips` are unchanged.
  - **Helm:** set `ips.enabled=true` in `deploy/helm/opensase-edge/values.yaml` (default `false`). The chart mounts a shared `emptyDir` at `/run/opensase-ips` and passes the matching `-ips-*` flags to the Edge container.
- **EVE Unix socket.** The Edge listens on the Unix stream socket (`-ips-eve-socket`, default `/run/opensase-ips/eve.sock`) and Suricata connects as a client with `filetype: unix_stream` (config overrides in `deploy/suricata/suricata.yaml`):

```yaml
vars:
  address-groups:
    HOME_NET: "[100.64.0.0/10,fd7a:5a5e::/64]"
    EXTERNAL_NET: "!$HOME_NET"
    # ...plus every other upstream group (HTTP_SERVERS, SQL_SERVERS, port groups):
    # --include replaces the whole vars map, and ET Open rules need them.

stats:
  enabled: yes
  interval: 30

outputs:
  - eve-log:
      enabled: yes
      filetype: unix_stream
      filename: /run/opensase-ips/eve.sock
      types:
        - alert:
            tagged-packets: no
        - stats:
            totals: yes
            threads: no
            deltas: no
```

  Alerts matching a known tunnel device emit `FlowRecord` entries (`where: "edge"`, `decision.layer: "ips"`, `decision.ruleId: "ips:<sid>"`, and `alert` metadata), deduplicated per `(device, sid, destination)` within 60 seconds, so they flow into the portal Activity screen and external SIEM/webhook log export automatically.
- **Failure handling (fail-open default vs `-ips-fail-closed`).** By default, `prevent` rules include `--queue-bypass`, so if `suricata-ips` crashes or restarts, forwarded packets bypass the queue instead of interrupting tenant connectivity. Deployments that require strict inline enforcement pass `-ips-fail-closed` (Helm: `ips.failClosed=true`), which omits `--queue-bypass` and drops queued packets while Suricata is unavailable.
- **Rule updates and local rules.** Both sidecars run `suricata-update` at container start and daily via `deploy/suricata/entrypoint.sh` to fetch ET Open rules and reload Suricata live with `SIGUSR2` (`suricata-ips` converts high-confidence exploit/malware classes to `drop` via `deploy/suricata/drop.conf`). To add custom signatures, mount a local rule file read-only at `/etc/suricata/local.rules` (Helm: set `ips.localRulesConfigMap` to a ConfigMap containing a `local.rules` key).
- **Health and metrics.** On `/metrics`, `opensase_edge_ips_up` is `1` when at least one Suricata writer is connected to the EVE socket and a Suricata `stats` event has been received within the last 60 seconds (and `0` otherwise). Alert volume is exported via `opensase_edge_ips_alerts_total{mode}` (and suppressed duplicates via `opensase_edge_ips_alerts_deduped_total{mode}`). The portal **Status** page shows the IPS state of each Edge in the **IPS** column (Up, Down, or - when the Edge runs without IPS).
- **What is inspected.** IPS inspects forwarded tunnel traffic traversing `mangle/FORWARD` only. It does **not** inspect ZTNA brokered private-app streams (ADR-0013, ADR-0049) or the decrypted web inspection path (ADR-0018).
- **CPU and memory note.** Running Suricata sidecars adds substantial CPU and memory overhead per inspected packet on the Edge host (budget at least 512 MiB–2 GiB RAM per sidecar and dedicated CPU headroom when tenants enable `detect` or `prevent`). The baseline ADR-0037 throughput and latency targets apply with IPS off; size Edge instances for the expected inspected throughput when IPS is enabled.

## Backbone between Edges (ADR-0050)

The Edge backbone relays device-to-device (ADR-0034), device-to-site, and site-to-site (ADR-0041, ADR-0053) traffic between Edges so peers connected to different Edges or regions can reach each other:

```
edge -backbone-listen :51821 -backbone-tun osbb0 ...   # empty -backbone-listen disables the backbone
```

- **Enablement and ports.** An Edge joins the backbone when started with `-backbone-listen` (default empty, disabled; typical value `:51821`) and listed with a `backboneEndpoint` (`host:port` reachable by other Edges) in the Control Plane Edge list (`edges.json`, `opensasectl dev-pki -backbone-endpoint`). Without both, the Edge stays out of the backbone and behaves as a standalone Edge. The backbone opens **UDP 51821** for its userspace WireGuard tunnel (`-backbone-tun`, default `osbb0`, brought up with the same MTU as the device TUN and no interface address) and **TCP 51821** for the mutual-TLS PSK exchange (`POST /v1/backbone/psk`). It reuses the Edge's WireGuard private key and Edge X.509 certificate.
- **What is forwarded.** Only the tunnel addresses (`/32`, and `/128` when IPv6 is active) and authorized routed subnets of devices whose live session is on another backbone Edge (`EdgePeers.Locations`) are programmed as WireGuard `allowed_ip` entries on the corresponding peer and routed to `osbb0` in the kernel routing table. Local and unlocated devices' routes remain on the device TUN (`wg0`). Internet traffic never reaches `osbb0`, and Private Edges (ADR-0014) only link with Edges serving their tenant.
- **Policy enforcement and re-check on the receiving Edge.** The ingress Edge checks `MeshAllows` / `SiteAllows` on the target device's snapshot as for a local mesh flow, requiring the target to be live locally or on an up backbone peer. The receiving (egress) Edge wraps `osbb0` in a packet filter (`bbFilter`) that re-checks every new flow arriving from a backbone peer: source and destination must be known devices of the same tenant, the destination must have a live session on this Edge, the source must **not** have a live session here (anti-spoofing), and the target's snapshot must allow the flow (`MeshAllows` for its tunnel address, `SiteAllows` for its routed subnets). Allowed flows are entered into conntrack (`mesh`) so replies pass and flow records are written on both Edges; denied packets are dropped silently with a `builtin-mesh-denied` flow record (no reject packets are sent over the backbone). Outbound packets routed by the kernel to `osbb0` pass only when matched by an active mesh conntrack entry.
- **Post-quantum PSK exchange and rotation.** Every backbone link uses a post-quantum WireGuard pre-shared key (ADR-0002); a backbone WireGuard peer is never configured without a PSK. For each peer pair, the Edge with the lexicographically lower `EdgeID` dials the peer's TCP backbone endpoint every 30 s when no PSK is installed yet or the current PSK is older than `-rotate` (default `10m`), using TLS 1.3 restricted to `X25519MLKEM768` (`pqsession.Harden`), its Edge client certificate, the provider root CA, and server SPIFFE verification (`pki.ExpectServer`). The listener requires `X25519MLKEM768`, verifies the client certificate against the root CA only (`Kind == PeerEdge`), checks that the caller is in its backbone peer list with a lower `EdgeID`, validates the 32-char lowercase hex session ID, and both sides derive the same PSK with `pqsession.DerivePSK(cs, dialerWGPub, listenerWGPub, sessionID, epoch)`. PSKs and UAPI buffers are wiped with `clear` immediately after use and never logged.
- **Metrics.** Exposed on `/metrics`:
  - `opensase_edge_backbone_peers`: number of backbone peer Edges in the last peer feed.
  - `opensase_edge_backbone_peers_up`: number of backbone peer links with a PSK and a WireGuard handshake within the last 3 minutes (or a PSK younger than 2× `-rotate` when handshake timestamps are unavailable).
  - `opensase_edge_backbone_packets_total{direction="in|out",action="pass|drop"}`: backbone TUN packets passed or dropped per direction.

## MVP scope vs later
- **MVP**:
  - Single Go binary supporting both public multi-tenant and private single-tenant modes.
  - Inbound WireGuard tunnel termination for Clients (Workload Gateway arrives in Phase 4).
  - Inbound HTTP/2 multiplexed mTLS termination for Connectors.
  - ZTNA Microtunnel stitching for TCP-based Application Segments.
  - Hooks (rule kinds, proxy interfaces) for FWaaS and SWG, not implemented; they arrive in Phase 2.
  - Streaming gRPC ingestion of compiled multi-tenant Policy Snapshots.
  - Basic per-tenant egress NAT IP pool assignment.
  - OpenTelemetry structured flow logging and metrics export.
- **Later**:
  - URL-category bypass of TLS inspection (financial, medical) beyond the per-domain bypass list.
  - Cloud application activity enforcement beyond paths, methods and request headers.
  - Inline DLP inspection via streaming ICAP integration and native content pattern matchers.
  - QUIC / HTTP/3 transport for Connector multiplexed tunnels.
  - eBPF/XDP kernel acceleration for WireGuard tunnel handling and packet classification.
  - Advanced bandwidth QoS rate-limiting and dynamic noisy-neighbor traffic shaping.

## Open questions
- What memory footprint and GC pause characteristics emerge when running wireguard-go, SWG proxying, and TLS inspection together under 10+ Gbps load in Go?
- How should session affinity for L4 load balancing be preserved across WireGuard roaming events where the client public IP or port changes?
- Should DLP inspections be performed fully inline synchronously, or asynchronously with optimistic streaming and stream reset on violation?
- How should per-tenant egress IP addresses be dynamically provisioned and bound to egress sockets across distributed public cloud regions?
- What is the optimal caching and eviction strategy for large threat intelligence URL databases on edge instances with limited RAM?

## Effort drivers
- Achieving high packet throughput, low memory allocations, and minimal GC latency in userspace Go under heavy connection concurrency.
- Implementing robust, standards-compliant TLS MITM inspection handling complex cipher suites, ALPN negotiation, and client certificate validations.
- Designing race-free, lock-contention-minimized Microtunnel stream stitching between Client WireGuard tunnels and Connector multiplexed sessions.
- Enforcing rigorous multi-tenant data isolation and resource scheduling across shared memory, network buffers, and outbound IP namespaces.
- Building resilient state-reconciliation mechanisms for Policy Snapshots during high-frequency configuration changes across thousands of active connections.
