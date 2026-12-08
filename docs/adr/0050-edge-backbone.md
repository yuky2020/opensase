# ADR-0050: Edge backbone (traffic between Edges)

Status: Accepted (2026-12-08). Contract changes approved by the lead (`pkg/api/types.go`).

## Context

ADR-0034 forwards device-to-device traffic through the Edge only when both devices have a
session on the same Edge: "If B is on another Edge, the packet is dropped. Cross-Edge
relaying is a 1.x item." The same limit applies to routed branch subnets (ADR-0041): a
device on Edge A cannot reach a site whose active connector is on Edge B, and two sites on
different Edges cannot reach each other.

Two facts make a simple design possible:

- tunnel addresses are assigned by the Control Plane and unique across all tenants
  (`EdgeDevice.TunnelOffset`, issue #70);
- device routes and site subnets are unique across all tenants (`store.ErrRouteOverlap`).

So an address alone names one device or one site. Edges can forward between each other
with plain IP routing; no tenant header is needed.

## Decision

### Backbone links

- An Edge joins the backbone with `-backbone-listen :51821` (UDP for WireGuard, TCP for the
  PSK exchange) and an entry `backboneEndpoint` (`host:port` other Edges reach) in the Control
  Plane Edge list (`edges.json`, `opensasectl dev-pki -backbone-endpoint`). Without both the
  Edge stays out of the backbone and behaves as today.
- The backbone is a second userspace WireGuard device (`osbb0`), wrapped in
  a packet filter like the device tunnel. Each other backbone Edge is one WireGuard peer.
- Post-quantum PSK, as for device sessions (ADR-0002): each Edge also listens for TLS on
  the backbone port over TCP (`51821/tcp`). For each pair, the Edge with the lower ID dials
  the other one with its Edge certificate (TLS 1.3, X25519MLKEM768 only,
  `pqsession.Harden`). The server requires a client certificate issued by the root with an
  Edge identity that is in its backbone list; the client checks the server identity with
  `pki.ExpectServer` for the expected Edge ID. Both sides derive the PSK with
  `pqsession.DerivePSK` from the TLS exporter and both WireGuard public keys, set it on the
  peer and wipe it. PSKs rotate every 10 minutes, like device sessions (`RotateAfter`).
- Private Edges (ADR-0014) join only links with Edges that serve their tenant. A packet is
  never forwarded to a private Edge of another tenant.

### Where each address lives

- Contract (`pkg/api/types.go`):
  - `EdgeInfo.BackboneEndpoint` (Control Plane Edge list, `opensasectl dev-pki
    -backbone-endpoint`): empty for an Edge outside the backbone. The backbone reuses the
    Edge WireGuard key (`EdgeInfo.WGPublicKey`) on its own port.
  - `EdgePeers.Backbone []BackbonePeer` (`EdgeID`, `Endpoint`, `WGPublicKey`, `TenantID`
    for a private Edge) lists the other backbone Edges.
  - `EdgePeers.Locations map[string]string` maps device ID to the ID of the Edge where the
    device has its live session, from the session reports of the last minute. Devices
    located on the receiving Edge are omitted.
  - `EdgeSessions.Handshakes map[string]int64`: each Edge reports, per device, the time of
    its last WireGuard handshake (or of the session setup, if newer). A device that moved
    still has a session on the old Edge for a while; the Control Plane locates it on the Edge
    with the most recent handshake, then the most recent report.
- Liveness on the Edge: a peer without a WireGuard handshake for 150 s is idle and no longer
  reported (WireGuard renews keys every 120 s while the tunnel is in use). A peer that the
  feed locates on another Edge is not treated as local for forwarding, except within 20 s
  after a session set up here (the feed may predate this Edge's report); it is still
  reported, so its handshake keeps competing and a device that comes back is located here
  again at once.
- The Edge turns `Locations` into WireGuard allowed IPs and kernel routes on `osbb0`: the
  device's tunnel addresses and, for site connectors and gateways, their routes. Cryptokey
  routing then guarantees that a packet from backbone peer X has a source that lives on X.
- Locations refresh at every peer sync (10 s). After a device moves to another Edge, cross-Edge
  flows to it recover within about two report and sync rounds (20 to 30 s); open flows reset.

### Enforcement

- Ingress Edge (where the sender's session is): the same checks as today
  (`meshOutbound` for device addresses; the firewall policy for routed subnets). The only
  change is the last condition: the target may be live here **or** located on a backbone
  Edge. The target's snapshot is in every Edge's registry, so the ingress Edge evaluates
  the target's mesh rules exactly as for a local target.
- Egress Edge (where the target's session is) re-checks every new flow that arrives on the
  backbone: same tenant for source and target, and the target's mesh rules (or the source's
  firewall policy for a routed subnet). This keeps the decision correct even if one Edge is
  compromised or has a stale snapshot. The flow is then tracked like a local mesh flow, so
  replies pass and the target's flow records are written.
- Flow records: both Edges write a record for the flow, each with its own Edge ID.
- Inspection, IPS and DLP keep applying on the ingress Edge for flows they apply to today.
- Internet traffic is never forwarded on the backbone: only destinations in `Locations`
  (tunnel addresses and authorized routes) are routed to `osbb0`.

### Operations

- `/metrics`: `opensase_edge_backbone_peers_up`, bytes and packets per peer.
- The portal Status page shows, per Edge, backbone peers up / total.
- `opensasectl edge list` shows the backbone endpoint.

## Consequences

- Device-to-device, device-to-site and site-to-site work across Edges and regions.
- Each Edge holds one WireGuard peer per other backbone Edge (full mesh). Fine up to tens of
  Edges; a hub design can replace it later.
- One more UDP port to open between Edges (`51821` by default).
- A compromised Edge can send backbone traffic only with sources that live on it (cryptokey
  routing) and only into flows the receiving Edge's policy allows. THREAT_MODEL.md gains this
  entry.
- Work order: contract and store (`Locations`, backbone fields) ; Edge backbone device and PSK
  exchange ; forwarding and enforcement ; e2e with two Edges and two clients (mesh across
  Edges, device to site, revocation stops the flow) ; sectest (a device outside the mesh rule
  cannot reach a peer on another Edge; a forged source from a backbone peer is dropped).
