# ADR-0041: Branch sites, connector HA and per-host policy

Status: Proposed (2026-12-06). Builds on ADR-0015 (gateway mode) and ADR-0040 (Branch
Connector packaging). Needs the lead's approval for the contract changes below.

## Context

The Branch Connector (ADR-0040) runs one gateway per branch. Three limits block real branch
deployments:

1. **No site object.** A branch is only a device of a service user. The portal cannot show
   "Milan office: 2 connectors, subnets 10.40.0.0/24, Edge edge-1, healthy".
2. **No high availability.** Authorized routes are unique per tenant (the Control Plane
   rejects overlapping CIDRs with 409), so a second connector cannot announce the same
   subnet. When the only connector fails, the branch is offline (fail closed).
3. **No per-host policy.** Routed mode already keeps LAN source addresses: the Edge logs
   them in `Flow.SrcIP`, so per-host visibility exists. But `policy.Match` has no source
   condition, so every host of the branch gets the same policy (the service user's).

## Decision (proposed)

### 1. Site object

- New `Site` in the Control Plane store (migration): `id`, `name`, `subnets` (CIDRs),
  `mode` (`nat` or `routed`), `connectors` (device IDs, at most 2), created/updated times.
- API (contract change, `pkg/api/types.go`): `GET/POST /v1/admin/tenants/{t}/sites`,
  `GET/PUT/DELETE /v1/admin/tenants/{t}/sites/{id}`. Admin role for writes, audited.
- A connector joins a site at enrolment: new optional enrolment field `site` (or
  `OPENSASE_SITE` in the image). Routed sites get their routes from the site, so operators
  stop calling `device-routes set` by hand.
- `opensasectl site list|add|get|set|rm` and a portal page "Sites" with status per
  connector (online, active or standby, Edge, last seen, version).

### 2. Active/standby HA pair

- Two connectors per site. The LAN needs one stable next hop, so the pair shares a virtual
  IP with VRRP (built into the connector image with `keepalived`; the plain binary
  documents running keepalived next to it).
- The VRRP master is the active connector. It holds the site's routes; the standby keeps
  its tunnel up without routes. On failover the new master asks the Control Plane to move
  the routes (`POST .../sites/{id}/active`, mTLS device auth, accepted only from a
  connector of that site). The Control Plane moves the authorized routes in one
  transaction and the Edges pick them up at the next peer sync (10 s today; a push or a
  shorter refresh for route changes brings failover under 15 s).
- NAT sites do not need route moves: the standby only takes over the VIP and NATs
  through its own tunnel. Open flows reset; new flows work after the VRRP takeover
  (about 3 s).
- Split brain: the Control Plane accepts only one active connector per site (last
  claim wins, with a monotonic epoch from VRRP state changes); the Edge drops traffic from
  the connector that lost its routes, so a split brain cannot leak traffic, only drop it.

Alternative considered: Control-Plane-only leases (no VRRP). Rejected: LAN hosts still need
one gateway address, and a lease timeout is slower than VRRP.

### 3. Per-host policy (contract change, `pkg/policy/types.go`)

- New `Match.SrcCIDRs []string`: source prefixes, evaluated at the Edge only (device-side
  evaluation ignores rules with source conditions, like device-only attributes are ignored
  at the Edge today).
- Portal rule editor: optional "Source subnets" field, with the site's subnets suggested.
- Flow records: the portal shows `srcIp` and resolves it to the site name.

### Order of work

1. Per-host policy (small, independent, most value for routed branches).
2. Site object, API, `opensasectl`, portal page; enrolment with `site`.
3. HA pair (needs the site object).

## Consequences

- Two contract changes (`pkg/api/types.go` for sites, `pkg/policy/types.go` for
  `SrcCIDRs`); additive and backward compatible: older Edges ignore `SrcCIDRs`, so the
  Control Plane must not send snapshots with source rules to Edges older than this release
  (all components ship in the same release, ADR-0038).
- One more migration and portal page.
- The connector image grows by keepalived; VRRP needs multicast or unicast peers on the
  LAN (documented).
- HA failover drops open flows: acceptable for branches, documented.
