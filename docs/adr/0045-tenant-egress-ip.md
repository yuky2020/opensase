# ADR-0045: Dedicated egress IP per tenant

Status: Proposed (2026-12-07). Tracks issue #104. Needs the lead's approval for the contract
changes in `pkg/api/types.go`.

## Context

Forwarded tenant traffic leaves each Edge masqueraded behind the Edge's shared interface
address (`POSTROUTING` `MASQUERADE` in `deploy/dev/edge-entrypoint.sh`). SaaS allowlists that
pin source IP addresses cannot distinguish one tenant from another on a shared public Edge.
In addition, inspected web traffic (`internal/edge/inspect.go`) and Edge DNS resolver upstream
queries (`internal/edge/dns.go`) originate from the Edge process itself rather than from
forwarded packets, so kernel `POSTROUTING` rules alone do not cover them.

## Decision

- **Per-Edge assignment by the operator.** The operator (super-admin only) assigns dedicated
  egress addresses to tenants on each Edge via `PUT /v1/admin/edges/{edge}/egress`, sending a
  list of `{tenant, addresses[]}`. Each address must already be configured on the Edge host.
  The Edge checks assigned addresses against its host addresses (`hostAddrs` in
  `internal/edge/edge.go`) and reports any missing addresses back to the Control Plane.
- **Contract changes (need the lead's approval):**
  - `pkg/api/types.go`: add the request and response types for
    `PUT /v1/admin/edges/{edge}/egress` and `GET /v1/admin/tenants/{t}/egress`, and add Edge
    state fields (on `EdgePeers` to deliver assignments to the Edge, and on Edge status to
    report missing addresses).
- **Forwarded packets.** `pkg/tunneladdr/tunneladdr.go` allocates tunnel addresses per device
  from shared pools (`Prefix4` `100.64.0.0/10` and `Prefix6` `fd7a:5a5e::/64`, via
  `EdgeDevice.TunnelOffset`), not per-tenant ranges. Because a tenant's devices do not share a
  dedicated CIDR, the Edge filter sets a per-tenant packet mark on outbound traffic and
  installs per-tenant `SNAT` rules in `POSTROUTING` using `-m mark --mark` ahead of the shared
  `MASQUERADE` rules from `deploy/dev/edge-entrypoint.sh` (managed by the Edge like
  `redirectInspect` and `ensureRedirect` in `internal/edge/edge.go`). The first version assigns
  one address per tenant per Edge; when several addresses are assigned, connections are spread
  by source.
- **Proxied traffic and DNS.** For connections opened by the Edge process on behalf of a tenant
  — TLS inspection, HTTP proxying (`internal/edge/inspect.go`), and Edge DNS resolver upstream
  queries (`internal/edge/dns.go`) — the Edge binds outbound sockets to the tenant's egress
  address using `net.Dialer.LocalAddr`.
- **Tenant visibility.** Tenants read their assigned egress addresses across all Edges via
  `GET /v1/admin/tenants/{t}/egress` and in the portal (Settings, Egress addresses) so they can
  copy them into SaaS allowlists.
- **Failover.** Failing over a Client to another Edge changes the source IP address to that
  Edge's assigned address for the tenant. This is documented; tenants list the egress addresses
  of all their Edges in external allowlists.
- **Default behaviour.** Tenants without an egress assignment on an Edge keep using the Edge's
  shared address with no change.

## Consequences

- Operators must provision and bind extra public IP addresses on each Edge host that serves
  dedicated egress tenants.
- IPv6 works the same way using `ip6tables` `POSTROUTING` `SNAT` rules and IPv6
  `net.Dialer.LocalAddr` bindings.
- Per-tenant NAT rules scale linearly with the number of tenants that have dedicated egress on
  an Edge.

## Not decided here

- Allocating or attaching IP address pools through a cloud provider API.
- Per-rule egress address selection within a tenant.
