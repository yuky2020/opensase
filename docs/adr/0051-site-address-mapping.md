# ADR-0051: Address mapping for overlapping site subnets

Status: Accepted (2026-12-08). Contract change approved by the lead (`pkg/api/types.go`).

## Context

Routed sites (ADR-0041) give their LAN subnets to the Control Plane as authorized routes, and
routes must be unique across all tenants (`store.ErrRouteOverlap`). Many branch offices use
the same LAN, often `192.168.1.0/24`. Today only one of them can be a routed site; the others
must renumber their LAN or stay in `nat` mode, where the LAN cannot be reached from outside.

## Decision

- A routed site can map each LAN subnet to another subnet of the same size:
  `Site.Mappings []SiteMapping{Subnet, MappedTo}` (contract change). Example: LAN
  `192.168.1.0/24` mapped to `10.201.1.0/24`.
- The Control Plane uses the mapped subnet everywhere the network sees the site: authorized
  routes, overlap checks, Edge routes, firewall rules with source subnets (ADR-0041 per-host
  policy) and flow records. The real subnet is stored only to configure the connector.
  - Validation: both prefixes in the accepted private ranges, same prefix length, mapped
    subnets unique like any route; a real subnet may appear in many sites.
  - `subnets` keeps its meaning (the LAN). A subnet without a mapping is routed as is.
- The connector translates 1:1 with `iptables` `NETMAP` (each address maps to exactly one
  address, so the translation works in both directions):
  - packets from the LAN into the tunnel: source `192.168.1.x` becomes `10.201.1.x`;
  - packets from the tunnel to the LAN: destination `10.201.1.x` becomes `192.168.1.x`.
  - Flag `-gateway-map 192.168.1.0/24=10.201.1.0/24` (repeatable); image variable
    `OPENSASE_MAP`. The gateway writes its mappings next to the site claim file;
    `opensase-client site-active` sends them in `SiteActiveRequest.Mappings` and the Control
    Plane refuses the claim (409) when they differ from the site's, so a connector with
    wrong mappings never holds the site's routes.
  - IPv6: same with `ip6tables` `NETMAP` for ULA prefixes.
- DNS: internal DNS names for site hosts (`docs/kb/set-up-internal-dns.md`) point at the
  mapped addresses. The portal shows both addresses on the site page and suggests a free mapped
  subnet (`10.200.0.0/14`, first free block of the right size).
- No change on the Edge or on clients: they only see mapped addresses.

Alternative considered: a tenant ID inside packets so overlapping routes can coexist on an
Edge (VRF per tenant). Rejected for now: it changes every Edge forwarding path and does not
help two overlapping sites of the same tenant, which mapping solves too.

## Consequences

- Any number of sites can share a LAN subnet; remote users and other sites reach them on the
  mapped addresses.
- Hosts on the LAN see remote devices on their tunnel addresses, as today.
- Protocols that carry IP addresses in their payload (FTP active mode, SIP without ALG) see the
  real address; the documentation says so.
- Work order: contract and store (migration for `site_mappings`) ; Control Plane validation and
  route computation ; connector `NETMAP` rules and the site check ; portal site form ;
  `opensasectl site set --map` ; e2e with two routed sites on the same LAN subnet.
