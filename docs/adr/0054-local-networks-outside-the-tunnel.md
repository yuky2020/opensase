# ADR-0054: Local networks outside the tunnel

Status: Accepted (2026-12-09). Contract changes approved by the lead (`pkg/api/types.go`,
`pkg/policy/types.go`, `mobile/api.go`).

## Context

While a desktop client is connected, the kill switch (issues #78, #79) blocks every packet
outside the tunnel except the Edge and Control Plane addresses, loopback, DHCP and neighbour
discovery. Android sends everything into the tunnel (`0.0.0.0/0`, `::/0`). So a connected
device cannot reach its own LAN: printers, NAS, file shares, a home router's page. The only
way out today is `disableKillSwitch`, which drops all leak protection. The guides do not say
any of this.

Hosts in private ranges are not always local. Routed sites and Workload Gateways (ADR-0015,
ADR-0041, ADR-0051, ADR-0053) put company subnets such as `10.30.0.0/24` behind the tunnel.
A device does not know these subnets today: the Edge routes them.

## Decision

Tenant policy (`api.TenantPolicy`, contract change):

- `excludedNetworks []string`: CIDRs that leave the device outside the tunnel. When the field
  is absent or empty the Control Plane uses the default list `10.0.0.0/8`, `172.16.0.0/12`,
  `192.168.0.0/16` (RFC 1918) and `fe80::/10` (IPv6 link-local). The admin can edit it.
- `enforceFullTunnel bool`: when true, nothing is excluded (the list is ignored) and the kill
  switch also closes the local networks, as before this ADR.
- Validation (Control Plane, on `policy set`): every entry is a valid CIDR in canonical form;
  no IPv4-mapped IPv6; at most 64 entries; IPv4 prefixes at least /8 long and IPv6 prefixes at
  least /7 long (`fc00::/7` and `fe80::/10` pass, a default route does not); no entry inside the
  tunnel prefixes `100.64.0.0/10` and `fd7a:5a5e::/32`. An entry may contain them (`fd00::/8`):
  the tunnel prefixes are always in `tunnelNetworks`.

Snapshot (`policy.FirewallPolicy`, contract change):

- `excludedNetworks []string`: the effective list (the default list materialized by the
  Control Plane, empty when `enforceFullTunnel` is set). The restricted posture snapshot keeps
  it, like `disableKillSwitch`.
- `tunnelNetworks []string`: every subnet that the tenant routes through the tunnel: the
  device routes of Workload Gateways and connectors and the subnets of routed sites, the
  mapped subnets when a site uses ADR-0051 mappings, plus the tunnel prefixes `100.64.0.0/10`
  and `fd7a:5a5e::/32`. Empty when nothing is excluded. These stay in the tunnel even inside an
  excluded network, so `10.0.0.0/8` in the list does not cut users off a site in `10.30.0.0/24`.
  If a device's LAN uses the same subnet as a site, the device's on-link route wins: that
  device reaches its own LAN, not the site.

Device behaviour (all platforms compute the same set with one Go helper):

- Effective bypass set = `excludedNetworks` minus `tunnelNetworks`, as a list of prefixes.
- Without a snapshot (first connection after enrolment) the set is empty: full tunnel until
  the first snapshot arrives. A cached snapshot is used across restarts.
- Windows and Linux: the kill switch permits traffic to the bypass set on the physical
  interfaces. Routing: a bypass prefix that is not link-local gets a route through the
  physical gateway with a high metric, so a directly connected (on-link) subnet route of the
  same or a longer prefix still wins; link-local prefixes (`fe80::/10`, `169.254.0.0/16`) get
  no route. The tunnel networks need no route of their own: they are not in the bypass set, so
  the tunnel's split default routes carry them. DNS (TCP and UDP port 53) to the bypass set
  stays blocked by the kill switch.
- Android: the interface routes are the complement of the bypass set (computed in Go, since
  `VpnService.Builder.excludeRoute` needs API 33 and minSdk is 29). New engine method
  `TunnelRoutes() string` returns them as JSON `["0.0.0.0/5", ...]`; `TunnelConfig` JSON gains
  the same list as `routes` (contract change in `mobile/api.go`).
- When a new snapshot changes the bypass set (or `disableKillSwitch`), the desktop daemon
  and the headless Linux client (`opensase-client`) remove their routes and kill switch and
  install the new ones on the same tunnel; the session stays up. With the kill switch on, a
  second copy of its rules blocks traffic outside the tunnel during the change. If the new set
  cannot be installed, the old one is put back and the tunnel stays up. If that fails too, the
  tunnel stops; the desktop daemon then keeps the block until the user connects again or
  disconnects (`opensase disconnect`), or the daemon stops. The headless client exits and
  removes the block. Android cannot
  change the routes of a built interface: it reconnects (`stop`, new `TunnelConfig`,
  `establish`). Gateway mode never excludes networks: it routes its own subnets.
- DNS is unchanged: names still resolve through the tunnel resolvers. Direct mesh links
  (ADR-0034) are unchanged.

Admin portal: the Policy page gets a "Local networks" section with the switch "Enforce full
tunnel" and the editable list, pre-filled with the default list.

## Consequences

- New default: connected devices reach their LAN. Tenants that want the old behaviour set
  `enforceFullTunnel`. Clients older than this release ignore the new fields and keep the old
  behaviour (full tunnel, LAN blocked).
- Traffic to excluded networks is not inspected, logged or filtered by OpenSASE: it never
  reaches the Edge. The device firewall rules still see the flow on Android only for traffic
  that enters the tunnel interface.
- An excluded public range (an admin can add one) leaves without protection. The portal
  warns when an entry is not private or link-local.
- The dev stack and the e2e tests keep their checks: their policy sets the default list, and
  `tunnelNetworks` keeps the workload subnets in the tunnel.
