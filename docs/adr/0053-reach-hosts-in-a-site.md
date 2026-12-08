# ADR-0053: Reach hosts in a site

Status: Accepted (2026-12-08). Contract changes approved by the lead (`pkg/api/types.go`,
`pkg/policy/types.go`).

## Context

Routed sites (ADR-0041) keep LAN source addresses, and the Edge routes replies back to the
connector. Connections that start outside the site cannot reach a LAN host:

- the connector drops every new connection from the tunnel into the LAN (`OSASE_GW_FWD`,
  "Nothing unsolicited from the tunnel into the subnets");
- the Edge forwards a packet to a connector only for flows that the connector itself
  opened.

The documentation said that routed mode lets users and other sites reach hosts in the
branch; that was not true. Address mapping (ADR-0051) and the Edge backbone (ADR-0050) are
only useful once it is.

## Decision

- Mesh rules (ADR-0034) select sites as well as devices: `MeshSelector.Sites []string`
  (site IDs or names, contract change in `pkg/api/types.go`).
  - In `To`, a site means "the hosts in that site's subnets" (the mapped subnets when the site
    uses ADR-0051 mappings).
  - In `From`, a site means "flows that come from that site's subnets".
  - `All` keeps selecting devices only. A site is selected only when a rule names it, so
    existing `all to all` rules do not open any LAN.
  - Compilation: a rule whose `To` names a site becomes a grant with `MeshGrant.Site = true`
    (contract change in `pkg/policy/types.go`) in the snapshot of each connector of that
    site. Site grants apply only to the connector's routes; the other grants apply only to
    its tunnel addresses (`Compiled.MeshAllows` skips site grants, new
    `Compiled.SiteAllows` uses only them). A site in `From` is expanded to its connectors'
    device IDs in `FromDevices`.
- Edge: a destination inside the routes of another device of the same tenant takes the mesh
  path, exactly like a tunnel address: the flow passes only when the target's snapshot (the
  active connector's) allows the source with a mesh rule, and the target is live on this Edge
  (or on a backbone Edge, ADR-0050). Before this ADR such flows were dropped on the way back,
  so no working setup changes behaviour.
- Connector, routed mode only: new connections from the tunnel to the site subnets are
  accepted (`-i <tun> -d <LAN subnet> -j ACCEPT` before the drop). The Edge has already
  decided; the connector keeps dropping everything else from the tunnel. NAT mode does not
  change: its LAN stays unreachable from outside.
- Edge host firewall: the `FORWARD` rule that let mesh traffic go from the TUN back into the
  TUN only between tunnel addresses now accepts any TUN-to-TUN traffic, because site subnets
  are private ranges that the next rules drop. This is safe: the Edge filter decides every
  packet it writes to the TUN and checks again every packet it reads back
  (`deploy/dev/edge-entrypoint.sh`, also used by the release image; operators with their own
  firewall rules must do the same).
- Flow records: the Edge writes the mesh flow as today (`where = edge`, rule ID of the mesh
  rule), with the LAN (or mapped) address as destination.

## Consequences

- Remote users reach printers, servers and NAS of a branch, and sites reach each other, with
  the same rule model as device-to-device traffic, default deny.
- A host in a site is reachable only on the ports the mesh rules open; there is still no
  inbound path for NAT sites.
- Direct links (ADR-0034) do not apply to site traffic: it always goes through the Edge.
- Work order: contract; Control Plane expansion of `Sites` in mesh rules (validation: the
  site exists in the tenant and is routed); Edge mesh path for routed destinations; connector
  accept rule; portal mesh rule editor (site picker); docs (branch office, mapping, device
  mesh); e2e: a client reaches a host behind a routed site only when a rule allows it.
