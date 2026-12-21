# ADR-0060: Forwarding control

Status: Accepted (2026-12-21) by the lead, with the fallback chosen per rule. Steps 1-4 and
their part of step 5 are implemented. **Amendment** accepted on 2026-12-21: the transport to a
site, see [Amendment](#amendment-transport-to-a-site). Builds on ADR-0013 (Connector), ADR-0041 (sites),
ADR-0045 (egress IP), ADR-0049 (Connector UDP) and ADR-0053 (reach hosts in a site).

## Context

Every public destination leaves the network at the Edge, from the Edge's shared address or the
tenant's dedicated one (ADR-0045). Connectors carry only private apps published by name
(ADR-0013), and Branch Connectors carry only their own LAN subnets (ADR-0053). Admins cannot
say "traffic to these names leaves from our datacenter" or "this group reaches that SaaS from
the Milan office". Common reasons:

- a SaaS or partner API allows only the company's own public addresses (office, datacenter);
- a name resolves differently inside the company network (split DNS, geo-located answers);
- a regulated flow must leave from a given country or site;
- a legacy service is reachable only through a site link.

Other SASE products call this forwarding control. Two constraints shape it here:

- A Connector dials only the `name:port` pairs of its `ConnectorConfig`, so a compromised Edge
  cannot use it to scan or pivot (ADR-0013 §6). Forwarding must keep that property.
- Forwarding must never change *whether* a flow is allowed. Firewall, web, category, IPS and
  isolation decisions stay as they are; forwarding only picks the way out of an allowed flow.

## Decision

### Forwarding rules (contract change, `pkg/policy/types.go`)

A tenant policy gets an ordered list of forwarding rules, evaluated only by the Edge:

```go
type ForwardingRule struct {
	ID          string
	Priority    int
	Description string
	Match    Match            // Domains, Ports, Protocols; CIDRs, Countries, ASNs, SrcCIDRs (site target only)
	Users    []string         // resolved by the Control Plane, like Rule.Users
	Groups   []string
	Posture  PostureCondition
	Via      ForwardingTarget
	Fallback string           // "block" (default) or "edge" when no target is live
}

type ForwardingTarget struct {
	Kind           string // "edge" | "connector" | "site"
	ConnectorGroup string // Kind == "connector"
	Site           string // Kind == "site": site ID
}
```

- `Snapshot.Forwarding []ForwardingRule`, compiled per device like tenant rules: the Control
  Plane keeps a rule only in the snapshots of matching users, groups and posture, then clears
  those fields. Devices validate and ignore it.
- First match by priority wins; no match means `edge` (today's behaviour). A `Kind: "edge"` rule
  exists to carve exceptions out of a broader rule.
- **The admin sets the fallback in each rule**: `block` or `edge`, always shown in the portal's
  rule editor. A rule that leaves it empty blocks: a rule written for compliance must not silently
  leave from the Edge. Blocked flows are recorded with rule `forward-unavailable:<rule id>`.
- The Control Plane refuses a rule whose target does not exist in the tenant, a connector
  target with conditions it cannot honour (CIDRs, Countries, ASNs: see below), and a site target
  whose site does not allow egress (`Site.Egress`, below).

### Through an App Connector

The Connector dials the real name with its own resolver, so split DNS and geo answers come from
its network, and the destination sees the Connector's public address.

- **Inspected web traffic.** The inspected path already terminates TLS and opens its own
  upstream connection (`egressTCPDialer` in `internal/edge/inspect.go`). For a matching flow it
  opens a `POST /v1/dial` stream to a live Connector of the group instead of dialling directly,
  with the request's host name and port. Web policy, DLP, malware scanning and flow records keep
  working unchanged.
- **Other TCP and UDP flows.** The Edge resolver answers a matching name with a synthetic address
  from the existing private-app range, and the broker path of ADR-0013/0049 carries the flow,
  exactly as for a private app. A forwarding rule that matches only by name and port is therefore
  enough for any protocol.
- **Connector allowlist (contract change, `pkg/api/types.go`).** `ConnectorConfig` gains
  `Forward []ConnectorForward{Domains, Ports, UDPPorts}`, compiled from the rules that target the
  Connector's group. The Connector dials a forwarded name only if it matches, and refuses a
  forwarded name whose answer is private, loopback or link-local: internal destinations stay
  private apps, with their own entitlement.
- Address conditions (CIDRs, Countries, ASNs) cannot be honoured: the Connector receives a name,
  not a packet. The Control Plane refuses them for connector targets.

### Through a Branch Connector (site)

- The Edge routes matching packets into the tunnel of the site's active connector, as the mesh
  path does for site subnets (ADR-0053). The connector masquerades them out of its WAN.
- New site setting `Egress bool` (contract change, `api.Site`): only then does the connector
  accept forwarded traffic from the tunnel to destinations outside its subnets, and only to
  public addresses. Without it the Control Plane refuses site targets.
- All `Match` conditions work, including CIDRs, Countries, ASNs and SrcCIDRs, because the Edge
  decides per packet with the host name it already tracks for categories.
- DNS stays on the Edge resolver in this ADR. Resolving forwarded names at the site is later work.
- HA follows the site: traffic goes to the active connector, and moves on failover (ADR-0041).

### Visibility

- `FlowRecord.Egress` (contract change): `edge`, `connector:<id>` or `site:<id>`, and
  `FlowRecord.ForwardRule` holds the forwarding rule ID, so `Decision` keeps the rule that allowed
  the flow. The portal's flow view gets an *Exit* column.
- Portal: a **Forwarding** tab next to the firewall rules, with the rule list, target picker and
  a **Test a destination** button that opens the **Policy test** page, which shows the forwarding
  rule and exit for a chosen device.

## Approaches considered

1. **One rule model, the transport chosen by the target (chosen).** Reuses the broker, the
   inspected path and the mesh path; keeps the Connector allowlist; each target supports the
   conditions it can enforce.
2. **Everything through DNS steering.** Simple, but only names: no country, CIDR or source
   conditions, and no site target, since a Branch Connector has no broker.
3. **Everything at the packet level.** Covers every condition, but App Connectors have no L3
   tunnel, and the Connector could not check what it forwards, which breaks ADR-0013 §6.

## Order of work

1. Contract changes; Control Plane compilation and validation; snapshot field.
2. Connector target: inspected-path dialer, synthetic-address steering, `ConnectorConfig.Forward`
   and the Connector's checks; `FlowRecord.Egress`.
3. Portal: Forwarding tab and flow *Exit* column; docs (admin guide, KB "Send traffic out through
   a connector").
4. Site target: `Site.Egress`, Edge packet steering, connector WAN egress rules.
5. e2e: a forwarded name answered by a test origin that only accepts the Connector's address;
   fallback block when the Connector stops; site egress through the dev Branch Connector.

## Consequences

- Admins can pin traffic to company addresses and networks without a full-tunnel VPN to the
  datacenter.
- Forwarded traffic costs the Connector's or site's bandwidth and adds its latency; the portal
  shows it per rule (flow records).
- The Connector becomes an egress point for public names. Its allowlist and the refusal of
  private answers keep it from being a pivot; a rule that forwards `*` to a Connector is allowed
  but flagged in the portal.
- Later: resolve forwarded names at the site; Edge-to-Edge egress over the backbone (ADR-0050,
  "leave from the Frankfurt Edge"); per-rule egress IP (ADR-0045); isolation sessions following
  forwarding rules.

## Amendment: transport to a site

"The Edge routes matching packets into the tunnel of the site's active connector, as the mesh path
does" cannot work for public addresses. The Edge has one WireGuard device for every tenant, and
WireGuard picks the peer from the destination address (allowed IPs), one peer per prefix. Site
subnets are unique, a public address is not: two tenants, or two rules of one tenant, can send the
same address to different exits. The replies would also be dropped, because their public source
address is not in the connector's allowed IPs.

**Decision.** The Edge wraps each packet of a flow whose exit is a site in GENEVE (`pkg/geneve`,
RFC 8926), addressed to the active connector's tunnel address, and the connector wraps the replies
the same way. The outer packet is ordinary tunnel traffic, so WireGuard, its post-quantum keys and
the backbone (ADR-0050) carry it unchanged, also when the connector is on another Edge.

- **Edge.** The packet filter decides the flow as today, on the real addresses, and only then wraps
  it. A wrapped reply is accepted only from the connector that holds the flow, only for a flow in
  the connection table, and is matched on the inner addresses. Any other GENEVE packet from a
  device is dropped.
- **Connector.** It unwraps only packets that come through the tunnel from the Edge (never from a
  direct device link), only while its signed snapshot says that it is the active connector of a site
  that allows egress (`Snapshot.siteEgress`), and connects only to public addresses that are not in
  the site's subnets nor its own. A userspace TCP/IP stack (gVisor, the one WireGuard for Go already
  depends on) ends each TCP and UDP flow and opens it again on the site's line, so it needs no
  iptables, routing or `rp_filter` changes on the host. The setting is enforced on the connector
  itself, not only on the Edge.
- **Protocols.** TCP and UDP. Ping applies the rule's fallback.
- **Web inspection.** An inspected flow ends at the Edge, which opens its own connection: that
  connection takes the same wrapped path, from the device's tunnel address, through the same kind
  of userspace stack.
- **Packet size.** Wrapping costs 36 bytes (IPv4, UDP and GENEVE headers) outside the tunnel MTU:
  both ends wrap and unwrap before the kernel interface. With the default MTU of 1280 the WireGuard
  packet still fits in 1500 bytes; keep the Edge's `-mtu` at 1380 or less.
- **Intrusion prevention** (ADR-0046) works on packets that the Edge's kernel forwards, so it does
  not see flows that leave through a site or a connector.
- **Older connectors** do not report support for it; a rule that targets their site applies its
  fallback.

Rejected: per-destination allowed IPs (ambiguous between tenants and rules); one WireGuard device
per site (a second set of keys, ports and post-quantum sessions); name-only steering through the
broker, as for an App Connector (loses the CIDR, country, ASN and source conditions, which are the
reason to choose a site).
