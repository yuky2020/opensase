# ADR-0058: Local names while connected

Status: Accepted (2026-12-21). The lead approved it and applied the contract changes
(`pkg/api/types.go`, `pkg/policy/types.go`).

## Context

ADR-0054 lets a connected device reach its own LAN by IP address. Names do not work: the client
sends every DNS query to the tunnel resolvers (NRPT catch-all rule on Windows, `~.` on
systemd-resolved, the VPN DNS on Android), and the kill switch blocks port 53 outside the tunnel.
So `nas.lan`, `printer.home` or `router.fritz.box`, which only the home or office router knows,
fail. mDNS names (`printer.local`) fail too: the desktop kill switch does not permit the mDNS
multicast groups `224.0.0.251` and `ff02::fb`. Found while testing ADR-0054 on a Windows 11 VM
(2026-12-10); the guides now tell users to use IP addresses.

Sending names to the LAN resolver is a DNS leak by definition: the LAN resolver (often an ISP
router or a hotel network) sees the query, and its answer is not filtered by the tenant policy.
The design must keep that leak to names under suffixes that the admin chose, and keep every other
name in the tunnel.

## Decision

Tenant policy (`api.TenantPolicy`, contract change):

- `localDomains []string`: DNS suffixes that resolve through the resolver of the device's own
  network. Absent or empty means the default list `lan`, `home`, `home.arpa`, `localdomain`.
  `["-"]` means none.
- `localMdns bool`: permit mDNS (`.local`) on the physical interfaces. Default false.
- Both are ignored when `enforceFullTunnel` is set or when the effective excluded network list
  (ADR-0054) is empty: local names make sense only when local networks are reachable.
- Validation (Control Plane, on `policy set`): at most 16 suffixes; each a valid DNS name in
  lower case without a trailing dot; no public suffix (`golang.org/x/net/publicsuffix`, already a
  dependency: `com`, `co.uk` and the like are rejected; `lan`, `home` and `localdomain` are not
  on the list, and `home.arpa`, which is, stays allowed because RFC 8375 reserves it for homes); no suffix equal to,
  inside or containing the tenant internal zone (`dns.zone`), a conditional forwarder zone
  (`dns.forwarders`) or a private app domain (ADR-0013), so company names always stay in the tunnel.

Snapshot (`policy.FirewallPolicy`, contract change): `localDomains []string` (the effective list,
empty when not applicable) and `localMdns bool`.

Device behaviour:

- **Windows:** one NRPT rule per suffix (`.lan` and so on) pointing at the DNS servers of the
  physical interface that holds the default route (learned from DHCP, re-read when the interface
  changes). The NRPT picks the most specific rule, so these beat the catch-all tunnel rule. The
  kill switch permits port 53 to those server addresses only when they are inside the bypass set
  (ADR-0054) and only for the DNS Client service (`svchost.exe` with the `Dnscache` service SID),
  so another process cannot use the LAN resolver for arbitrary names. With `localMdns`, it permits
  UDP 5353 to and from `224.0.0.251` and `ff02::fb` on the physical interfaces.
- **Linux:** with systemd-resolved, the physical link gets the routing domains `~lan`, `~home` and
  so on (`resolvectl domain`), while the tunnel link keeps `~.`; the link's own search domains
  (from DHCP) are removed until disconnect, so no name outside the list goes to the LAN resolver; the nft kill switch permits port
  53 to the link's DNS servers in the bypass set only for the `systemd-resolve` user
  (`meta skuid`). Without systemd-resolved (managed `/etc/resolv.conf` fallback) local names stay
  unsupported and the client logs it once. `localMdns` permits UDP 5353 multicast as on Windows
  (Avahi then resolves `.local`).
- **Android:** not supported. `VpnService` gives the VPN one DNS configuration for all names and
  no per-domain routing before API 33. The app documents that local names need IP addresses.
- The client re-applies on a snapshot that changes either field, as ADR-0054 does for routes.
- Queries for local names never reach the Edge, so they are not logged, filtered or counted.

Admin portal: the "Local networks" card on the Policy page gets a "Local names" list (pre-filled
with the default list) and a "Resolve .local names (mDNS)" switch, both hidden when "Enforce full
tunnel" is on.

## Alternatives considered

- **Forward local suffixes from the Edge resolver:** the Edge cannot reach the device's LAN
  resolver. Rejected.
- **Permit port 53 to the LAN resolver for every process:** simpler, but any app could then send
  any name to the LAN resolver and bypass DNS filtering entirely. Rejected.
- **Keep it unsupported:** users must learn IP addresses, which DHCP can change. The ADR-0054 KB
  article remains the fallback where this ADR does not apply (Android, no systemd-resolved).

## Consequences

- With the default list, names under `.lan`, `.home`, `.home.arpa` and `.localdomain` resolve
  through the local router while connected. Those queries leave the device outside the tunnel and
  are not filtered: the router, and whoever runs it, sees them.
- A hostile LAN can answer a local name with any address. The answer only matters inside the
  excluded networks: an address outside them still goes through the tunnel and the tenant policy.
- mDNS stays off unless the admin turns it on, because it announces and queries on the local link.
- Clients older than this release ignore both fields and keep resolving every name in the tunnel.
- Tests: unit tests for validation, the resolvectl parsing and the nft rules. The e2e client image
  has no systemd-resolved, so the e2e checks that a public suffix is refused, that mDNS opens and
  that port 53 stays closed. Real lookups of `nas.lan` on Windows and on Linux with
  systemd-resolved still need a manual test.
