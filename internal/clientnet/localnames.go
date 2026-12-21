package clientnet

import (
	"net/netip"
	"slices"
	"strings"
)

// Local names while connected (ADR-0058): names under the admin's local suffixes resolve through
// the resolver of the device's own network, every other name stays in the tunnel. Only the
// operating system resolver may reach that resolver, and only when it sits in a local network
// kept outside the tunnel (ADR-0054).

// mDNS multicast groups (RFC 6762), permitted on the physical interfaces when LocalMDNS is set.
var (
	mdnsGroup4 = netip.MustParseAddr("224.0.0.251")
	mdnsGroup6 = netip.MustParseAddr("ff02::fb")
)

// localDNSServers returns the resolvers of the physical network that local names may use: those
// inside the local networks kept outside the tunnel, without loopback stubs and duplicates, zones
// dropped, sorted. A resolver outside them (a public one set by DHCP) is never used, so local
// names cannot leave the LAN.
func localDNSServers(servers []netip.Addr, nets []netip.Prefix) []netip.Addr {
	var out []netip.Addr
	for _, s := range servers {
		s = s.Unmap().WithZone("")
		if !s.IsValid() || s.IsLoopback() || s.IsUnspecified() || slices.Contains(out, s) {
			continue
		}
		for _, p := range nets {
			if p.Contains(s) {
				out = append(out, s)
				break
			}
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// localSuffixes normalises the snapshot's suffix list: lower case, no leading or trailing dot,
// no empty entries or duplicates. The Control Plane already validated the names.
func localSuffixes(in []string) []string {
	var out []string
	for _, s := range in {
		s = strings.Trim(strings.ToLower(strings.TrimSpace(s)), ".")
		if s == "" || slices.Contains(out, s) {
			continue
		}
		out = append(out, s)
	}
	return out
}
