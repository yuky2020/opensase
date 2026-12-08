package clientnet

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
)

// WANMarkBase is the base firewall mark used by multi-WAN uplink probes (ADR-0052).
// Uplink i uses mark WANMarkBase+i to select its dedicated probe routing table.
const WANMarkBase uint32 = 0x51830

// Uplink describes one WAN interface and its optional IPv4 next-hop gateway (ADR-0052).
// An invalid GW indicates a point-to-point interface with no next hop.
type Uplink struct {
	Dev string
	GW  netip.Addr
}

func lookupHostIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// resolveBypassWith resolves hosts to deduplicated, unmapped, zoneless addresses in input
// order, skipping hosts that fail to resolve.
func resolveBypassWith(ctx context.Context, hosts []string, lookup func(context.Context, string) ([]netip.Addr, error)) []netip.Addr {
	seen := make(map[netip.Addr]bool)
	var out []netip.Addr
	for _, h := range hosts {
		var addrs []netip.Addr
		if a, err := netip.ParseAddr(h); err == nil {
			addrs = []netip.Addr{a}
		} else {
			if lookup == nil {
				continue
			}
			var lerr error
			addrs, lerr = lookup(ctx, h)
			if lerr != nil {
				// Not fatal: the Edge must work while the Control Plane is unreachable (ADR-0014).
				// The session is already up, so the Edge host resolved; an unresolvable Control
				// Plane host just gets no bypass route, and reaches it through the tunnel later.
				slog.WarnContext(ctx, "bypass host does not resolve; no bypass route", "host", h, "err", lerr)
				continue
			}
		}
		for _, a := range addrs {
			a = a.Unmap().WithZone("")
			if !a.IsValid() || seen[a] {
				continue
			}
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

// ResolveBypass resolves bypass hostnames and IP literals with the same lookup and
// deduplication used for host bypass routes.
func ResolveBypass(ctx context.Context, hosts []string) []netip.Addr {
	return resolveBypassWith(ctx, hosts, lookupHostIPs)
}
