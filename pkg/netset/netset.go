// Package netset does set arithmetic on IP prefixes: the networks a device keeps outside the
// tunnel and the routes that cover everything else (ADR-0054).
package netset

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
)

// Parse parses CIDRs and masks them to their network address.
func Parse(cidrs []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("netset: %q: %w", c, err)
		}
		if p.Addr().Zone() != "" {
			return nil, fmt.Errorf("netset: %q: zone not allowed", c)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// Subtract returns the addresses in base that are not in remove, as a sorted list of
// non-overlapping prefixes with adjacent siblings merged. IPv4 and IPv6 never mix:
// 0.0.0.0/0 does not contain ::ffff:0:0/96 and the reverse.
func Subtract(base, remove []netip.Prefix) []netip.Prefix {
	cur := Normalize(base)
	for _, r := range Normalize(remove) {
		next := make([]netip.Prefix, 0, len(cur))
		for _, p := range cur {
			next = subtractOne(next, p, r)
		}
		cur = next
	}
	return Normalize(cur)
}

// Complement returns every address of both families that is not in excluded.
func Complement(excluded []netip.Prefix) []netip.Prefix {
	return Subtract([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}, excluded)
}

// subtractOne appends p minus r to dst.
func subtractOne(dst []netip.Prefix, p, r netip.Prefix) []netip.Prefix {
	if p.Addr().Is4() != r.Addr().Is4() || !p.Overlaps(r) {
		return append(dst, p)
	}
	if r.Bits() <= p.Bits() { // r contains p
		return dst
	}
	// p strictly contains r: keep the half without r, split the other one.
	for p.Bits() < r.Bits() {
		lo, hi := halves(p)
		if lo.Contains(r.Addr()) {
			dst = append(dst, hi)
			p = lo
		} else {
			dst = append(dst, lo)
			p = hi
		}
	}
	return dst
}

// halves splits p into its two prefixes one bit longer. p.Bits() < p.Addr().BitLen().
func halves(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	b := p.Bits()
	lo := netip.PrefixFrom(p.Addr(), b+1)
	a := p.Addr()
	if a.Is4() {
		v := a.As4()
		v[b/8] |= 0x80 >> (b % 8)
		return lo, netip.PrefixFrom(netip.AddrFrom4(v), b+1)
	}
	v := a.As16()
	v[b/8] |= 0x80 >> (b % 8)
	return lo, netip.PrefixFrom(netip.AddrFrom16(v), b+1)
}

// Normalize masks the prefixes, drops the ones contained in another, merges adjacent
// siblings into their parent and sorts the result (IPv4 first, then by address and length).
// IPv4-mapped IPv6 prefixes (::ffff:0:0/96) stay IPv6, like in Subtract.
func Normalize(in []netip.Prefix) []netip.Prefix {
	ps := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if p.IsValid() {
			ps = append(ps, netip.PrefixFrom(p.Addr().WithZone(""), p.Bits()).Masked())
		}
	}
	for {
		slices.SortFunc(ps, comparePrefix)
		// Drop prefixes contained in an earlier one: after sorting a container comes first.
		out := ps[:0]
		for _, p := range ps {
			if n := len(out); n > 0 && out[n-1].Addr().Is4() == p.Addr().Is4() && out[n-1].Bits() <= p.Bits() && out[n-1].Contains(p.Addr()) {
				continue
			}
			out = append(out, p)
		}
		ps = out
		merged := false
		out = make([]netip.Prefix, 0, len(ps))
		for i := 0; i < len(ps); i++ {
			if i+1 < len(ps) && ps[i].Bits() > 0 && ps[i].Bits() == ps[i+1].Bits() && ps[i].Addr().Is4() == ps[i+1].Addr().Is4() {
				parent := netip.PrefixFrom(ps[i].Addr(), ps[i].Bits()-1).Masked()
				if lo, hi := halves(parent); lo == ps[i] && hi == ps[i+1] {
					out = append(out, parent)
					i++
					merged = true
					continue
				}
			}
			out = append(out, ps[i])
		}
		ps = out
		if !merged {
			return ps
		}
	}
}

func comparePrefix(a, b netip.Prefix) int {
	if a.Addr().Is4() != b.Addr().Is4() {
		if a.Addr().Is4() {
			return -1
		}
		return 1
	}
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return cmp.Compare(a.Bits(), b.Bits())
}

// Strings formats prefixes as CIDR strings.
func Strings(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

// Bypass returns the networks a device keeps outside the tunnel (ADR-0054): excluded minus
// tunnel. Entries that do not parse are skipped; the Control Plane validates both lists.
func Bypass(excluded, tunnel []string) []netip.Prefix {
	ex := parseLenient(excluded)
	if len(ex) == 0 {
		return nil
	}
	return Subtract(ex, parseLenient(tunnel))
}

func parseLenient(cidrs []string) []netip.Prefix {
	var out []netip.Prefix
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil && p.Addr().Zone() == "" {
			out = append(out, p.Masked())
		}
	}
	return out
}

// IsLinkLocal reports whether p lies inside 169.254.0.0/16 or fe80::/10: such networks
// are reached on-link and never through a gateway.
func IsLinkLocal(p netip.Prefix) bool {
	for _, ll := range linkLocal {
		if ll.Addr().Is4() == p.Addr().Is4() && ll.Bits() <= p.Bits() && ll.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

var linkLocal = []netip.Prefix{netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10")}

// DefaultExcluded returns the tenant default when excludedNetworks is empty (ADR-0054):
// RFC 1918 and IPv6 link-local.
func DefaultExcluded() []string {
	return []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fe80::/10"}
}

// nonPublic lists the ranges that are not public unicast addresses. Forwarded traffic must
// not reach them (ADR-0060): internal destinations are private apps and routed sites, with
// their own entitlement. It includes the ranges that
// embed or translate to another address (NAT64, 6to4, Teredo, IPv4-compatible).
var nonPublic = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3",
		"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:2::/48", "2002::/16",
		"fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// IsPublic reports whether a is a public unicast address.
func IsPublic(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.Zone() != "" {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
