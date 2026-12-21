package netset

import (
	"net/netip"
	"testing"
)

func prefixBounds(p netip.Prefix) (first, last netip.Addr) {
	p = p.Masked()
	first = p.Addr()
	bits := p.Bits()
	if first.Is4() {
		b := first.As4()
		for i := bits; i < 32; i++ {
			b[i/8] |= byte(1) << (7 - i%8)
		}
		return first, netip.AddrFrom4(b)
	}
	b := first.As16()
	for i := bits; i < 128; i++ {
		b[i/8] |= byte(1) << (7 - i%8)
	}
	return first, netip.AddrFrom16(b)
}

func TestIsPublic(t *testing.T) {
	tests := []struct {
		name string
		addr netip.Addr
		want bool
	}{
		// Public IPv4 and IPv6
		{"public v4 8.8.8.8", netip.MustParseAddr("8.8.8.8"), true},
		{"public v4 1.1.1.1", netip.MustParseAddr("1.1.1.1"), true},
		{"public v6 cloudflare", netip.MustParseAddr("2606:4700:4700::1111"), true},
		{"public v6 google", netip.MustParseAddr("2a00:1450::1"), true},

		// Just outside non-public ranges
		{"below 172.16/12", netip.MustParseAddr("172.15.255.255"), true},
		{"above 172.16/12", netip.MustParseAddr("172.32.0.0"), true},
		{"below 100.64/10", netip.MustParseAddr("100.63.255.255"), true},
		{"above 100.64/10", netip.MustParseAddr("100.128.0.0"), true},
		{"above 10/8", netip.MustParseAddr("11.0.0.0"), true},
		{"below 10/8", netip.MustParseAddr("9.255.255.255"), true},

		// Explicit non-public addresses (guard against removing prefixes from nonPublic)
		{"rfc1918 10/8", netip.MustParseAddr("10.0.0.1"), false},
		{"rfc1918 172.16/12 low", netip.MustParseAddr("172.16.0.1"), false},
		{"rfc1918 172.16/12 high", netip.MustParseAddr("172.31.255.255"), false},
		{"rfc1918 192.168/16", netip.MustParseAddr("192.168.1.1"), false},
		{"cgnat 100.64/10", netip.MustParseAddr("100.64.0.1"), false},
		{"loopback v4", netip.MustParseAddr("127.0.0.1"), false},
		{"link-local v4", netip.MustParseAddr("169.254.169.254"), false},
		{"unspecified v4", netip.MustParseAddr("0.0.0.0"), false},
		{"multicast v4", netip.MustParseAddr("224.0.0.1"), false},
		{"broadcast v4", netip.MustParseAddr("255.255.255.255"), false},
		{"loopback v6", netip.MustParseAddr("::1"), false},
		{"unspecified v6", netip.MustParseAddr("::"), false},
		{"ula v6", netip.MustParseAddr("fd00::1"), false},
		{"link-local v6", netip.MustParseAddr("fe80::1"), false},
		{"multicast v6", netip.MustParseAddr("ff02::1"), false},
		{"nat64", netip.MustParseAddr("64:ff9b::a00:1"), false},
		{"6to4", netip.MustParseAddr("2002:a00:1::"), false},
		{"teredo", netip.MustParseAddr("2001::1"), false},
		{"v4-mapped rfc1918", netip.MustParseAddr("::ffff:10.0.0.1"), false},
		{"v4-mapped loopback", netip.MustParseAddr("::ffff:127.0.0.1"), false},
		{"zoned link-local", netip.MustParseAddr("fe80::1%eth0"), false},
		{"zoned public", netip.MustParseAddr("2606:4700:4700::1111%eth0"), false},
		{"zero addr", netip.Addr{}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsPublic(tc.addr); got != tc.want {
				t.Fatalf("IsPublic(%v) = %v, want %v", tc.addr, got, tc.want)
			}
		})
	}

	t.Run("nonPublic prefix bounds", func(t *testing.T) {
		for _, p := range nonPublic {
			t.Run(p.String(), func(t *testing.T) {
				first, last := prefixBounds(p)
				if !p.Contains(first) || !p.Contains(last) {
					t.Fatalf("prefixBounds(%s) = (%s, %s), outside prefix", p, first, last)
				}
				if IsPublic(first) {
					t.Errorf("IsPublic(%s) [first of %s] = true, want false", first, p)
				}
				if IsPublic(last) {
					t.Errorf("IsPublic(%s) [last of %s] = true, want false", last, p)
				}
			})
		}
	})
}
