package main

import (
	"net"
	"net/netip"
	"testing"
)

func TestSiteExitAllowed(t *testing.T) {
	siteNets := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}
	host := []netip.Addr{netip.MustParseAddr("203.0.113.7")}
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"203.0.113.8", true},
		{"::ffff:203.0.113.8", true},
		{"2606:4700::1", true},
		{"198.51.100.20", false},        // public address inside the site
		{"::ffff:198.51.100.20", false}, // the same, IPv4-mapped
		{"2001:db8:1::5", false},
		{"203.0.113.7", false}, // the connector itself
		{"10.0.0.1", false},
		{"100.64.0.1", false}, // the Edge's tunnel address
		{"169.254.169.254", false},
		{"127.0.0.1", false},
	} {
		if got := siteExitAllowed(netip.MustParseAddr(tc.addr), siteNets, host); got != tc.want {
			t.Errorf("%s: allowed = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestInTunnel(t *testing.T) {
	for addr, want := range map[string]bool{"100.64.0.5": true, "fd7a:5a5e::5": true, "192.0.2.4": false, "2001:db8::4": false} {
		if got := inTunnel(&net.UDPAddr{IP: net.ParseIP(addr)}); got != want {
			t.Errorf("%s: in tunnel = %v, want %v", addr, got, want)
		}
	}
}
