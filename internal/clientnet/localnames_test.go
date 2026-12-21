package clientnet

import (
	"net/netip"
	"slices"
	"testing"
)

func TestLocalDNSServers(t *testing.T) {
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("fd00::/8")}
	addrs := func(ss ...string) []netip.Addr {
		var out []netip.Addr
		for _, s := range ss {
			out = append(out, netip.MustParseAddr(s))
		}
		return out
	}
	tests := []struct {
		name    string
		servers []netip.Addr
		nets    []netip.Prefix
		want    []netip.Addr
	}{
		{"router in the LAN", addrs("192.168.1.1"), lan, addrs("192.168.1.1")},
		{"public resolver from DHCP is dropped", addrs("8.8.8.8", "192.168.1.1"), lan, addrs("192.168.1.1")},
		{"loopback stub is dropped", addrs("127.0.0.53", "::1"), lan, nil},
		{"zone is dropped and duplicates merged", addrs("fe80::1%eth0", "fe80::1", "fd00::53"), lan, addrs("fd00::53", "fe80::1")},
		{"mapped IPv4", addrs("::ffff:192.168.1.1"), lan, addrs("192.168.1.1")},
		{"no local networks", addrs("192.168.1.1"), nil, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := localDNSServers(tc.servers, tc.nets); !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestLocalSuffixes(t *testing.T) {
	tests := []struct {
		in, want []string
	}{
		{[]string{"lan", "Home", ".home.arpa.", " lan ", ""}, []string{"lan", "home", "home.arpa"}},
		{nil, nil},
		{[]string{"."}, nil},
	}
	for _, tc := range tests {
		if got := localSuffixes(tc.in); !slices.Equal(got, tc.want) {
			t.Errorf("localSuffixes(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNetworkSettingsChanged(t *testing.T) {
	base := Config{
		KillSwitch:    true,
		LocalNetworks: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")},
		LocalDomains:  []string{"lan"},
	}
	tests := []struct {
		name   string
		change func(*Config)
		want   bool
	}{
		{"same", func(*Config) {}, false},
		{"kill switch", func(c *Config) { c.KillSwitch = false }, true},
		{"local networks", func(c *Config) { c.LocalNetworks = nil }, true},
		{"local domains", func(c *Config) { c.LocalDomains = []string{"lan", "fritz.box"} }, true},
		{"mDNS", func(c *Config) { c.LocalMDNS = true }, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			next := base
			tc.change(&next)
			if got := NetworkSettingsChanged(base, next); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}
