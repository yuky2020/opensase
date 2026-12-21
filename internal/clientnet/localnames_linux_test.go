package clientnet

import (
	"net/netip"
	"slices"
	"testing"
)

func TestResolvectlParsing(t *testing.T) {
	tests := []struct {
		name string
		out  string
		want []netip.Addr
	}{
		{"one link", "Link 2 (eth0): 192.168.1.1 fe80::1%2\n", []netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("fe80::1%2")}},
		{"port and SNI", "Link 3 (wlan0): 192.0.2.1:853#dns.example [2001:db8::1]:53\n", []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}},
		{"no servers", "Link 2 (eth0):\n", nil},
		{"garbage", "Global: x\nnot a link\n", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseResolvers(resolvectlField([]byte(tc.out))); !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestLocalDomainArgs(t *testing.T) {
	want := []string{"domain", "eth0", "~lan", "~home.arpa"}
	if got := localDomainArgs("eth0", []string{"lan", "home.arpa"}); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
