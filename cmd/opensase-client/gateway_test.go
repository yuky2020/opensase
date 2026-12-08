package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestParseGatewayCIDRs(t *testing.T) {
	tests := []struct {
		in      string
		want    []string
		wantErr bool
	}{
		{"10.30.0.0/24", []string{"10.30.0.0/24"}, false},
		{" 10.30.0.7/24 , 192.168.1.0/24 ", []string{"10.30.0.0/24", "192.168.1.0/24"}, false},
		{"fd00::/64", []string{"fd00::/64"}, false},
		{"fd00:1::7/64", []string{"fd00:1::/64"}, false},
		{"10.30.0.0/24, fd00:1::/64", []string{"10.30.0.0/24", "fd00:1::/64"}, false},
		{"fd7a:5a5f::/48", []string{"fd7a:5a5f::/48"}, false},
		{"2001:db8:1::/48", []string{"2001:db8:1::/48"}, false},
		{"", nil, true},
		{"0.0.0.0/0", nil, true},
		{"::/0", nil, true},
		{"fe80::/64", nil, true},
		{"fe80::/10", nil, true},
		{"fd7a:5a5e::/64", nil, true},
		{"fd7a:5a5e::/48", nil, true},
		{"fd7a:5a5e::/32", nil, true},
		{"fc00::/7", nil, true},
		{"::ffff:10.30.0.0/120", nil, true},
		{"10.30.0.0", nil, true},
	}
	for _, tc := range tests {
		got, err := parseGatewayCIDRs(tc.in)
		if (err != nil) != tc.wantErr {
			t.Fatalf("%q: err %v", tc.in, err)
		}
		var s []string
		for _, p := range got {
			s = append(s, p.String())
		}
		if !slices.Equal(s, tc.want) {
			t.Errorf("%q: %v want %v", tc.in, s, tc.want)
		}
	}
}

func TestParseGatewayMap(t *testing.T) {
	gw := []netip.Prefix{
		netip.MustParsePrefix("192.168.1.0/24"),
		netip.MustParsePrefix("10.30.0.0/24"),
		netip.MustParsePrefix("10.31.0.0/16"),
		netip.MustParsePrefix("fd00:1::/64"),
		netip.MustParsePrefix("fd00:2::/120"),
	}
	tests := []struct {
		name    string
		in      string
		want    []string
		wantErr bool
	}{
		{
			name: "single ipv4",
			in:   "192.168.1.0/24=10.201.1.0/24",
			want: []string{"192.168.1.0/24=10.201.1.0/24"},
		},
		{
			name: "trims spaces and masks host bits",
			in:   " 192.168.1.7/24 = 10.201.1.9/24 ",
			want: []string{"192.168.1.0/24=10.201.1.0/24"},
		},
		{
			name: "multiple ipv4 and ipv6",
			in:   "192.168.1.0/24=10.201.1.0/24, fd00:1::/64=fd00:201::/64",
			want: []string{"192.168.1.0/24=10.201.1.0/24", "fd00:1::/64=fd00:201::/64"},
		},
		{name: "empty", in: "", wantErr: true},
		{name: "missing equals", in: "192.168.1.0/24", wantErr: true},
		{name: "bad lan cidr", in: "192.168.1.0=10.201.1.0/24", wantErr: true},
		{name: "bad mapped cidr", in: "192.168.1.0/24=10.201.1.0", wantErr: true},
		{name: "lan not in gateway", in: "172.16.0.0/24=10.201.1.0/24", wantErr: true},
		{name: "lan subset of gateway not exact", in: "192.168.1.0/25=10.201.1.0/25", wantErr: true},
		{name: "different prefix length", in: "192.168.1.0/24=10.201.1.0/25", wantErr: true},
		{name: "different family", in: "192.168.1.0/24=fd00:201::/24", wantErr: true},
		{name: "duplicate lan", in: "192.168.1.0/24=10.201.1.0/24,192.168.1.0/24=10.202.1.0/24", wantErr: true},
		{name: "mapped equals lan", in: "192.168.1.0/24=192.168.1.0/24", wantErr: true},
		{name: "mapped overlaps other gateway cidr", in: "192.168.1.0/24=10.30.0.0/24", wantErr: true},
		{name: "mapped overlaps larger gateway cidr", in: "192.168.1.0/24=10.31.5.0/24", wantErr: true},
		{name: "duplicate mapped cidr", in: "192.168.1.0/24=10.201.1.0/24,10.30.0.0/24=10.201.1.0/24", wantErr: true},
		{name: "overlapping mapped cidrs", in: "192.168.1.0/24=10.201.1.0/24,10.31.0.0/16=10.201.0.0/16", wantErr: true},
		{name: "ipv6 mapped link-local", in: "fd00:1::/64=fe80::/64", wantErr: true},
		{name: "ipv6 mapped reserved tunnel", in: "fd00:1::/64=fd7a:5a5e::/64", wantErr: true},
		{name: "ipv4-mapped ipv6", in: "fd00:2::/120=::ffff:10.201.1.0/120", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseGatewayMap(tc.in, gw)
			if (err != nil) != tc.wantErr {
				t.Fatalf("%q: err = %v, wantErr %v", tc.in, err, tc.wantErr)
			}
			var s []string
			for _, m := range got {
				s = append(s, m.subnet.String()+"="+m.mappedTo.String())
			}
			if !slices.Equal(s, tc.want) {
				t.Errorf("%q: got %v, want %v", tc.in, s, tc.want)
			}
		})
	}
}

func TestParseGatewayFlagsMap(t *testing.T) {
	if !gatewaySupported() {
		t.Skip("gateway mode is Linux only")
	}
	tests := []struct {
		name    string
		o       options
		wantErr string
	}{
		{
			name: "valid map with routed gateway",
			o:    options{gateway: "192.168.1.0/24", gatewayRouted: true, gatewayMap: "192.168.1.0/24=10.201.1.0/24"},
		},
		{
			name:    "map without routed",
			o:       options{gateway: "192.168.1.0/24", gatewayMap: "192.168.1.0/24=10.201.1.0/24"},
			wantErr: "-gateway-map requires -gateway-routed",
		},
		{
			name:    "map without gateway or routed",
			o:       options{gatewayMap: "192.168.1.0/24=10.201.1.0/24"},
			wantErr: "-gateway-map requires -gateway-routed",
		},
		{
			name:    "map lan outside gateway",
			o:       options{gateway: "10.30.0.0/24", gatewayRouted: true, gatewayMap: "192.168.1.0/24=10.201.1.0/24"},
			wantErr: "not in -gateway",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, maps, err := parseGatewayFlags(tc.o)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				if len(maps) != 1 || maps[0].subnet.String() != "192.168.1.0/24" || maps[0].mappedTo.String() != "10.201.1.0/24" {
					t.Fatalf("maps = %+v", maps)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// fakeIPT records iptables calls; -C (check) fails so jumps are inserted.
func fakeIPT(t *testing.T, failOn string) *[]string {
	t.Helper()
	var calls []string
	old, old6, oldFwd, oldFwd6 := iptables, ip6tables, enableForwarding, enableForwarding6
	t.Cleanup(func() { iptables, ip6tables, enableForwarding, enableForwarding6 = old, old6, oldFwd, oldFwd6 })
	iptables = func(_ context.Context, args ...string) error {
		c := strings.Join(args, " ")
		calls = append(calls, c)
		if strings.Contains(c, " -C ") || (failOn != "" && strings.Contains(c, failOn)) {
			return errors.New("no")
		}
		return nil
	}
	ip6tables = func(_ context.Context, args ...string) error {
		c := strings.Join(args, " ")
		calls = append(calls, "ip6tables "+c)
		if strings.Contains(c, " -C ") || (failOn != "" && strings.Contains(c, failOn)) {
			return errors.New("no")
		}
		return nil
	}
	enableForwarding = func() error { calls = append(calls, "FORWARDING ON"); return nil }
	enableForwarding6 = func() (func(), error) {
		calls = append(calls, "FORWARDING6 ON")
		return func() { calls = append(calls, "FORWARDING6 RESTORED") }, nil
	}
	return &calls
}

func TestSetupGatewayRulesAndKillSwitch(t *testing.T) {
	calls := fakeIPT(t, "")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cidrs := []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24")}
	cleanup, err := setupGateway(context.Background(), "osase0", cidrs, netip.MustParseAddr("100.64.0.1"), log, false, nil, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(*calls, "\n")
	for _, want := range []string{
		"-t filter -I FORWARD 1 -j OSASE_GW_FWD",
		"-t filter -A OSASE_GW_FWD -s 10.30.0.0/24 -o osase0 -j ACCEPT",
		"-t filter -A OSASE_GW_FWD -s 10.30.0.0/24 -j DROP",
		"-t filter -A OSASE_GW_FWD -i osase0 -j DROP",
		"-t nat -A OSASE_GW_NAT -s 10.30.0.0/24 -o osase0 -j MASQUERADE",
		"-t nat -A OSASE_GW_DNS -s 10.30.0.0/24 -p udp --dport 53 -j DNAT --to-destination 100.64.0.1:53",
		"-t mangle -A OSASE_GW_MSS -o osase0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q", want)
		}
	}
	// ACCEPT via the tunnel comes before the subnet DROP; forwarding goes on last.
	if strings.Index(all, "-o osase0 -j ACCEPT") > strings.Index(all, "-s 10.30.0.0/24 -j DROP") {
		t.Error("DROP before ACCEPT")
	}
	if (*calls)[len(*calls)-1] != "FORWARDING ON" {
		t.Errorf("forwarding not enabled last: %v", (*calls)[len(*calls)-1])
	}

	*calls = nil
	cleanup()
	all = strings.Join(*calls, "\n")
	if strings.Contains(all, "-D FORWARD -j OSASE_GW_FWD") || strings.Contains(all, "-X OSASE_GW_FWD") {
		t.Error("kill switch chain removed")
	}
	for _, want := range []string{"-t filter -A OSASE_GW_FWD -s 10.30.0.0/24 -j DROP", "-t nat -X OSASE_GW_NAT", "-t mangle -X OSASE_GW_MSS"} {
		if !strings.Contains(all, want) {
			t.Errorf("teardown missing %q", want)
		}
	}
}

func TestSetupGatewayGeneveRoutes(t *testing.T) {
	_ = fakeIPT(t, "")
	var routeCalls []string
	oldRoute := runRoute
	t.Cleanup(func() { runRoute = oldRoute })
	runRoute = func(_ context.Context, args ...string) error {
		routeCalls = append(routeCalls, strings.Join(args, " "))
		return nil
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	gwCIDRs := []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24"), netip.MustParsePrefix("10.31.0.0/24")}
	gnvCIDRs := []netip.Prefix{netip.MustParsePrefix("10.31.0.0/24")}
	cleanup, err := setupGateway(context.Background(), "osase0", gwCIDRs, netip.MustParseAddr("100.64.0.1"), log, false, nil, "osase-gnv", gnvCIDRs)
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(routeCalls, []string{"replace 10.31.0.0/24 dev osase-gnv"}) {
		t.Errorf("expected only GENEVE CIDR routes on setup, got: %v", routeCalls)
	}

	routeCalls = nil
	cleanup()

	if !slices.Equal(routeCalls, []string{"del 10.31.0.0/24 dev osase-gnv"}) {
		t.Errorf("expected only GENEVE CIDR routes on teardown, got: %v", routeCalls)
	}
}

func TestSetupGatewayFailureKeepsForwardingOff(t *testing.T) {
	calls := fakeIPT(t, "MASQUERADE")
	_, err := setupGateway(context.Background(), "osase0", []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24")}, netip.MustParseAddr("100.64.0.1"), slog.New(slog.NewTextHandler(io.Discard, nil)), false, nil, "", nil)
	if err == nil {
		t.Fatal("want error")
	}
	if slices.Contains(*calls, "FORWARDING ON") {
		t.Fatal("forwarding enabled after a failed setup")
	}
}

func TestGatewayRules(t *testing.T) {
	tun := "osase0"
	cidrs := []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24"), netip.MustParsePrefix("192.168.1.0/24")}
	dns := netip.MustParseAddr("100.64.0.1")
	maps := []gatewayMapping{
		{subnet: netip.MustParsePrefix("192.168.1.0/24"), mappedTo: netip.MustParsePrefix("10.201.1.0/24")},
	}

	tests := []struct {
		name     string
		routed   bool
		mappings []gatewayMapping
		want     [][]string
	}{
		{
			name:   "standard nat mode has masquerade and blocks tunnel inbound",
			routed: false,
			want: [][]string{
				{"filter", "OSASE_GW_FWD", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-i", "osase0", "-j", "DROP"},
				{"filter", "OSASE_GW_FWD", "-s", "10.30.0.0/24", "-o", "osase0", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-s", "10.30.0.0/24", "-j", "DROP"},
				{"nat", "OSASE_GW_NAT", "-s", "10.30.0.0/24", "-o", "osase0", "-j", "MASQUERADE"},
				{"nat", "OSASE_GW_DNS", "-s", "10.30.0.0/24", "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", "100.64.0.1:53"},
				{"nat", "OSASE_GW_DNS", "-s", "10.30.0.0/24", "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", "100.64.0.1:53"},
				{"filter", "OSASE_GW_FWD", "-s", "192.168.1.0/24", "-o", "osase0", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-s", "192.168.1.0/24", "-j", "DROP"},
				{"nat", "OSASE_GW_NAT", "-s", "192.168.1.0/24", "-o", "osase0", "-j", "MASQUERADE"},
				{"nat", "OSASE_GW_DNS", "-s", "192.168.1.0/24", "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", "100.64.0.1:53"},
				{"nat", "OSASE_GW_DNS", "-s", "192.168.1.0/24", "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", "100.64.0.1:53"},
				{"mangle", "OSASE_GW_MSS", "-o", "osase0", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
				{"mangle", "OSASE_GW_MSS", "-i", "osase0", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
			},
		},
		{
			name:   "routed mode omits masquerade and accepts tunnel flows to subnets",
			routed: true,
			want: [][]string{
				{"filter", "OSASE_GW_FWD", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-i", "osase0", "-d", "10.30.0.0/24", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-i", "osase0", "-d", "192.168.1.0/24", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-i", "osase0", "-j", "DROP"},
				{"filter", "OSASE_GW_FWD", "-s", "10.30.0.0/24", "-o", "osase0", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-s", "10.30.0.0/24", "-j", "DROP"},
				{"nat", "OSASE_GW_DNS", "-s", "10.30.0.0/24", "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", "100.64.0.1:53"},
				{"nat", "OSASE_GW_DNS", "-s", "10.30.0.0/24", "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", "100.64.0.1:53"},
				{"filter", "OSASE_GW_FWD", "-s", "192.168.1.0/24", "-o", "osase0", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-s", "192.168.1.0/24", "-j", "DROP"},
				{"nat", "OSASE_GW_DNS", "-s", "192.168.1.0/24", "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", "100.64.0.1:53"},
				{"nat", "OSASE_GW_DNS", "-s", "192.168.1.0/24", "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", "100.64.0.1:53"},
				{"mangle", "OSASE_GW_MSS", "-o", "osase0", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
				{"mangle", "OSASE_GW_MSS", "-i", "osase0", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
			},
		},
		{
			name:     "routed mode with address mapping",
			routed:   true,
			mappings: maps,
			want: [][]string{
				{"filter", "OSASE_GW_FWD", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-i", "osase0", "-d", "10.30.0.0/24", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-i", "osase0", "-d", "192.168.1.0/24", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-i", "osase0", "-j", "DROP"},
				{"filter", "OSASE_GW_FWD", "-s", "10.30.0.0/24", "-o", "osase0", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-s", "10.30.0.0/24", "-j", "DROP"},
				{"nat", "OSASE_GW_DNS", "-s", "10.30.0.0/24", "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", "100.64.0.1:53"},
				{"nat", "OSASE_GW_DNS", "-s", "10.30.0.0/24", "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", "100.64.0.1:53"},
				{"filter", "OSASE_GW_FWD", "-s", "192.168.1.0/24", "-o", "osase0", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-s", "192.168.1.0/24", "-j", "DROP"},
				{"nat", "OSASE_GW_DNS", "-s", "192.168.1.0/24", "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", "100.64.0.1:53"},
				{"nat", "OSASE_GW_DNS", "-s", "192.168.1.0/24", "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", "100.64.0.1:53"},
				{"nat", "OSASE_GW_MAP", "-i", "osase0", "-d", "10.201.1.0/24", "-j", "NETMAP", "--to", "192.168.1.0/24"},
				{"nat", "OSASE_GW_SMAP", "-o", "osase0", "-s", "192.168.1.0/24", "-j", "NETMAP", "--to", "10.201.1.0/24"},
				{"mangle", "OSASE_GW_MSS", "-o", "osase0", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
				{"mangle", "OSASE_GW_MSS", "-i", "osase0", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := gatewayRules(tun, cidrs, dns, tc.routed, tc.mappings)
			if len(got) != len(tc.want) {
				t.Fatalf("gatewayRules() returned %d rules, want %d:\ngot:  %v\nwant: %v", len(got), len(tc.want), got, tc.want)
			}
			for i := range tc.want {
				if !slices.Equal(got[i], tc.want[i]) {
					t.Errorf("rule[%d] = %v, want %v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestGatewayRules6Exact(t *testing.T) {
	tun := "osase0"
	cidrs := []netip.Prefix{netip.MustParsePrefix("fd00:1::/64"), netip.MustParsePrefix("fd00:2::/64")}
	dns6 := netip.MustParseAddr("fd7a:5a5e::1")

	tests := []struct {
		name   string
		routed bool
		want   [][]string
	}{
		{
			name:   "nat mode",
			routed: false,
			want: [][]string{
				{"filter", "OSASE_GW_FWD", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-i", "osase0", "-j", "DROP"},
				{"filter", "OSASE_GW_FWD", "-s", "fd00:1::/64", "-o", "osase0", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-s", "fd00:1::/64", "-j", "DROP"},
				{"nat", "OSASE_GW_NAT", "-s", "fd00:1::/64", "-o", "osase0", "-j", "MASQUERADE"},
				{"nat", "OSASE_GW_DNS", "-s", "fd00:1::/64", "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", "[fd7a:5a5e::1]:53"},
				{"nat", "OSASE_GW_DNS", "-s", "fd00:1::/64", "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", "[fd7a:5a5e::1]:53"},
				{"filter", "OSASE_GW_FWD", "-s", "fd00:2::/64", "-o", "osase0", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-s", "fd00:2::/64", "-j", "DROP"},
				{"nat", "OSASE_GW_NAT", "-s", "fd00:2::/64", "-o", "osase0", "-j", "MASQUERADE"},
				{"nat", "OSASE_GW_DNS", "-s", "fd00:2::/64", "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", "[fd7a:5a5e::1]:53"},
				{"nat", "OSASE_GW_DNS", "-s", "fd00:2::/64", "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", "[fd7a:5a5e::1]:53"},
				{"mangle", "OSASE_GW_MSS", "-o", "osase0", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
				{"mangle", "OSASE_GW_MSS", "-i", "osase0", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
			},
		},
		{
			name:   "routed mode",
			routed: true,
			want: [][]string{
				{"filter", "OSASE_GW_FWD", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-i", "osase0", "-d", "fd00:1::/64", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-i", "osase0", "-d", "fd00:2::/64", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-i", "osase0", "-j", "DROP"},
				{"filter", "OSASE_GW_FWD", "-s", "fd00:1::/64", "-o", "osase0", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-s", "fd00:1::/64", "-j", "DROP"},
				{"nat", "OSASE_GW_DNS", "-s", "fd00:1::/64", "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", "[fd7a:5a5e::1]:53"},
				{"nat", "OSASE_GW_DNS", "-s", "fd00:1::/64", "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", "[fd7a:5a5e::1]:53"},
				{"filter", "OSASE_GW_FWD", "-s", "fd00:2::/64", "-o", "osase0", "-j", "ACCEPT"},
				{"filter", "OSASE_GW_FWD", "-s", "fd00:2::/64", "-j", "DROP"},
				{"nat", "OSASE_GW_DNS", "-s", "fd00:2::/64", "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", "[fd7a:5a5e::1]:53"},
				{"nat", "OSASE_GW_DNS", "-s", "fd00:2::/64", "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", "[fd7a:5a5e::1]:53"},
				{"mangle", "OSASE_GW_MSS", "-o", "osase0", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
				{"mangle", "OSASE_GW_MSS", "-i", "osase0", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := gatewayRules6(tun, cidrs, dns6, tc.routed, nil)
			if len(got) != len(tc.want) {
				t.Fatalf("gatewayRules6() returned %d rules, want %d:\ngot:  %v\nwant: %v", len(got), len(tc.want), got, tc.want)
			}
			for i := range tc.want {
				if !slices.Equal(got[i], tc.want[i]) {
					t.Errorf("rule[%d] = %v, want %v", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestGatewayRulesMixedIPv4AndIPv6(t *testing.T) {
	tun := "osase0"
	mixed := []netip.Prefix{
		netip.MustParsePrefix("10.30.0.0/24"),
		netip.MustParsePrefix("fd00:1::/64"),
		netip.MustParsePrefix("fd00:2::/64"),
	}
	dns4 := netip.MustParseAddr("100.64.0.1")
	dns6 := netip.MustParseAddr("fd7a:5a5e::1")

	mixedMaps := []gatewayMapping{
		{subnet: netip.MustParsePrefix("10.30.0.0/24"), mappedTo: netip.MustParsePrefix("10.201.0.0/24")},
		{subnet: netip.MustParsePrefix("fd00:1::/64"), mappedTo: netip.MustParsePrefix("fd00:201::/64")},
	}

	tests := []struct {
		name           string
		dns6           netip.Addr
		routed         bool
		mappings       []gatewayMapping
		wantMasq4      int
		wantMasq6      int
		wantDNS6DNAT   int
		wantDNS6Drop   int
		wantDNS6Target string
		wantMaps4      [][]string
		wantMaps6      [][]string
	}{
		{
			name:           "nat mode with ipv6 dns",
			dns6:           dns6,
			routed:         false,
			wantMasq4:      1,
			wantMasq6:      2,
			wantDNS6DNAT:   4,
			wantDNS6Drop:   0,
			wantDNS6Target: "[fd7a:5a5e::1]:53",
		},
		{
			name:           "routed mode with ipv6 dns",
			dns6:           dns6,
			routed:         true,
			wantMasq4:      0,
			wantMasq6:      0,
			wantDNS6DNAT:   4,
			wantDNS6Drop:   0,
			wantDNS6Target: "[fd7a:5a5e::1]:53",
		},
		{
			name:           "routed mode with ipv4 and ipv6 mappings",
			dns6:           dns6,
			routed:         true,
			mappings:       mixedMaps,
			wantMasq4:      0,
			wantMasq6:      0,
			wantDNS6DNAT:   4,
			wantDNS6Drop:   0,
			wantDNS6Target: "[fd7a:5a5e::1]:53",
			wantMaps4: [][]string{
				{"nat", "OSASE_GW_MAP", "-i", "osase0", "-d", "10.201.0.0/24", "-j", "NETMAP", "--to", "10.30.0.0/24"},
				{"nat", "OSASE_GW_SMAP", "-o", "osase0", "-s", "10.30.0.0/24", "-j", "NETMAP", "--to", "10.201.0.0/24"},
			},
			wantMaps6: [][]string{
				{"nat", "OSASE_GW_MAP", "-i", "osase0", "-d", "fd00:201::/64", "-j", "NETMAP", "--to", "fd00:1::/64"},
				{"nat", "OSASE_GW_SMAP", "-o", "osase0", "-s", "fd00:1::/64", "-j", "NETMAP", "--to", "fd00:201::/64"},
			},
		},
		{
			name:         "nat mode without ipv6 dns drops port 53",
			dns6:         netip.Addr{},
			routed:       false,
			wantMasq4:    1,
			wantMasq6:    2,
			wantDNS6DNAT: 0,
			wantDNS6Drop: 4,
		},
		{
			name:         "routed mode without ipv6 dns drops port 53",
			dns6:         netip.Addr{},
			routed:       true,
			wantMasq4:    0,
			wantMasq6:    0,
			wantDNS6DNAT: 0,
			wantDNS6Drop: 4,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rules4 := gatewayRules(tun, mixed, dns4, tc.routed, tc.mappings)
			var lines4 []string
			var gotMaps4 [][]string
			masq4 := 0
			for _, r := range rules4 {
				line := strings.Join(r, " ")
				lines4 = append(lines4, line)
				if strings.Contains(line, "fd00:") {
					t.Errorf("IPv4 rules leaked IPv6 subnet: %s", line)
				}
				if strings.Contains(line, "MASQUERADE") {
					masq4++
				}
				if r[1] == "OSASE_GW_MAP" || r[1] == "OSASE_GW_SMAP" {
					gotMaps4 = append(gotMaps4, r)
				}
			}
			if masq4 != tc.wantMasq4 {
				t.Errorf("IPv4 MASQUERADE count = %d, want %d", masq4, tc.wantMasq4)
			}
			if len(gotMaps4) != len(tc.wantMaps4) {
				t.Fatalf("IPv4 NETMAP rules = %v, want %v", gotMaps4, tc.wantMaps4)
			}
			for i := range tc.wantMaps4 {
				if !slices.Equal(gotMaps4[i], tc.wantMaps4[i]) {
					t.Errorf("IPv4 NETMAP rule %d = %v, want %v", i, gotMaps4[i], tc.wantMaps4[i])
				}
			}
			joined4 := strings.Join(lines4, "\n")
			if !strings.Contains(joined4, "filter OSASE_GW_FWD -s 10.30.0.0/24 -o osase0 -j ACCEPT") {
				t.Error("missing IPv4 forward accept")
			}
			wantIn4 := "filter OSASE_GW_FWD -i osase0 -d 10.30.0.0/24 -j ACCEPT"
			if got := strings.Contains(joined4, wantIn4); got != tc.routed {
				t.Errorf("IPv4 tunnel-to-subnet accept present = %v, want %v", got, tc.routed)
			}

			rules6 := gatewayRules6(tun, mixed, tc.dns6, tc.routed, tc.mappings)
			var lines6 []string
			var gotMaps6 [][]string
			masq6, dns6DNAT, dns6Drop := 0, 0, 0
			for _, r := range rules6 {
				line := strings.Join(r, " ")
				lines6 = append(lines6, line)
				if strings.Contains(line, "10.30.") || strings.Contains(line, "10.201.") {
					t.Errorf("IPv6 rules leaked IPv4 subnet: %s", line)
				}
				if strings.Contains(line, "MASQUERADE") {
					masq6++
				}
				if strings.Contains(line, "OSASE_GW_DNS") && strings.Contains(line, "DNAT") {
					dns6DNAT++
					if tc.wantDNS6Target != "" && !strings.Contains(line, "--to-destination "+tc.wantDNS6Target) {
						t.Errorf("unexpected IPv6 DNS DNAT target in %q", line)
					}
				}
				if strings.Contains(line, "OSASE_GW_FWD") && strings.Contains(line, "--dport 53 -j DROP") {
					dns6Drop++
				}
				if r[1] == "OSASE_GW_MAP" || r[1] == "OSASE_GW_SMAP" {
					gotMaps6 = append(gotMaps6, r)
				}
			}
			if masq6 != tc.wantMasq6 {
				t.Errorf("IPv6 MASQUERADE count = %d, want %d", masq6, tc.wantMasq6)
			}
			if len(gotMaps6) != len(tc.wantMaps6) {
				t.Fatalf("IPv6 NETMAP rules = %v, want %v", gotMaps6, tc.wantMaps6)
			}
			for i := range tc.wantMaps6 {
				if !slices.Equal(gotMaps6[i], tc.wantMaps6[i]) {
					t.Errorf("IPv6 NETMAP rule %d = %v, want %v", i, gotMaps6[i], tc.wantMaps6[i])
				}
			}
			if dns6DNAT != tc.wantDNS6DNAT {
				t.Errorf("IPv6 DNS DNAT count = %d, want %d", dns6DNAT, tc.wantDNS6DNAT)
			}
			if dns6Drop != tc.wantDNS6Drop {
				t.Errorf("IPv6 DNS DROP count = %d, want %d", dns6Drop, tc.wantDNS6Drop)
			}

			joined6 := strings.Join(lines6, "\n")
			for _, want := range []string{
				"filter OSASE_GW_FWD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
				"filter OSASE_GW_FWD -i osase0 -j DROP",
				"filter OSASE_GW_FWD -s fd00:1::/64 -o osase0 -j ACCEPT",
				"filter OSASE_GW_FWD -s fd00:1::/64 -j DROP",
				"filter OSASE_GW_FWD -s fd00:2::/64 -o osase0 -j ACCEPT",
				"filter OSASE_GW_FWD -s fd00:2::/64 -j DROP",
				"mangle OSASE_GW_MSS -o osase0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
				"mangle OSASE_GW_MSS -i osase0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
			} {
				if !strings.Contains(joined6, want) {
					t.Errorf("IPv6 rules missing %q", want)
				}
			}
			// Return traffic must come before dropping unsolicited tunnel traffic.
			if strings.Index(joined6, "RELATED,ESTABLISHED -j ACCEPT") > strings.Index(joined6, "-i osase0 -j DROP") {
				t.Error("IPv6 unsolicited DROP before RELATED,ESTABLISHED ACCEPT")
			}
			for _, sub := range []string{"fd00:1::/64", "fd00:2::/64"} {
				rule := "filter OSASE_GW_FWD -i osase0 -d " + sub + " -j ACCEPT"
				if got := strings.Contains(joined6, rule); got != tc.routed {
					t.Errorf("IPv6 tunnel-to-subnet accept %s present = %v, want %v", sub, got, tc.routed)
				}
				if tc.routed && (strings.Index(joined6, "RELATED,ESTABLISHED -j ACCEPT") > strings.Index(joined6, rule) ||
					strings.Index(joined6, rule) > strings.Index(joined6, "-i osase0 -j DROP")) {
					t.Errorf("IPv6 tunnel-to-subnet accept %s out of order", sub)
				}
			}
			// Subnet ACCEPT via tunnel must come before fail-closed DROP.
			if strings.Index(joined6, "-s fd00:1::/64 -o osase0 -j ACCEPT") > strings.Index(joined6, "-s fd00:1::/64 -j DROP") {
				t.Error("IPv6 subnet DROP before ACCEPT")
			}
			// When dropping IPv6 DNS, port-53 DROP must precede the tunnel ACCEPT.
			if tc.wantDNS6Drop > 0 {
				if strings.Index(joined6, "-s fd00:1::/64 -p udp --dport 53 -j DROP") > strings.Index(joined6, "-s fd00:1::/64 -o osase0 -j ACCEPT") {
					t.Error("IPv6 UDP/53 DROP must precede tunnel ACCEPT")
				}
				if strings.Index(joined6, "-s fd00:1::/64 -p tcp --dport 53 -j DROP") > strings.Index(joined6, "-s fd00:1::/64 -o osase0 -j ACCEPT") {
					t.Error("IPv6 TCP/53 DROP must precede tunnel ACCEPT")
				}
			}
		})
	}
}

func TestSetupGatewayForwardingAndCleanupIPv6(t *testing.T) {
	tests := []struct {
		name      string
		cidrs     []netip.Prefix
		dns6      []netip.Addr
		wantFwd4  bool
		wantFwd6  bool
		wantIPT4  bool
		wantIPT6  bool
		wantDNAT6 bool
	}{
		{
			name:     "ipv4 only leaves ipv6 forwarding off",
			cidrs:    []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24")},
			wantFwd4: true,
			wantFwd6: false,
			wantIPT4: true,
			wantIPT6: false,
		},
		{
			name:      "ipv6 only enables only ipv6 forwarding",
			cidrs:     []netip.Prefix{netip.MustParsePrefix("fd00:1::/64")},
			dns6:      []netip.Addr{netip.MustParseAddr("fd7a:5a5e::1")},
			wantFwd4:  false,
			wantFwd6:  true,
			wantIPT4:  false,
			wantIPT6:  true,
			wantDNAT6: true,
		},
		{
			name:      "mixed enables both ipv4 and ipv6 forwarding",
			cidrs:     []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24"), netip.MustParsePrefix("fd00:1::/64")},
			dns6:      []netip.Addr{netip.MustParseAddr("fd7a:5a5e::1")},
			wantFwd4:  true,
			wantFwd6:  true,
			wantIPT4:  true,
			wantIPT6:  true,
			wantDNAT6: true,
		},
		{
			name:      "mixed without dns6 drops ipv6 port 53",
			cidrs:     []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24"), netip.MustParsePrefix("fd00:1::/64")},
			wantFwd4:  true,
			wantFwd6:  true,
			wantIPT4:  true,
			wantIPT6:  true,
			wantDNAT6: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := fakeIPT(t, "")
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			cleanup, err := setupGateway(context.Background(), "osase0", tc.cidrs, netip.MustParseAddr("100.64.0.1"), log, false, nil, "", nil, tc.dns6...)
			if err != nil {
				t.Fatal(err)
			}

			hasFwd4 := slices.Contains(*calls, "FORWARDING ON")
			hasFwd6 := slices.Contains(*calls, "FORWARDING6 ON")
			if hasFwd4 != tc.wantFwd4 {
				t.Errorf("IPv4 forwarding = %v, want %v", hasFwd4, tc.wantFwd4)
			}
			if hasFwd6 != tc.wantFwd6 {
				t.Errorf("IPv6 forwarding = %v, want %v", hasFwd6, tc.wantFwd6)
			}

			var v4Lines, v6Lines []string
			for _, c := range *calls {
				if c == "FORWARDING ON" || c == "FORWARDING6 ON" {
					continue
				}
				if strings.HasPrefix(c, "ip6tables ") {
					v6Lines = append(v6Lines, c)
				} else {
					v4Lines = append(v4Lines, c)
				}
			}
			if (len(v4Lines) > 0) != tc.wantIPT4 {
				t.Errorf("iptables called = %v, want %v", len(v4Lines) > 0, tc.wantIPT4)
			}
			if (len(v6Lines) > 0) != tc.wantIPT6 {
				t.Errorf("ip6tables called = %v, want %v", len(v6Lines) > 0, tc.wantIPT6)
			}
			if tc.wantIPT6 {
				all6 := strings.Join(v6Lines, "\n")
				if tc.wantDNAT6 && !strings.Contains(all6, "--to-destination [fd7a:5a5e::1]:53") {
					t.Errorf("expected IPv6 DNS DNAT in ip6tables calls:\n%s", all6)
				}
				if !tc.wantDNAT6 && !strings.Contains(all6, "-p udp --dport 53 -j DROP") {
					t.Errorf("expected IPv6 port 53 DROP in ip6tables calls:\n%s", all6)
				}
			}

			*calls = nil
			cleanup()
			if tc.wantIPT6 {
				all := strings.Join(*calls, "\n")
				for _, want := range []string{
					"ip6tables -t filter -A OSASE_GW_FWD -s fd00:1::/64 -j DROP",
					"ip6tables -t nat -X OSASE_GW_NAT",
					"ip6tables -t mangle -X OSASE_GW_MSS",
				} {
					if !strings.Contains(all, want) {
						t.Errorf("teardown missing %q", want)
					}
				}
				if strings.Contains(all, "ip6tables -t filter -X OSASE_GW_FWD") {
					t.Error("IPv6 kill switch chain removed on teardown")
				}
			}
		})
	}
}

func TestSetupGatewayGeneveRoutesIPv6(t *testing.T) {
	_ = fakeIPT(t, "")
	var route4Calls, route6Calls []string
	oldRoute, oldRoute6 := runRoute, runRoute6
	t.Cleanup(func() { runRoute, runRoute6 = oldRoute, oldRoute6 })
	runRoute = func(_ context.Context, args ...string) error {
		route4Calls = append(route4Calls, strings.Join(args, " "))
		return nil
	}
	runRoute6 = func(_ context.Context, args ...string) error {
		route6Calls = append(route6Calls, strings.Join(args, " "))
		return nil
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	gwCIDRs := []netip.Prefix{
		netip.MustParsePrefix("10.31.0.0/24"),
		netip.MustParsePrefix("fd00:1::/64"),
	}
	cleanup, err := setupGateway(context.Background(), "osase0", gwCIDRs, netip.MustParseAddr("100.64.0.1"), log, true, nil, "osase-gnv", gwCIDRs, netip.MustParseAddr("fd7a:5a5e::1"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(route4Calls, []string{"replace 10.31.0.0/24 dev osase-gnv"}) {
		t.Errorf("IPv4 GENEVE routes = %v", route4Calls)
	}
	if !slices.Equal(route6Calls, []string{"replace fd00:1::/64 dev osase-gnv"}) {
		t.Errorf("IPv6 GENEVE routes = %v", route6Calls)
	}

	route4Calls, route6Calls = nil, nil
	cleanup()
	if !slices.Equal(route4Calls, []string{"del 10.31.0.0/24 dev osase-gnv"}) {
		t.Errorf("IPv4 GENEVE teardown routes = %v", route4Calls)
	}
	if !slices.Equal(route6Calls, []string{"del fd00:1::/64 dev osase-gnv"}) {
		t.Errorf("IPv6 GENEVE teardown routes = %v", route6Calls)
	}
}

func TestSetupGatewayMappingsAndChainOrder(t *testing.T) {
	calls := fakeIPT(t, "")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cidrs := []netip.Prefix{
		netip.MustParsePrefix("192.168.1.0/24"),
		netip.MustParsePrefix("fd00:1::/64"),
	}
	maps := []gatewayMapping{
		{subnet: netip.MustParsePrefix("192.168.1.0/24"), mappedTo: netip.MustParsePrefix("10.201.1.0/24")},
		{subnet: netip.MustParsePrefix("fd00:1::/64"), mappedTo: netip.MustParsePrefix("fd00:201::/64")},
	}
	cleanup, err := setupGateway(context.Background(), "osase0", cidrs, netip.MustParseAddr("100.64.0.1"), log, true, maps, "", nil, netip.MustParseAddr("fd7a:5a5e::1"))
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(*calls, "\n")
	for _, want := range []string{
		"-t nat -I POSTROUTING 1 -j OSASE_GW_SMAP",
		"-t nat -I PREROUTING 1 -j OSASE_GW_MAP",
		"-t nat -A OSASE_GW_MAP -i osase0 -d 10.201.1.0/24 -j NETMAP --to 192.168.1.0/24",
		"-t nat -A OSASE_GW_SMAP -o osase0 -s 192.168.1.0/24 -j NETMAP --to 10.201.1.0/24",
		"ip6tables -t nat -I POSTROUTING 1 -j OSASE_GW_SMAP",
		"ip6tables -t nat -I PREROUTING 1 -j OSASE_GW_MAP",
		"ip6tables -t nat -A OSASE_GW_MAP -i osase0 -d fd00:201::/64 -j NETMAP --to fd00:1::/64",
		"ip6tables -t nat -A OSASE_GW_SMAP -o osase0 -s fd00:1::/64 -j NETMAP --to fd00:201::/64",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q", want)
		}
	}
	// Because installGatewayChains inserts at position 1, OSASE_GW_MAP must be inserted
	// after OSASE_GW_DNS (and OSASE_GW_SMAP after OSASE_GW_NAT) so the map chains run first.
	for _, prefix := range []string{"", "ip6tables "} {
		if strings.Index(all, prefix+"-t nat -I PREROUTING 1 -j OSASE_GW_DNS") > strings.Index(all, prefix+"-t nat -I PREROUTING 1 -j OSASE_GW_MAP") {
			t.Errorf("%sOSASE_GW_MAP will not run before OSASE_GW_DNS", prefix)
		}
		if strings.Index(all, prefix+"-t nat -I POSTROUTING 1 -j OSASE_GW_NAT") > strings.Index(all, prefix+"-t nat -I POSTROUTING 1 -j OSASE_GW_SMAP") {
			t.Errorf("%sOSASE_GW_SMAP will not run before OSASE_GW_NAT", prefix)
		}
	}

	*calls = nil
	cleanup()
	all = strings.Join(*calls, "\n")
	for _, want := range []string{
		"-t nat -X OSASE_GW_MAP",
		"-t nat -X OSASE_GW_SMAP",
		"ip6tables -t nat -X OSASE_GW_MAP",
		"ip6tables -t nat -X OSASE_GW_SMAP",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("teardown missing %q", want)
		}
	}
}
