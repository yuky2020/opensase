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
	cleanup, err := setupGateway(context.Background(), "osase0", cidrs, netip.MustParseAddr("100.64.0.1"), log, false, "", nil)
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
	cleanup, err := setupGateway(context.Background(), "osase0", gwCIDRs, netip.MustParseAddr("100.64.0.1"), log, false, "osase-gnv", gnvCIDRs)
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
	_, err := setupGateway(context.Background(), "osase0", []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24")}, netip.MustParseAddr("100.64.0.1"), slog.New(slog.NewTextHandler(io.Discard, nil)), false, "", nil)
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

	tests := []struct {
		name          string
		routed        bool
		wantMasqCount int
	}{
		{"standard nat mode has masquerade", false, 2},
		{"routed mode omits masquerade", true, 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rules := gatewayRules(tun, cidrs, dns, tc.routed)
			masqCount := 0
			hasForwardAccept := false
			hasForwardDrop := false
			hasDNAT := false
			hasMSS := false

			for _, r := range rules {
				line := strings.Join(r, " ")
				if strings.Contains(line, "MASQUERADE") {
					masqCount++
				}
				if strings.Contains(line, "OSASE_GW_FWD") && strings.Contains(line, "ACCEPT") {
					hasForwardAccept = true
				}
				if strings.Contains(line, "OSASE_GW_FWD") && strings.Contains(line, "DROP") {
					hasForwardDrop = true
				}
				if strings.Contains(line, "OSASE_GW_DNS") && strings.Contains(line, "DNAT") {
					hasDNAT = true
				}
				if strings.Contains(line, "OSASE_GW_MSS") && strings.Contains(line, "TCPMSS") {
					hasMSS = true
				}
			}

			if masqCount != tc.wantMasqCount {
				t.Errorf("MASQUERADE count = %d, want %d", masqCount, tc.wantMasqCount)
			}
			if !hasForwardAccept {
				t.Error("missing forward accept rules")
			}
			if !hasForwardDrop {
				t.Error("missing forward drop rules")
			}
			if !hasDNAT {
				t.Error("missing dns dnat rules")
			}
			if !hasMSS {
				t.Error("missing mss clamping rules")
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

	tests := []struct {
		name           string
		dns6           netip.Addr
		routed         bool
		wantMasq4      int
		wantMasq6      int
		wantDNS6DNAT   int
		wantDNS6Drop   int
		wantDNS6Target string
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
			rules4 := gatewayRules(tun, mixed, dns4, tc.routed)
			var lines4 []string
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
			}
			if masq4 != tc.wantMasq4 {
				t.Errorf("IPv4 MASQUERADE count = %d, want %d", masq4, tc.wantMasq4)
			}
			joined4 := strings.Join(lines4, "\n")
			if !strings.Contains(joined4, "filter OSASE_GW_FWD -s 10.30.0.0/24 -o osase0 -j ACCEPT") {
				t.Error("missing IPv4 forward accept")
			}

			rules6 := gatewayRules6(tun, mixed, tc.dns6, tc.routed)
			var lines6 []string
			masq6, dns6DNAT, dns6Drop := 0, 0, 0
			for _, r := range rules6 {
				line := strings.Join(r, " ")
				lines6 = append(lines6, line)
				if strings.Contains(line, "10.30.") {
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
			}
			if masq6 != tc.wantMasq6 {
				t.Errorf("IPv6 MASQUERADE count = %d, want %d", masq6, tc.wantMasq6)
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
			cleanup, err := setupGateway(context.Background(), "osase0", tc.cidrs, netip.MustParseAddr("100.64.0.1"), log, false, "", nil, tc.dns6...)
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
	cleanup, err := setupGateway(context.Background(), "osase0", gwCIDRs, netip.MustParseAddr("100.64.0.1"), log, true, "osase-gnv", gwCIDRs, netip.MustParseAddr("fd7a:5a5e::1"))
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
