package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"

	"github.com/yuky2020/opensase/pkg/api"
)

// Workload Gateway mode (ADR-0015): forward the traffic of the gateway CIDRs into the tunnel,
// masqueraded to the tunnel address, with workload DNS diverted to the Edge resolver, TCP MSS
// clamping, and fail-closed forwarding. All rules live in dedicated chains.

// Gateway chains and the built-in chains that jump to them.
// installGatewayChains inserts each jump at position 1 (-I <from> 1), so for the same
// table and hook a later entry runs first: OSASE_GW_SMAP runs before OSASE_GW_NAT
// (POSTROUTING) and OSASE_GW_MAP runs before OSASE_GW_DNS (PREROUTING).
var gatewayChains = []struct{ table, chain, from string }{
	{"filter", "OSASE_GW_FWD", "FORWARD"},
	{"nat", "OSASE_GW_NAT", "POSTROUTING"},
	{"nat", "OSASE_GW_SMAP", "POSTROUTING"},
	{"nat", "OSASE_GW_DNS", "PREROUTING"},
	{"nat", "OSASE_GW_MAP", "PREROUTING"},
	{"mangle", "OSASE_GW_MSS", "FORWARD"},
}

var (
	gwLinkLocal6 = netip.MustParsePrefix("fe80::/10")
	gwReserved6  = netip.MustParsePrefix("fd7a:5a5e::/32")
)

// parseGatewayCIDRs parses the -gateway flag: comma-separated IPv4 or IPv6 prefixes.
func parseGatewayCIDRs(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, fmt.Errorf("-gateway: %w", err)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("-gateway: %s would forward everything; list the workload subnets", p)
		}
		p = p.Masked()
		if p.Addr().Is6() {
			if p.Addr().Is4In6() {
				return nil, fmt.Errorf("-gateway: %s: IPv4-mapped IPv6 subnets are not allowed", p)
			}
			if p.Overlaps(gwLinkLocal6) {
				return nil, fmt.Errorf("-gateway: %s overlaps IPv6 link-local range (%s)", p, gwLinkLocal6)
			}
			if p.Overlaps(gwReserved6) {
				return nil, fmt.Errorf("-gateway: %s overlaps reserved tunnel range (%s)", p, gwReserved6)
			}
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, errors.New("-gateway: no subnet given")
	}
	return out, nil
}

// gatewayMapping translates a LAN subnet to a mapped subnet of the same size (ADR-0051).
type gatewayMapping struct {
	subnet   netip.Prefix
	mappedTo netip.Prefix
}

// toAPISiteMappings converts gateway mappings to wire api.SiteMapping values.
func toAPISiteMappings(ms []gatewayMapping) []api.SiteMapping {
	if len(ms) == 0 {
		return nil
	}
	out := make([]api.SiteMapping, len(ms))
	for i, m := range ms {
		out[i] = api.SiteMapping{Subnet: m.subnet.String(), MappedTo: m.mappedTo.String()}
	}
	return out
}

// parseGatewayMap parses the -gateway-map flag: comma-separated LAN=MAPPED prefix pairs.
// Each LAN prefix must be one of gw, share the address family and prefix length of MAPPED,
// and appear at most once; mapped prefixes must not overlap each other or any gw prefix.
func parseGatewayMap(s string, gw []netip.Prefix) ([]gatewayMapping, error) {
	gwNorm := make([]netip.Prefix, len(gw))
	gwSet := make(map[netip.Prefix]bool, len(gw))
	for i, p := range gw {
		p = p.Masked()
		gwNorm[i] = p
		gwSet[p] = true
	}
	seenLAN := make(map[netip.Prefix]bool)
	var out []gatewayMapping
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		lanStr, mappedStr, ok := strings.Cut(f, "=")
		if !ok {
			return nil, fmt.Errorf("-gateway-map: %q must be LAN=MAPPED", f)
		}
		lan, err := netip.ParsePrefix(strings.TrimSpace(lanStr))
		if err != nil {
			return nil, fmt.Errorf("-gateway-map: %q: %w", f, err)
		}
		lan = lan.Masked()
		if !gwSet[lan] {
			return nil, fmt.Errorf("-gateway-map: LAN subnet %s is not in -gateway", lan)
		}
		if seenLAN[lan] {
			return nil, fmt.Errorf("-gateway-map: duplicate LAN subnet %s", lan)
		}
		mapped, err := netip.ParsePrefix(strings.TrimSpace(mappedStr))
		if err != nil {
			return nil, fmt.Errorf("-gateway-map: %q: %w", f, err)
		}
		mapped = mapped.Masked()
		if mapped.Addr().Is4In6() {
			return nil, fmt.Errorf("-gateway-map: %s: IPv4-mapped IPv6 subnets are not allowed", mapped)
		}
		if lan.Addr().Is4() != mapped.Addr().Is4() {
			return nil, fmt.Errorf("-gateway-map: %s and %s must have the same address family", lan, mapped)
		}
		if lan.Bits() != mapped.Bits() {
			return nil, fmt.Errorf("-gateway-map: %s and %s must have the same prefix length", lan, mapped)
		}
		if mapped.Addr().Is6() {
			if mapped.Overlaps(gwLinkLocal6) {
				return nil, fmt.Errorf("-gateway-map: %s overlaps IPv6 link-local range (%s)", mapped, gwLinkLocal6)
			}
			if mapped.Overlaps(gwReserved6) {
				return nil, fmt.Errorf("-gateway-map: %s overlaps reserved tunnel range (%s)", mapped, gwReserved6)
			}
		}
		for _, g := range gwNorm {
			if mapped.Overlaps(g) {
				return nil, fmt.Errorf("-gateway-map: mapped subnet %s overlaps -gateway subnet %s", mapped, g)
			}
		}
		for _, prev := range out {
			if mapped.Overlaps(prev.mappedTo) {
				return nil, fmt.Errorf("-gateway-map: mapped subnet %s overlaps %s", mapped, prev.mappedTo)
			}
		}
		seenLAN[lan] = true
		out = append(out, gatewayMapping{subnet: lan, mappedTo: mapped})
	}
	if len(out) == 0 {
		return nil, errors.New("-gateway-map: no mapping given")
	}
	return out, nil
}

// gatewayRules returns the iptables rules (table, chain, rule args) for the IPv4 gateway CIDRs.
// dns is the Edge resolver the workloads' port-53 traffic is sent to.
// If routed is true, MASQUERADE is omitted so packets retain workload source addresses.
// mappings adds 1:1 NETMAP rules in OSASE_GW_MAP and OSASE_GW_SMAP (ADR-0051).
func gatewayRules(tun string, cidrs []netip.Prefix, dns netip.Addr, routed bool, mappings []gatewayMapping) [][]string {
	cidrs4, _ := splitGatewayCIDRs(cidrs)
	if len(cidrs4) == 0 {
		return nil
	}
	r := [][]string{
		// Return traffic of forwarded connections.
		{"filter", "OSASE_GW_FWD", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
	}
	if routed {
		// Routed mode lets Edge-approved flows from the tunnel into the subnets (ADR-0053).
		for _, c := range cidrs4 {
			r = append(r, []string{"filter", "OSASE_GW_FWD", "-i", tun, "-d", c.String(), "-j", "ACCEPT"})
		}
	}
	// Drop everything else from the tunnel (in NAT mode, nothing unsolicited enters the subnets).
	r = append(r, []string{"filter", "OSASE_GW_FWD", "-i", tun, "-j", "DROP"})
	for _, c := range cidrs4 {
		s := c.String()
		r = append(r,
			[]string{"filter", "OSASE_GW_FWD", "-s", s, "-o", tun, "-j", "ACCEPT"},
			// Fail closed: workload traffic never leaves another way.
			[]string{"filter", "OSASE_GW_FWD", "-s", s, "-j", "DROP"},
		)
		if !routed {
			r = append(r,
				[]string{"nat", "OSASE_GW_NAT", "-s", s, "-o", tun, "-j", "MASQUERADE"},
			)
		}
		r = append(r,
			[]string{"nat", "OSASE_GW_DNS", "-s", s, "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", dns.String() + ":53"},
			[]string{"nat", "OSASE_GW_DNS", "-s", s, "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", dns.String() + ":53"},
		)
	}
	for _, m := range mappings {
		if !m.subnet.Addr().Is4() {
			continue
		}
		lan := m.subnet.String()
		mapped := m.mappedTo.String()
		r = append(r,
			[]string{"nat", "OSASE_GW_MAP", "-i", tun, "-d", mapped, "-j", "NETMAP", "--to", lan},
			[]string{"nat", "OSASE_GW_SMAP", "-o", tun, "-s", lan, "-j", "NETMAP", "--to", mapped},
		)
	}
	r = append(r,
		[]string{"mangle", "OSASE_GW_MSS", "-o", tun, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
		[]string{"mangle", "OSASE_GW_MSS", "-i", tun, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
	)
	return r
}

// gatewayRules6 returns the ip6tables rules (table, chain, rule args) for the IPv6 gateway CIDRs.
// When dns is a valid IPv6 address, workload port-53 traffic is DNATed to it; otherwise IPv6
// port-53 traffic from the subnets is dropped before forwarding into the tunnel.
// If routed is true, MASQUERADE is omitted so packets retain workload source addresses.
// mappings adds 1:1 NETMAP rules in OSASE_GW_MAP and OSASE_GW_SMAP (ADR-0051).
func gatewayRules6(tun string, cidrs []netip.Prefix, dns netip.Addr, routed bool, mappings []gatewayMapping) [][]string {
	_, cidrs6 := splitGatewayCIDRs(cidrs)
	if len(cidrs6) == 0 {
		return nil
	}
	hasDNS := dns.IsValid() && dns.Is6() && !dns.Is4In6()
	r := [][]string{
		// Return traffic of forwarded connections.
		{"filter", "OSASE_GW_FWD", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
	}
	if routed {
		// Routed mode lets Edge-approved flows from the tunnel into the subnets (ADR-0053).
		for _, c := range cidrs6 {
			r = append(r, []string{"filter", "OSASE_GW_FWD", "-i", tun, "-d", c.String(), "-j", "ACCEPT"})
		}
	}
	// Drop everything else from the tunnel (in NAT mode, nothing unsolicited enters the subnets).
	r = append(r, []string{"filter", "OSASE_GW_FWD", "-i", tun, "-j", "DROP"})
	for _, c := range cidrs6 {
		s := c.String()
		if !hasDNS {
			r = append(r,
				[]string{"filter", "OSASE_GW_FWD", "-s", s, "-p", "udp", "--dport", "53", "-j", "DROP"},
				[]string{"filter", "OSASE_GW_FWD", "-s", s, "-p", "tcp", "--dport", "53", "-j", "DROP"},
			)
		}
		r = append(r,
			[]string{"filter", "OSASE_GW_FWD", "-s", s, "-o", tun, "-j", "ACCEPT"},
			// Fail closed: workload traffic never leaves another way.
			[]string{"filter", "OSASE_GW_FWD", "-s", s, "-j", "DROP"},
		)
		if !routed {
			r = append(r,
				[]string{"nat", "OSASE_GW_NAT", "-s", s, "-o", tun, "-j", "MASQUERADE"},
			)
		}
		if hasDNS {
			dest := net.JoinHostPort(dns.String(), "53")
			r = append(r,
				[]string{"nat", "OSASE_GW_DNS", "-s", s, "-p", "udp", "--dport", "53", "-j", "DNAT", "--to-destination", dest},
				[]string{"nat", "OSASE_GW_DNS", "-s", s, "-p", "tcp", "--dport", "53", "-j", "DNAT", "--to-destination", dest},
			)
		}
	}
	for _, m := range mappings {
		if !m.subnet.Addr().Is6() || m.subnet.Addr().Is4In6() {
			continue
		}
		lan := m.subnet.String()
		mapped := m.mappedTo.String()
		r = append(r,
			[]string{"nat", "OSASE_GW_MAP", "-i", tun, "-d", mapped, "-j", "NETMAP", "--to", lan},
			[]string{"nat", "OSASE_GW_SMAP", "-o", tun, "-s", lan, "-j", "NETMAP", "--to", mapped},
		)
	}
	r = append(r,
		[]string{"mangle", "OSASE_GW_MSS", "-o", tun, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
		[]string{"mangle", "OSASE_GW_MSS", "-i", tun, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"},
	)
	return r
}

// iptables runs iptables with args; it is a variable so tests can record the calls.
var iptables = func(ctx context.Context, args ...string) error {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "iptables", append([]string{"-w"}, args...)...) //nolint:gosec // G204: fixed binary; args are built from parsed prefixes and constants
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("iptables %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// ip6tables runs ip6tables with args; it is a variable so tests can record the calls.
var ip6tables = func(ctx context.Context, args ...string) error {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "ip6tables", append([]string{"-w"}, args...)...) //nolint:gosec // G204: fixed binary; args are built from parsed prefixes and constants
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ip6tables %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// runRoute runs ip route with args; it is a variable so tests can record the calls.
var runRoute = func(ctx context.Context, args ...string) error {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "ip", append([]string{"route"}, args...)...) //nolint:gosec // G204: fixed binary; args built from parsed prefixes
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ip route %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// runRoute6 runs ip -6 route with args; it is a variable so tests can record the calls.
var runRoute6 = func(ctx context.Context, args ...string) error {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "ip", append([]string{"-6", "route"}, args...)...) //nolint:gosec // G204: fixed binary; args built from parsed prefixes
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ip -6 route %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func installGatewayChains(ctx context.Context, ipt func(context.Context, ...string) error, rules [][]string) error {
	for _, c := range gatewayChains {
		// Create (or reuse after an unclean exit) and empty the chain.
		_ = ipt(ctx, "-t", c.table, "-N", c.chain)
		if err := ipt(ctx, "-t", c.table, "-F", c.chain); err != nil {
			return err
		}
		if ipt(ctx, "-t", c.table, "-C", c.from, "-j", c.chain) != nil {
			if err := ipt(ctx, "-t", c.table, "-I", c.from, "1", "-j", c.chain); err != nil {
				return err
			}
		}
	}
	for _, r := range rules {
		if err := ipt(ctx, append([]string{"-t", r[0], "-A", r[1]}, r[2:]...)...); err != nil {
			return err
		}
	}
	return nil
}

func teardownGatewayChains(ctx context.Context, ipt func(context.Context, ...string) error, cidrs []netip.Prefix, log *slog.Logger) {
	for _, c := range gatewayChains {
		if c.table == "filter" {
			_ = ipt(ctx, "-t", c.table, "-F", c.chain)
			for _, p := range cidrs {
				if err := ipt(ctx, "-t", c.table, "-A", c.chain, "-s", p.String(), "-j", "DROP"); err != nil {
					log.Error("gateway kill switch not installed", "subnet", p.String(), "err", err)
				}
			}
			continue
		}
		for range 8 { // remove every jump (duplicates after unclean exits)
			if ipt(ctx, "-t", c.table, "-D", c.from, "-j", c.chain) != nil {
				break
			}
		}
		_ = ipt(ctx, "-t", c.table, "-F", c.chain)
		if err := ipt(ctx, "-t", c.table, "-X", c.chain); err != nil {
			log.Debug("gateway chain not removed", "table", c.table, "chain", c.chain, "err", err)
		}
	}
}

// setupGateway enables forwarding for the configured address families and installs the gateway
// rules. It returns a cleanup function that removes them. If geneveDev is supplied and non-empty,
// routes for the geneveCIDRs are installed via that device so return traffic reaches the GENEVE
// ingress. Optional dns6 supplies the Edge's IPv6 DNS resolver for IPv6 subnets.
func setupGateway(ctx context.Context, tun string, cidrs []netip.Prefix, dns netip.Addr, log *slog.Logger, routed bool, mappings []gatewayMapping, geneveDev string, geneveCIDRs []netip.Prefix, dns6 ...netip.Addr) (func(), error) {
	cidrs4, cidrs6 := splitGatewayCIDRs(cidrs)
	var dns6Addr netip.Addr
	if len(dns6) > 0 {
		dns6Addr = dns6[0]
	}
	cleanup := func() { teardownGateway(context.WithoutCancel(ctx), cidrs, geneveCIDRs, geneveDev, log) }

	if len(cidrs4) > 0 {
		if err := installGatewayChains(ctx, iptables, gatewayRules(tun, cidrs4, dns, routed, mappings)); err != nil {
			cleanup()
			return nil, err
		}
	}
	if len(cidrs6) > 0 {
		if err := installGatewayChains(ctx, ip6tables, gatewayRules6(tun, cidrs6, dns6Addr, routed, mappings)); err != nil {
			cleanup()
			return nil, err
		}
	}
	// Forwarding goes on only once the fail-closed rules are in place.
	if len(cidrs4) > 0 {
		if err := enableForwarding(); err != nil {
			cleanup()
			return nil, err
		}
	}
	if len(cidrs6) > 0 {
		restore6, err := enableForwarding6()
		if err != nil {
			cleanup()
			return nil, err
		}
		rulesCleanup := cleanup
		cleanup = func() {
			restore6() // forwarding off first, then the rules go
			rulesCleanup()
		}
	}
	if geneveDev != "" {
		for _, c := range geneveCIDRs {
			run := runRoute
			if c.Addr().Is6() {
				run = runRoute6
			}
			if err := run(ctx, "replace", c.String(), "dev", geneveDev); err != nil {
				cleanup()
				return nil, err
			}
		}
	}
	if dns6Addr.IsValid() {
		log.Info("workload gateway active", "subnets", fmt.Sprint(cidrs), "tun", tun, "dns", dns.String(), "dns6", dns6Addr.String())
	} else {
		log.Info("workload gateway active", "subnets", fmt.Sprint(cidrs), "tun", tun, "dns", dns.String())
	}
	return cleanup, nil
}

// teardownGateway removes the NAT, DNS and MSS rules but leaves a kill switch: the filter
// chain keeps dropping forwarded traffic from the gateway subnets, so workloads never reach
// the network outside the tunnel while the gateway is down. The next start replaces it.
func teardownGateway(ctx context.Context, cidrs []netip.Prefix, geneveCIDRs []netip.Prefix, gnv string, log *slog.Logger) {
	if gnv != "" {
		for _, c := range geneveCIDRs {
			run := runRoute
			if c.Addr().Is6() {
				run = runRoute6
			}
			if err := run(ctx, "del", c.String(), "dev", gnv); err != nil {
				log.Debug("gateway route not removed", "subnet", c.String(), "dev", gnv, "err", err)
			}
		}
	}
	cidrs4, cidrs6 := splitGatewayCIDRs(cidrs)
	if len(cidrs4) > 0 {
		teardownGatewayChains(ctx, iptables, cidrs4, log)
	}
	if len(cidrs6) > 0 {
		teardownGatewayChains(ctx, ip6tables, cidrs6, log)
	}
	log.Info("workload gateway stopped; forwarding from its subnets stays blocked", "subnets", fmt.Sprint(cidrs))
}

const (
	ipForwardPath  = "/proc/sys/net/ipv4/ip_forward"
	ip6ForwardPath = "/proc/sys/net/ipv6/conf/all/forwarding"
)

// enableForwarding turns IPv4 forwarding on (a container must allow it with the
// net.ipv4.ip_forward sysctl).
var enableForwarding = func() error {
	b, err := os.ReadFile(ipForwardPath)
	if err == nil && strings.TrimSpace(string(b)) == "1" {
		return nil
	}
	if err := os.WriteFile(ipForwardPath, []byte("1\n"), 0o644); err != nil { //nolint:gosec // G306: procfs sysctl, mode unused
		return fmt.Errorf("enable IPv4 forwarding (%s): %w", ipForwardPath, err)
	}
	return nil
}

// enableForwarding6 turns IPv6 forwarding on (a container must allow it with the
// net.ipv6.conf.all.forwarding sysctl). Called only when at least one IPv6 subnet is configured.
// It returns a function that turns forwarding off again if it was off before, so a stopped
// gateway does not leave the host routing IPv6 (and ignoring router advertisements, which the
// kernel does while forwarding unless accept_ra is 2).
var enableForwarding6 = func() (restore func(), err error) {
	b, err := os.ReadFile(ip6ForwardPath)
	if err == nil && strings.TrimSpace(string(b)) == "1" {
		return func() {}, nil
	}
	if err := os.WriteFile(ip6ForwardPath, []byte("1\n"), 0o644); err != nil { //nolint:gosec // G306: procfs sysctl, mode unused
		return nil, fmt.Errorf("enable IPv6 forwarding (%s): %w", ip6ForwardPath, err)
	}
	return func() {
		_ = os.WriteFile(ip6ForwardPath, []byte("0\n"), 0o644) //nolint:gosec // G306: procfs sysctl, mode unused
	}, nil
}
