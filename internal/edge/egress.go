package edge

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Dedicated egress addresses per tenant (ADR-0045).
//
// Forwarded traffic from tunnel devices is SNATed in the OPENSASE-EGRESS chain of the nat
// table, jumped from position 1 of POSTROUTING ahead of the shared MASQUERADE rule. Each
// device of a tenant with a present egress address gets one "-s <tunnel-ip>/32 -j SNAT
// --to-source <egress-ip>" rule (and /128 in ip6tables when IPv6 is enabled). Devices of
// tenants without a dedicated address fall through to the shared MASQUERADE.
//
// Proxied traffic (TLS inspection and Edge DNS upstream queries) binds its outbound socket
// via net.Dialer.LocalAddr to the tenant's address of the matching IP family.

const egressChain = "OPENSASE-EGRESS"

type egressPair struct {
	v4 netip.Addr
	v6 netip.Addr
}

type egressRule struct {
	src netip.Prefix
	dst netip.Addr
}

type egressDevice struct {
	tenantID string
	ip4      netip.Addr
	ip6      netip.Addr
	routes   []netip.Prefix // subnets behind a gateway or site device
}

// egressState tracks the tenant egress assignments from the Control Plane peer feed,
// filters out addresses missing from the host, and reconciles OPENSASE-EGRESS nat chains.
type egressState struct {
	mu          sync.RWMutex
	tenants     map[string]egressPair // tenant -> present addresses on host
	missingList []string              // sorted assigned addresses absent from host

	natMu    sync.Mutex
	applied4 []egressRule
	applied6 []egressRule
	active4  string // chain in use, see swapChain
	active6  string
	inside   []string // interfaces to other devices and Edges: no SNAT there
	warned4  bool
	warned6  bool
}

// setInside sets the interfaces whose traffic stays inside the network.
func (s *egressState) setInside(names ...string) {
	s.natMu.Lock()
	defer s.natMu.Unlock()
	s.inside = s.inside[:0]
	for _, n := range names {
		if n != "" {
			s.inside = append(s.inside, n)
		}
	}
}

func newEgressState() *egressState {
	return &egressState{tenants: map[string]egressPair{}}
}

// update replaces the current tenant egress assignments from the peer feed, keeping only
// addresses currently configured on the Edge host (host). Any assigned address absent from
// host is recorded for EdgeSessions.EgressMissing and not used.
func (s *egressState) update(raw map[string][]string, host []netip.Addr) {
	hostSet := make(map[netip.Addr]struct{}, len(host))
	for _, a := range host {
		u := a.Unmap()
		if u.IsValid() {
			hostSet[u] = struct{}{}
		}
	}

	tenants := make(map[string]egressPair, len(raw))
	missingSeen := make(map[netip.Addr]struct{})
	var missing []string

	for tenant, addrs := range raw {
		var pair egressPair
		for _, str := range addrs {
			a, err := netip.ParseAddr(str)
			if err != nil || !a.IsValid() || a.Zone() != "" || a.Is4In6() {
				continue
			}
			if _, ok := hostSet[a]; !ok {
				if _, dup := missingSeen[a]; !dup {
					missingSeen[a] = struct{}{}
					missing = append(missing, a.String())
				}
				continue
			}
			if a.Is4() {
				if !pair.v4.IsValid() {
					pair.v4 = a
				}
			} else if !pair.v6.IsValid() {
				pair.v6 = a
			}
		}
		if pair.v4.IsValid() || pair.v6.IsValid() {
			tenants[tenant] = pair
		}
	}
	slices.Sort(missing)

	s.mu.Lock()
	s.tenants = tenants
	s.missingList = missing
	s.mu.Unlock()
}

// addrFor returns the usable dedicated egress address of tenant for the requested family
// (is6 = true for IPv6, false for IPv4), or (zero, false) when the tenant uses the shared
// address or its assigned address is absent from the host.
func (s *egressState) addrFor(tenant string, is6 bool) (netip.Addr, bool) {
	if s == nil || tenant == "" {
		return netip.Addr{}, false
	}
	s.mu.RLock()
	pair, ok := s.tenants[tenant]
	s.mu.RUnlock()
	if !ok {
		return netip.Addr{}, false
	}
	if is6 {
		return pair.v6, pair.v6.IsValid()
	}
	return pair.v4, pair.v4.IsValid()
}

// missing returns a copy of the sorted assigned addresses not present on the host, or nil.
func (s *egressState) missing() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.missingList) == 0 {
		return nil
	}
	return append([]string(nil), s.missingList...)
}

// computeRules builds the deterministic IPv4 and (when ipv6 is true) IPv6 SNAT rule lists
// for devices whose tenant has a usable egress address of that family.
func (s *egressState) computeRules(devices []egressDevice, ipv6 bool) (rules4, rules6 []egressRule) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, d := range devices {
		pair, ok := s.tenants[d.tenantID]
		if !ok {
			continue
		}
		for _, p := range devicePrefixes(d.ip4, d.ip6, d.routes) {
			if p.Addr().Is4() && pair.v4.IsValid() {
				rules4 = append(rules4, egressRule{src: p, dst: pair.v4})
			}
			if p.Addr().Is6() && ipv6 && pair.v6.IsValid() {
				rules6 = append(rules6, egressRule{src: p, dst: pair.v6})
			}
		}
	}
	cmpRule := func(a, b egressRule) int {
		if c := a.src.Compare(b.src); c != 0 {
			return c
		}
		return a.dst.Compare(b.dst)
	}
	slices.SortFunc(rules4, cmpRule)
	slices.SortFunc(rules6, cmpRule)
	return slices.Compact(rules4), slices.Compact(rules6)
}

// reconcile updates the OPENSASE-EGRESS iptables (and, when ipv6 is true, ip6tables) chain
// when the computed rules differ from the last applied ones.
func (s *egressState) reconcile(ctx context.Context, run func(context.Context, string, ...string) error, log *slog.Logger, devices []egressDevice, ipv6 bool) {
	rules4, rules6 := s.computeRules(devices, ipv6)
	s.natMu.Lock()
	defer s.natMu.Unlock()
	reconcileEgressFamily(ctx, run, log, "iptables", s.inside, rules4, &s.applied4, &s.active4, &s.warned4)
	if ipv6 {
		reconcileEgressFamily(ctx, run, log, "ip6tables", s.inside, rules6, &s.applied6, &s.active6, &s.warned6)
	}
}

func reconcileEgressFamily(
	ctx context.Context,
	run func(context.Context, string, ...string) error,
	log *slog.Logger,
	bin string,
	inside []string,
	want []egressRule,
	applied *[]egressRule,
	active *string,
	warned *bool,
) {
	if slices.Equal(want, *applied) {
		return
	}
	ipt := func(args ...string) error {
		return run(ctx, bin, append([]string{"-w", "5", "-t", "nat"}, args...)...)
	}
	warnOnce := func(err error) {
		if !*warned {
			*warned = true
			if log != nil {
				log.Warn("egress nat not configured; continuing without dedicated egress SNAT", "bin", bin, "err", err)
			}
		}
	}

	var rules [][]string
	if len(want) > 0 {
		// Traffic to another device or a site keeps its source address, also over the backbone.
		for _, dev := range inside {
			rules = append(rules, []string{"-o", dev, "-j", "RETURN"})
		}
	}
	for _, r := range want {
		rules = append(rules, []string{"-s", r.src.String(), "-j", "SNAT", "--to-source", r.dst.String()})
	}
	if err := swapChain(ipt, "POSTROUTING", egressChain, active, rules); err != nil {
		warnOnce(err)
		return
	}
	if len(want) == 0 {
		*applied = nil
	} else {
		*applied = append((*applied)[:0], want...)
	}
	*warned = false
}

// egressDevices returns the known devices with a tunnel address (either an active session
// offset or a Control Plane assigned TunnelOffset) for OPENSASE-EGRESS rule generation.
func (e *Edge) egressDevices() []egressDevice {
	e.reg.mu.Lock()
	defer e.reg.mu.Unlock()
	out := make([]egressDevice, 0, len(e.reg.devices))
	claimed := make(map[netip.Addr]struct{}, len(e.reg.devices))
	for _, d := range e.reg.devices {
		if d.offset != 0 && d.ip4.IsValid() {
			claimed[d.ip4] = struct{}{}
			out = append(out, egressDevice{tenantID: d.tenantID, ip4: d.ip4, ip6: d.ip6, routes: slices.Clone(d.routes)})
		}
	}
	for _, d := range e.reg.devices {
		if d.offset == 0 && d.cpOffset != 0 {
			ip4, ip6 := addrAt(d.cpOffset)
			if _, used := claimed[ip4]; used {
				continue
			}
			claimed[ip4] = struct{}{}
			out = append(out, egressDevice{tenantID: d.tenantID, ip4: ip4, ip6: ip6, routes: slices.Clone(d.routes)})
		}
	}
	return out
}

// reconcileEgress applies OPENSASE-EGRESS SNAT rules when the computed rule set changed.
func (e *Edge) reconcileEgress(ctx context.Context) {
	if e.egress == nil {
		return
	}
	run := e.natCmd
	if run == nil {
		run = runNAT
	}
	e.egress.reconcile(ctx, run, e.log, e.egressDevices(), e.ipv6)
}

// egressTCPDialer returns a TCP net.Dialer bound to tenant's dedicated egress address for
// dst's IP family when one is assigned and present on the host, or an unbound dialer.
func (e *Edge) egressTCPDialer(tenant string, dst netip.Addr, timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	if e == nil || e.egress == nil || !dst.IsValid() {
		return d
	}
	if ip, ok := e.egress.addrFor(tenant, dst.Unmap().Is6()); ok {
		d.LocalAddr = &net.TCPAddr{IP: ip.AsSlice()}
	}
	return d
}
