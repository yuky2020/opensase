package edge

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"sync"
	"sync/atomic"
)

// Per-device inspection redirect (issue #22). Only the tunnel addresses of devices whose
// policy needs the inspection path (TLS inspection on, or web rules for plain HTTP) are
// REDIRECTed to the inspection listener; every other device's web traffic is forwarded by
// the kernel as before, without the userspace proxy.
//
// PREROUTING jumps to the OSASE_INSPECT chain for tunnel TCP to ports 80 and 443 (synthetic
// ZTNA addresses excluded). The chain holds one "-s <addr>/32 -j REDIRECT" rule per device. The
// Edge reconciles it after every peer sync and synchronously when a session is set up, so a
// device's first connection already takes the right path. If the chain cannot be managed
// (no NET_ADMIN), the Edge falls back to redirecting every device: still correct, because
// devices without inspection are spliced.

const inspectChain = "OSASE_INSPECT"

// inspectChain6 is the IPv6 twin of inspectChain (issue #92): ip6tables PREROUTING jumps to it
// for tunnel TCP to ports 80 and 443, and it holds one "-s <addr>/128 -j REDIRECT" rule per
// device. There is no fallback for IPv6: when the chain cannot be managed, IPv6 web traffic
// of devices with inspection stays blocked (webBlockRule), as before.
const inspectChain6 = "OSASE_INSPECT6"

type inspectRedirect struct {
	mu       sync.Mutex
	ipt      func(ctx context.Context, args ...string) error
	ipt6     func(ctx context.Context, args ...string) error
	port     string
	active   bool                  // the IPv4 chain is managed per device
	applied  map[netip.Prefix]bool // IPv4 sources (device /32, routed subnets) with a rule in the chain
	active6  atomic.Bool           // the IPv6 chain is managed per device; read per new flow
	applied6 map[netip.Prefix]bool // IPv6 sources (device /128, routed subnets) with a rule in the IPv6 chain
	// view6 is a copy of applied6 for the packet filter: IPv6 web flows are let through to the
	// listener only from sources whose redirect rule is installed (fail closed otherwise).
	view6    atomic.Pointer[[]netip.Prefix]
	view4    atomic.Pointer[[]netip.Prefix] // same for IPv4 in per-device mode
	perDev4  atomic.Bool                    // mirrors active for the packet filter (no lock)
	v6Egress func(context.Context) bool     // reports an IPv6 route to the Internet; nil: hasIPv6Route
}

// hasIPv6Route reports whether the Edge has a route to global IPv6 addresses. Connecting a
// UDP socket only asks the kernel for a route; no packet is sent.
func hasIPv6Route(ctx context.Context) bool {
	c, err := (&net.Dialer{}).DialContext(ctx, "udp6", "[2000::1]:443")
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// inspect6 reports whether IPv6 web flows are redirected to the inspection listener. It is
// safe on a nil receiver (inspection off).
func (r *inspectRedirect) inspect6() bool {
	return r != nil && r.active6.Load()
}

// redirected reports whether web flows from src reach the inspection listener: for IPv4,
// either every device is redirected (no per-device chain) or a rule covering src is
// installed; for IPv6, see redirected6. Safe on a nil receiver.
func (r *inspectRedirect) redirected(src netip.Addr) bool {
	if r == nil {
		return false
	}
	src = src.Unmap()
	if src.Is6() {
		return r.redirected6(src)
	}
	if !r.perDev4.Load() {
		return true // blanket REDIRECT of every device (setupInspectRedirect fell back)
	}
	return prefixesContain(r.view4.Load(), src)
}

func prefixesContain(v *[]netip.Prefix, a netip.Addr) bool {
	if v == nil {
		return false
	}
	for _, p := range *v {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// redirected6 reports whether IPv6 web flows from src are redirected to the inspection
// listener: the IPv6 redirect is active and a rule covering src is installed. Until then the
// filter keeps refusing them (webBlockRule), so a failed or not yet applied rule never lets
// inspected traffic out uninspected. Safe on a nil receiver.
func (r *inspectRedirect) redirected6(src netip.Addr) bool {
	if !r.inspect6() {
		return false
	}
	return prefixesContain(r.view6.Load(), src.Unmap())
}

func runIPTables(ctx context.Context, args ...string) error {
	return runTables(ctx, "iptables", args...)
}

func runIP6Tables(ctx context.Context, args ...string) error {
	return runTables(ctx, "ip6tables", args...)
}

func runTables(ctx context.Context, bin string, args ...string) error {
	all := append([]string{"-w", "5"}, args...)
	out, err := exec.CommandContext(ctx, bin, all...).CombinedOutput() //nolint:gosec // G204: bin is iptables or ip6tables; args from Edge config, constants and parsed addresses
	if err != nil {
		return fmt.Errorf("%s %v: %w: %s", bin, all, err, bytes.TrimSpace(out))
	}
	return nil
}

// setupInspectRedirect prepares the chain and the jump, replacing the blanket REDIRECT rule
// of older Edges and entrypoints. It returns false (fall back to redirecting everyone) if the
// kernel rules cannot be managed.
func (e *Edge) setupInspectRedirect(ctx context.Context, tunName string) bool {
	_, port, err := net.SplitHostPort(e.cfg.InspectListen)
	if err != nil {
		return false
	}
	r := e.redir
	r.port = port
	ipt := r.ipt
	jump := []string{"PREROUTING", "-i", tunName, "!", "-d", SyntheticPrefix.String(), "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-j", inspectChain}
	blanket := []string{"PREROUTING", "-i", tunName, "!", "-d", SyntheticPrefix.String(), "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-j", "REDIRECT", "--to-ports", port}
	_ = ipt(ctx, "-t", "nat", "-N", inspectChain) // exists after a restart
	if err := ipt(ctx, "-t", "nat", "-F", inspectChain); err != nil {
		e.log.Warn("inspection: per-device redirect unavailable, redirecting every device", "err", err)
		return false
	}
	if ipt(ctx, append([]string{"-t", "nat", "-C"}, jump...)...) != nil {
		if err := ipt(ctx, append([]string{"-t", "nat", "-A"}, jump...)...); err != nil {
			e.log.Warn("inspection: per-device redirect unavailable, redirecting every device", "err", err)
			return false
		}
	}
	// The blanket rule, if present, would send everyone to the listener: remove it.
	for range 4 {
		if ipt(ctx, append([]string{"-t", "nat", "-D"}, blanket...)...) != nil {
			break
		}
	}
	r.mu.Lock()
	r.active, r.applied = true, map[netip.Prefix]bool{}
	r.perDev4.Store(true)
	r.mu.Unlock()
	e.log.Info("inspection: per-device redirect active", "chain", inspectChain, "port", port)
	return true
}

// setupInspectRedirect6 prepares the IPv6 chain and its jump (issue #92). It returns false,
// leaving IPv6 web traffic blocked for devices with inspection, unless InspectIPv6 is set, IPv6
// is on in the tunnel, the Edge has an IPv6 route and the rules can be managed.
func (e *Edge) setupInspectRedirect6(ctx context.Context, tunName string) bool {
	r := e.redir
	if !e.cfg.InspectIPv6 || !e.ipv6 || r == nil || r.ipt6 == nil {
		return false
	}
	egress := r.v6Egress
	if egress == nil {
		egress = hasIPv6Route
	}
	if !egress(ctx) {
		// The proxy could accept an IPv6 connection but not reach the server, and a browser
		// does not fall back to IPv4 after its connection succeeded. Refusing at the SYN keeps
		// the fallback.
		e.log.Info("inspection: no IPv6 route from the Edge, IPv6 web traffic of inspected devices stays blocked")
		return false
	}
	_, port, err := net.SplitHostPort(e.cfg.InspectListen)
	if err != nil {
		return false
	}
	ipt := r.ipt6
	jump := []string{"PREROUTING", "-i", tunName, "!", "-d", SyntheticPrefix6.String(), "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-j", inspectChain6}
	_ = ipt(ctx, "-t", "nat", "-N", inspectChain6) // exists after a restart
	if err := ipt(ctx, "-t", "nat", "-F", inspectChain6); err != nil {
		e.log.Warn("inspection: IPv6 redirect unavailable, IPv6 web traffic stays blocked for inspected devices", "err", err)
		return false
	}
	if ipt(ctx, append([]string{"-t", "nat", "-C"}, jump...)...) != nil {
		if err := ipt(ctx, append([]string{"-t", "nat", "-A"}, jump...)...); err != nil {
			e.log.Warn("inspection: IPv6 redirect unavailable, IPv6 web traffic stays blocked for inspected devices", "err", err)
			return false
		}
	}
	r.mu.Lock()
	r.port = port
	r.applied6 = map[netip.Prefix]bool{}
	r.view6.Store(nil)
	r.active6.Store(true)
	r.mu.Unlock()
	e.log.Info("inspection: IPv6 per-device redirect active", "chain", inspectChain6, "port", port)
	return true
}

// disableInspect6 stops redirecting IPv6 web traffic (the IPv6 listener is not running), so
// webBlockRule blocks it again. The chain is flushed best effort.
func (e *Edge) disableInspect6(ctx context.Context) {
	r := e.redir
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.active6.Swap(false) {
		return
	}
	if err := r.ipt6(ctx, "-t", "nat", "-F", inspectChain6); err != nil {
		e.log.Warn("inspection: IPv6 chain not flushed", "err", err)
	}
	r.applied6 = map[netip.Prefix]bool{}
	r.view6.Store(nil)
}

// wantsInspection reports whether a device's web traffic must go through the listener.
func wantsInspection(d *device) bool {
	c := d.compiled.Load()
	return c != nil && d.ip4.IsValid() && (c.InspectEnabled() || c.HasWebRules())
}

// reconcileInspect makes the chains hold exactly the devices that want inspection.
func (e *Edge) reconcileInspect(ctx context.Context) {
	r := e.redir
	if r == nil {
		return
	}
	e.reg.mu.Lock()
	want4 := map[netip.Prefix]bool{}
	want6 := map[netip.Prefix]bool{}
	for _, d := range e.reg.devices {
		if !wantsInspection(d) {
			continue
		}
		want4[netip.PrefixFrom(d.ip4, 32)] = true
		if d.ip6.IsValid() {
			want6[netip.PrefixFrom(d.ip6, 128)] = true
		}
		// Routed subnets behind a Workload Gateway (issue #21) carry the device's policy too:
		// their web traffic must take the inspection path like the device's own.
		for _, rt := range d.routes {
			if rt.Addr().Is4() {
				want4[rt.Masked()] = true
			} else {
				want6[rt.Masked()] = true
			}
		}
	}
	e.reg.mu.Unlock()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active {
		e.reconcileChain(ctx, r.ipt, inspectChain, r.port, want4, r.applied)
		view := make([]netip.Prefix, 0, len(r.applied))
		for p := range r.applied {
			view = append(view, p)
		}
		r.view4.Store(&view)
	}
	if r.active6.Load() {
		e.reconcileChain(ctx, r.ipt6, inspectChain6, r.port, want6, r.applied6)
		view := make([]netip.Prefix, 0, len(r.applied6))
		for p := range r.applied6 {
			view = append(view, p)
		}
		r.view6.Store(&view)
	}
}

// reconcileChain adds and removes per-device REDIRECT rules in chain so that applied matches
// want. The caller holds the inspectRedirect lock.
func (e *Edge) reconcileChain(ctx context.Context, ipt func(context.Context, ...string) error, chain string, port string, want, applied map[netip.Prefix]bool) {
	rule := func(op string, a netip.Prefix) error {
		return ipt(ctx, "-t", "nat", op, chain, "-s", a.String(), "-p", "tcp", "-j", "REDIRECT", "--to-ports", port)
	}
	var add, del []netip.Prefix
	for a := range want {
		if !applied[a] {
			add = append(add, a)
		}
	}
	for a := range applied {
		if !want[a] {
			del = append(del, a)
		}
	}
	slices.SortFunc(add, func(x, y netip.Prefix) int {
		if c := x.Addr().Compare(y.Addr()); c != 0 {
			return c
		}
		return x.Bits() - y.Bits()
	})
	for _, a := range add {
		if err := rule("-A", a); err != nil {
			e.log.Error("inspection redirect not added", "addr", a, "err", err)
			continue
		}
		applied[a] = true
	}
	for _, a := range del {
		if err := rule("-D", a); err != nil {
			e.log.Warn("inspection redirect not removed", "addr", a, "err", err)
		}
		delete(applied, a)
	}
}
