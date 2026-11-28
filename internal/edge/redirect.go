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
	active   bool                       // the IPv4 chain is managed per device
	applied  map[netip.Addr]bool        // IPv4 addresses with a rule in the chain
	active6  atomic.Bool                // the IPv6 chain is managed per device; read per new flow
	applied6 map[netip.Addr]bool        // IPv6 addresses with a rule in the IPv6 chain
	v6Egress func(context.Context) bool // reports an IPv6 route to the Internet; nil: hasIPv6Route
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
	r.active, r.applied = true, map[netip.Addr]bool{}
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
	jump := []string{"PREROUTING", "-i", tunName, "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-j", inspectChain6}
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
	r.applied6 = map[netip.Addr]bool{}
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
	r.applied6 = map[netip.Addr]bool{}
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
	want4 := map[netip.Addr]bool{}
	want6 := map[netip.Addr]bool{}
	for _, d := range e.reg.devices {
		if wantsInspection(d) {
			want4[d.ip4] = true
			if d.ip6.IsValid() {
				want6[d.ip6] = true
			}
		}
	}
	e.reg.mu.Unlock()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active {
		e.reconcileChain(ctx, r.ipt, inspectChain, 32, r.port, want4, r.applied)
	}
	if r.active6.Load() {
		e.reconcileChain(ctx, r.ipt6, inspectChain6, 128, r.port, want6, r.applied6)
	}
}

// reconcileChain adds and removes per-device REDIRECT rules in chain so that applied matches
// want. The caller holds the inspectRedirect lock.
func (e *Edge) reconcileChain(ctx context.Context, ipt func(context.Context, ...string) error, chain string, bits int, port string, want, applied map[netip.Addr]bool) {
	rule := func(op string, a netip.Addr) error {
		return ipt(ctx, "-t", "nat", op, chain, "-s", netip.PrefixFrom(a, bits).String(), "-p", "tcp", "-j", "REDIRECT", "--to-ports", port)
	}
	var add, del []netip.Addr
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
	slices.SortFunc(add, func(x, y netip.Addr) int { return x.Compare(y) })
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
