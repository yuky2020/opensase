package edge

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/yuky2020/opensase/pkg/categories"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/peek"
	"github.com/yuky2020/opensase/pkg/policy"
)

// Category outcomes on the destination of every flow (design 2026-12-15): the Edge sees all
// the traffic of its devices, so a category applies to where a flow goes, not only to the
// names the device resolves through the Edge.
//   - The first packet of any flow to an address listed in a blocked category is blocked.
//   - Web flows (TCP 80/443, UDP 443) are decided on the name they carry: the TLS SNI or
//     HTTP Host (hostPeek) or the SNI of the QUIC Initial (quicPeek). A web flow that carries
//     no name is decided on the name the device resolved for the address; without one, a
//     flow to a public address counts as "unknown".
//   - Other flows are decided on the name the device resolved for the address. Without one
//     they get no category: calls, games and peer-to-peer traffic go to addresses learnt
//     from other channels.

// quicPeek reads the server name of an allowed UDP 443 flow from its first datagrams.
type quicPeek struct {
	mu   sync.Mutex
	p    peek.QUICPeek
	done bool
}

// namedWebFlow reports whether a flow is web traffic that carries its server name.
func namedWebFlow(proto uint8, port uint16) bool {
	return (proto == packet.ProtoTCP && (port == 80 || port == 443)) || (proto == packet.ProtoUDP && port == 443)
}

// catBlock is the decision for a flow blocked by category name.
func catBlock(name string) policy.Decision {
	return policy.Decision{Action: policy.ActionBlock, RuleID: "cat:" + name, Layer: LayerWeb, Log: true}
}

// firstPacketCategory decides the first packet of an allowed flow on its destination: an IP
// entry of a blocked category, then, for flows that are not web flows, the name the device
// resolved. Web flows are decided on their first bytes (Filter.inspect, Filter.inspectQUIC).
func (f *Filter) firstPacketCategory(c *policy.Compiled, d *device, flow policy.Flow, proto uint8, dst netip.Addr) (policy.Decision, bool) {
	want := c.Categories()
	cs := f.e.cats.Load()
	if len(want) == 0 || cs == nil {
		return policy.Decision{}, false
	}
	if name, ok := cs.db.LookupIP(dst, want); ok {
		return catBlock(name), true
	}
	if namedWebFlow(proto, flow.DstPort) || flow.Domain == "" {
		return policy.Decision{}, false
	}
	if name, ok := f.e.categoryFor(c, d, flow.Domain, false); ok {
		return catBlock(name), true
	}
	return policy.Decision{}, false
}

// namelessCategory decides a web flow that carried no server name: on the name the device
// resolved (resolved), or as unknown when there is none and dst is a public address, unless
// the flow was allowed (first) by an admin rule for its destination addresses.
func (f *Filter) namelessCategory(c *policy.Compiled, d *device, resolved string, dst netip.Addr, first policy.Decision) (policy.Decision, bool) {
	if resolved != "" {
		if name, ok := f.e.categoryFor(c, d, resolved, false); ok {
			return catBlock(name), true
		}
		return policy.Decision{}, false
	}
	if !slices.Contains(c.Categories(), categories.UnknownName) || f.e.cats.Load() == nil || !publicAddr(dst) {
		return policy.Decision{}, false
	}
	if first.Action == policy.ActionAllow && first.Layer == "tenant" && c.AddressAllowRule(first.RuleID) {
		return policy.Decision{}, false
	}
	return catBlock(categories.UnknownName), true
}

// namelessInspected reports whether a web flow that carried no server name and resolved none
// goes to a public address under isolate or read-only unknown (ADR-0059, ADR-0057: such a flow
// cannot be inspected), and which outcome, isolate first, unless the flow was allowed (first)
// by an admin rule for its destination addresses.
func (f *Filter) namelessInspected(c *policy.Compiled, resolved string, dst netip.Addr, first policy.Decision) (policy.Action, bool) {
	act := policy.ActionIsolate
	if !slices.Contains(c.IsolateCategories(), categories.UnknownName) {
		act = policy.ActionReadOnly
		if !slices.Contains(c.ReadOnlyCategories(), categories.UnknownName) {
			return "", false
		}
	}
	if resolved != "" || f.e.cats.Load() == nil || !publicAddr(dst) {
		return "", false
	}
	return act, first.Action != policy.ActionAllow || first.Layer != "tenant" || !c.AddressAllowRule(first.RuleID)
}

// notAName reports whether a server name seen on the wire does not name a site: an address
// literal or a name without a dot. Such a flow is decided as one that carried no name.
func notAName(host string) bool {
	h := strings.Trim(host, "[]")
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	return !strings.Contains(strings.TrimSuffix(h, "."), ".")
}

// publicAddr reports whether a is a public unicast address: not private (RFC 1918, ULA),
// shared (CGNAT, which holds the tunnel, ZTNA and mesh addresses), link-local or loopback.
func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	return !cgnat.Contains(a) && !TunnelPrefix4.Contains(a) && !TunnelPrefix6.Contains(a)
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// inspectQUIC feeds an outbound datagram of an allowed UDP 443 flow to its quicPeek and
// decides the flow when the server name is known, or known to be missing. It returns false
// when the datagram must not be forwarded (the flow was just blocked).
func (f *Filter) inspectQUIC(cn *conn, c *policy.Compiled, d *device, p *packet.Packet, pkt []byte, dst netip.Addr, now time.Time) bool {
	q := cn.quic
	q.mu.Lock()
	if q.done {
		q.mu.Unlock()
		return true
	}
	sni, r := q.p.Add(p.Payload)
	if r == peek.NeedMore {
		q.mu.Unlock()
		return true
	}
	q.done = true
	q.mu.Unlock()
	cn.mu.Lock()
	resolved, first := cn.flow.Domain, cn.decision
	if r == peek.Found && sni != "" {
		cn.flow.Domain = sni
	}
	flow := cn.flow
	cn.mu.Unlock()
	var dec policy.Decision
	var block bool
	named := r == peek.Found && sni != ""
	if named {
		dec, block = f.hostDecisionFor(c, d, flow, dst)
	}
	if !block && (!named || notAName(sni)) {
		dec, block = f.namelessCategory(c, d, resolved, dst, first)
		if !block {
			if act, ro := f.namelessInspected(c, resolved, dst, first); ro {
				dec, block = uninspected(c, act)
			}
		}
	}
	if !block && named {
		if fd, fb := f.wireExit(c, cn, flow, resolved); fb { // ADR-0060
			dec, block = fd, true
		}
	}
	if !block {
		if dec.Log { // fail-open read-only host: the flow record says so
			cn.mu.Lock()
			cn.decision = dec
			cn.mu.Unlock()
		}
		return true
	}
	cn.mu.Lock()
	cn.decision = dec
	cn.mu.Unlock()
	cn.blocked.Store(true)
	f.e.flows.add(cn.record(now))
	f.reject(p, pkt)
	return false
}
