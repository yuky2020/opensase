package edge

import (
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/peek"
	"github.com/yuky2020/opensase/pkg/policy"
)

// Web control (ADR-0017). The Edge reads the hostname a TCP flow is really for (TLS SNI or
// HTTP Host) from the first bytes the client sends, without decrypting anything, and
// re-applies policy to it:
//   - the built-in Edge rules (for example the DoH resolvers);
//   - the DNS policy, including SaaS app blocklists, so names the client never resolved
//     through the Edge (hard-coded addresses, stale caches) are still enforced;
//   - firewall domain rules, so a flow allowed for one name cannot carry another one.
//
// The segments are forwarded while the message is incomplete. The decision is taken on the
// segment that completes it, before that segment is forwarded, so a blocked server never
// receives a complete ClientHello or request head.

// LayerWeb is the decision layer of flows blocked on their hostname.
const LayerWeb = "web"

// hostPeek reassembles the start of the client's byte stream of one flow.
type hostPeek struct {
	mu   sync.Mutex
	buf  []byte
	next uint32 // next expected client sequence number
	done bool
}

// newHostPeek starts tracking at the SYN p (whose payload, with TCP Fast Open, is kept).
func newHostPeek(p *packet.Packet) *hostPeek {
	return &hostPeek{next: p.Seq + 1 + uint32(len(p.Payload)), buf: append([]byte(nil), p.Payload...)}
}

// add appends the new bytes of segment p. It returns false if p starts beyond the bytes seen
// so far: such a segment is dropped until the missing ones are retransmitted, because the
// message must be read in order before any of it completes at the server.
func (h *hostPeek) add(p *packet.Packet) bool {
	switch d := int32(p.Seq - h.next); {
	case d > 0:
		return false
	case d < 0: // retransmission, possibly carrying new bytes after the known ones
		skip := int(-d)
		if skip >= len(p.Payload) {
			return true
		}
		h.buf = append(h.buf, p.Payload[skip:]...)
		h.next += uint32(len(p.Payload) - skip)
	default:
		h.buf = append(h.buf, p.Payload...)
		h.next += uint32(len(p.Payload))
	}
	return true
}

// inspect feeds an outbound segment of cn to its hostPeek. It returns false when the
// segment must not be forwarded: out of order while peeking, or the flow was just blocked
// (then the device has been sent a reset).
func (f *Filter) inspect(cn *conn, c *policy.Compiled, d *device, p *packet.Packet, pkt []byte, dst netip.Addr, now time.Time) bool {
	h := cn.peek
	h.mu.Lock()
	if h.done {
		h.mu.Unlock()
		return true
	}
	if !h.add(p) {
		h.mu.Unlock()
		return false
	}
	host, _, r := peek.Host(h.buf)
	if r == peek.NeedMore {
		h.mu.Unlock()
		return true
	}
	h.done, h.buf = true, nil
	h.mu.Unlock()
	if r != peek.Found || host == "" {
		// Not TLS or HTTP, or no name: the name the device resolved decides (categories on
		// the destination, design 2026-12-15, and read-only, ADR-0057: such a flow is never
		// inspected); without one, a web flow to a public address is unknown.
		cn.mu.Lock()
		name, port, first := cn.flow.Domain, cn.flow.DstPort, cn.decision
		cn.mu.Unlock()
		dec, block := policy.Decision{}, false
		if namedWebFlow(packet.ProtoTCP, port) {
			dec, block = f.namelessCategory(c, d, name, dst, first)
		}
		if !block {
			_, ro := f.e.readOnlyHost(c, name)
			if !ro && (!namedWebFlow(packet.ProtoTCP, port) || !f.namelessReadOnly(c, name, dst, first)) {
				return true
			}
			dec, block = readOnlyUninspected(c)
		}
		cn.mu.Lock()
		cn.decision = dec
		cn.mu.Unlock()
		if !block {
			return true
		}
		cn.blocked.Store(true)
		f.e.flows.add(cn.record(now))
		f.reject(p, pkt)
		return false
	}
	cn.mu.Lock()
	resolved := cn.flow.Domain // the name the device resolved, before the wire name replaces it
	cn.flow.Domain = host
	flow, first := cn.flow, cn.decision
	cn.mu.Unlock()
	dec, block := f.hostDecisionFor(c, d, flow, dst)
	// A wire name that is an address or has no dot names no site: the name the device resolved
	// decides, and without one a flow to a public address is unknown (design 2026-12-15).
	if !block && notAName(host) {
		dec, block = f.namelessCategory(c, d, resolved, dst, first)
		if !block && f.namelessReadOnly(c, resolved, dst, first) {
			dec, block = readOnlyUninspected(c)
		}
	}
	// A wire name that is not inspected (a bypassed name, an IP literal) must not carry a flow
	// to a read-only name the device resolved past read-only (ADR-0057).
	if !block && resolved != "" && resolved != host && !f.readOnlyIntercepted(c, flow) {
		if _, ro := f.e.readOnlyHost(c, resolved); ro {
			dec, block = readOnlyUninspected(c)
		}
	}
	if !block {
		if dec.Log { // fail-open read-only host (ADR-0057): the flow record says so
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

// hostDecision re-applies policy to flow, whose Domain is now the hostname seen on the wire.
// Only blocks matter: an "ask" or "allow" here leaves the flow as it was decided, except a
// logged allow (a fail-open read-only host), which replaces the flow's decision for its record.
func (f *Filter) hostDecision(c *policy.Compiled, flow policy.Flow, dst netip.Addr) (policy.Decision, bool) {
	return f.hostDecisionFor(c, nil, flow, dst)
}

// hostDecisionFor is hostDecision for a flow of device dev (nil: unknown), whose private app
// names are never unknown.
func (f *Filter) hostDecisionFor(c *policy.Compiled, dev *device, flow policy.Flow, dst netip.Addr) (policy.Decision, bool) {
	if d, builtin := f.e.guard.check(dst, flow); builtin && d.Action != policy.ActionAllow {
		return d, true
	}
	if blocked, list := c.EvaluateDNS(flow.Domain); blocked {
		rule := list
		if !strings.HasPrefix(list, "saas:") {
			rule = "dns:" + list
		}
		return policy.Decision{Action: policy.ActionBlock, RuleID: rule, Layer: LayerWeb, Log: true}, true
	}
	if d, block := f.e.safeSearchDecision(c, flow.Domain, dst); block {
		return d, true
	}
	if cat, ok := f.e.categoryFor(c, dev, flow.Domain, false); ok {
		return catBlock(cat), true
	}
	var failOpen policy.Decision
	if _, ro := f.e.readOnlyHost(c, flow.Domain); ro && !f.readOnlyIntercepted(c, flow) {
		d, block := readOnlyUninspected(c)
		if block {
			return d, true
		}
		failOpen = d
	}
	if flow.DstIP == "" && dst.IsValid() {
		flow.DstIP = dst.Unmap().String()
	}
	f.e.fillGeo(&flow)
	d := c.Evaluate(flow, true)
	if d.StepUp() {
		d.Action = policy.ActionBlock // ADR-0048: sign-in too old
	}
	if d.Action == policy.ActionBlock {
		rule := d.Layer
		if d.RuleID != "" {
			rule += ":" + d.RuleID
		}
		return policy.Decision{Action: policy.ActionBlock, RuleID: rule, Layer: LayerWeb, Log: true}, true
	}
	return failOpen, false
}

// readOnlyUninspected is the decision for a flow to a read-only host that the Edge will not
// inspect (ADR-0057): a block, or with FailOpen a logged allow (block false).
func readOnlyUninspected(c *policy.Compiled) (policy.Decision, bool) {
	d := policy.Decision{Action: policy.ActionBlock, RuleID: ruleReadOnlyUninspected, Layer: LayerWeb, Log: true}
	if c.FailOpenUninspected() {
		d.Action = policy.ActionAllow
		return d, false
	}
	return d, true
}

// readOnlyIntercepted reports whether a flow to a read-only host goes through the inspected
// path (ADR-0057): this Edge runs an inspection listener, the flow's source is redirected to
// it, and the flow is TLS on 443 to an inspected host or plain HTTP on 80 (read-only counts as
// a web rule, so port 80 is redirected). Anything else, a flow without a valid source
// included, is uninspected.
func (f *Filter) readOnlyIntercepted(c *policy.Compiled, flow policy.Flow) bool {
	if flow.Protocol != "tcp" || f.e.insp == nil {
		return false
	}
	src, err := netip.ParseAddr(flow.SrcIP)
	if err != nil || !f.e.redir.redirected(src) {
		return false
	}
	return (flow.DstPort == 443 && c.Inspects(flow.Domain)) || flow.DstPort == 80
}
