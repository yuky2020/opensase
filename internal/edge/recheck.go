package edge

import (
	"net/netip"
	"time"

	"github.com/yuky2020/opensase/pkg/policy"
)

// recheck applies a new Policy Snapshot to a flow that is already open, on its next packet in
// either direction, as the client does. c is the snapshot of the flow's device d. It returns
// false when the flow is, or was just, cut; the caller then rejects the packet.
//
// Only the firewall rules and the entitlement to a private app count. A rule that asks the
// Control Plane leaves the verdict as it was, and so do web rules, which apply to new
// connections.
func (e *Edge) recheck(cn *conn, d *device, c *policy.Compiled, dst netip.Addr, now time.Time) bool {
	old := cn.pol.Load()
	if old == c || old == nil || c == nil || !cn.pol.CompareAndSwap(old, c) {
		return !cn.blocked.Load()
	}
	if cn.ztna {
		// The name of the address may be forgotten by now; without any app it does not matter.
		if name, entitled := e.ztnaName(d, dst, now); !entitled && (name != "" || !c.HasPrivateApps()) {
			cn.blocked.Store(true) // the broker records the flow when it ends
			return false
		}
		return true
	}
	cn.mu.Lock()
	flow, first := cn.flow, cn.decision
	cn.mu.Unlock()
	if first.Layer == LayerEdge { // a built-in rule allowed it, not the snapshot
		return true
	}
	return e.reevaluate(cn, c, flow, now)
}

// reevaluate cuts cn if the firewall rules of c block its flow.
func (e *Edge) reevaluate(cn *conn, c *policy.Compiled, flow policy.Flow, now time.Time) bool {
	e.fillGeo(&flow)
	dec := c.Evaluate(flow, true)
	if dec.StepUp() {
		dec.Action = policy.ActionBlock // the owner must sign in again (ADR-0048, ADR-0066)
	}
	if dec.Action != policy.ActionBlock {
		return true
	}
	e.cut(cn, dec, now)
	return false
}

// recheckMesh is recheck for a flow between devices, which the grants of its target and, on the
// Edge that serves it, the firewall rules of its source allow.
func (e *Edge) recheckMesh(cn *conn, src, target *device, now time.Time) bool {
	if src != nil && src.id == cn.deviceID {
		c, old := src.compiled.Load(), cn.srcPol.Load()
		if old != c && old != nil && c != nil && cn.srcPol.CompareAndSwap(old, c) {
			cn.mu.Lock()
			flow := cn.flow
			cn.mu.Unlock()
			if !e.reevaluate(cn, c, flow, now) {
				return false
			}
		}
	}
	if target == nil {
		return !cn.blocked.Load()
	}
	c, old := target.compiled.Load(), cn.pol.Load()
	if old == c || old == nil || c == nil || !cn.pol.CompareAndSwap(old, c) {
		return !cn.blocked.Load()
	}
	user := ""
	if src = e.reg.get(cn.deviceID); src != nil {
		if sc := src.compiled.Load(); sc != nil {
			user = sc.UserID()
		}
	}
	cn.mu.Lock()
	flow := cn.flow
	cn.mu.Unlock()
	if _, ok := c.MeshAllows(user, cn.deviceID, flow.Protocol, flow.DstPort); ok {
		return true
	}
	if _, ok := c.SiteAllows(user, cn.deviceID, flow.Protocol, flow.DstPort); ok {
		return true
	}
	e.cut(cn, policy.Decision{Action: policy.ActionBlock, RuleID: RuleMeshDenied, Layer: LayerEdge, Log: true}, now)
	return false
}

// cut blocks an open flow and records it with the decision that ended it.
func (e *Edge) cut(cn *conn, dec policy.Decision, now time.Time) {
	cn.mu.Lock()
	cn.decision = dec
	cn.mu.Unlock()
	if !cn.blocked.Swap(true) {
		e.flows.add(cn.record(now))
	}
}
