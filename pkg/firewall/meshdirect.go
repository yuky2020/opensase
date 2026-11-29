package firewall

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/policy"
)

const whereDeviceMesh = "device-mesh"

// Per-peer budget for denied direct-link flows. Each denied first packet costs a conntrack
// entry, a flow record and a reject; past the budget it is dropped silently.
const (
	directDenyRate     = 10   // denied flows per second per peer device
	directDenyBurst    = 20   // denied flows a peer may open at once
	directDenyMaxPeers = 1024 // bound on the number of tracked peer buckets
)

// directDenyLimiter holds one token bucket per peer device ID, bounded to
// directDenyMaxPeers entries. Safe for concurrent use.
type directDenyLimiter struct {
	mu      sync.Mutex
	buckets map[string]*denyBucket
	dropped atomic.Uint64 // denied packets dropped silently over budget
}

type denyBucket struct {
	tokens float64
	last   int64 // unix nanos
}

func (b *denyBucket) tokensAt(now int64) float64 {
	if now <= b.last {
		return b.tokens
	}
	return min(directDenyBurst, b.tokens+float64(now-b.last)/float64(time.Second)*directDenyRate)
}

// allow consumes one token from the bucket of device at now (unix nanos).
func (l *directDenyLimiter) allow(device string, now int64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[device]
	if !ok {
		if l.buckets == nil {
			l.buckets = make(map[string]*denyBucket)
		}
		if len(l.buckets) >= directDenyMaxPeers && !l.reclaimLocked(now) {
			return false // every tracked peer is mid-flood: fail closed (silent drop)
		}
		b = &denyBucket{tokens: directDenyBurst, last: now}
		l.buckets[device] = b
	} else if now > b.last {
		b.tokens = b.tokensAt(now)
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// reclaimLocked removes buckets that have refilled to the burst (indistinguishable from a
// new bucket) and reports whether any room was made.
func (l *directDenyLimiter) reclaimLocked(now int64) bool {
	freed := false
	for id, b := range l.buckets {
		if b.tokensAt(now) >= directDenyBurst {
			delete(l.buckets, id)
			freed = true
		}
	}
	return freed
}

// retain drops the buckets of peers not in keep.
func (l *directDenyLimiter) retain(keep map[string]struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for id := range l.buckets {
		if _, ok := keep[id]; !ok {
			delete(l.buckets, id)
		}
	}
}

// MeshPeerInfo is one direct-link peer as listed by GET /v1/mesh/peers.
type MeshPeerInfo struct {
	DeviceID   string
	UserID     string
	TunnelIPv4 netip.Addr
	TunnelIPv6 netip.Addr
}

// meshPeersState is an immutable snapshot of this device's tunnel addresses and active
// direct-link peers, stored atomically on FilteringTUN for lock-free hot-path reads.
type meshPeersState struct {
	localV4 netip.Addr
	localV6 netip.Addr
	byIP    map[netip.Addr]MeshPeerInfo
}

// SetMeshPeers replaces the active direct-link peers and this device's own tunnel addresses.
// Safe for concurrent use; the hot path reads it lock-free (atomic.Pointer to an immutable map
// keyed by unmapped tunnel address).
func (f *FilteringTUN) SetMeshPeers(localV4, localV6 netip.Addr, peers []MeshPeerInfo) {
	st := &meshPeersState{}
	if localV4.IsValid() && localV4.Zone() == "" {
		if v4 := localV4.Unmap(); v4.Is4() && !v4.IsUnspecified() {
			st.localV4 = v4
		}
	}
	if localV6.IsValid() && localV6.Zone() == "" {
		if v6 := localV6.Unmap(); v6.Is6() && !v6.IsUnspecified() {
			st.localV6 = v6
		}
	}
	if len(peers) > 0 {
		byIP := make(map[netip.Addr]MeshPeerInfo, len(peers)*2)
		for _, peer := range peers {
			info := MeshPeerInfo{
				DeviceID: peer.DeviceID,
				UserID:   peer.UserID,
			}
			if peer.TunnelIPv4.IsValid() && peer.TunnelIPv4.Zone() == "" {
				if v4 := peer.TunnelIPv4.Unmap(); v4.Is4() && !v4.IsUnspecified() && v4 != st.localV4 {
					info.TunnelIPv4 = v4
				}
			}
			if peer.TunnelIPv6.IsValid() && peer.TunnelIPv6.Zone() == "" {
				if v6 := peer.TunnelIPv6.Unmap(); v6.Is6() && !v6.IsUnspecified() && v6 != st.localV6 {
					info.TunnelIPv6 = v6
				}
			}
			if info.TunnelIPv4.IsValid() {
				byIP[info.TunnelIPv4] = info
			}
			if info.TunnelIPv6.IsValid() {
				byIP[info.TunnelIPv6] = info
			}
		}
		if len(byIP) > 0 {
			st.byIP = byIP
		}
	}
	f.meshPeers.Store(st)
	keep := make(map[string]struct{}, len(st.byIP))
	for _, peer := range st.byIP {
		keep[peer.DeviceID] = struct{}{}
	}
	f.directDeny.retain(keep)
	// Force lazy re-evaluation of active flows (matching SetNetwork), so any live
	// direct-link entry whose peer was removed or changed is blocked on its next packet.
	for {
		ps := f.policy.Load()
		if ps == nil {
			break
		}
		cp := *ps
		if f.policy.CompareAndSwap(ps, &cp) {
			break
		}
	}
}

// IsDirectPeer reports whether addr is the tunnel address of an active direct-link peer.
func (f *FilteringTUN) IsDirectPeer(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	mp := f.meshPeers.Load()
	if mp == nil || len(mp.byIP) == 0 {
		return false
	}
	_, ok := mp.byIP[addr.Unmap()]
	return ok
}

func (f *FilteringTUN) isDirectPeerForPacket(p *packet.Packet) bool {
	if p.Version == 6 && p.Dst.Is4In6() {
		return false
	}
	return f.IsDirectPeer(p.Dst)
}

// WriteDirect delivers one packet that DirectInbound passed to the OS tunnel (the inner
// device), the same way Write delivers Edge traffic. pkt is the IP packet; the method copies
// it into a buffer with the offset the inner device needs.
func (f *FilteringTUN) WriteDirect(pkt []byte) error {
	if len(pkt) == 0 {
		return nil
	}
	buf := make([]byte, injectHeadroom+len(pkt))
	copy(buf[injectHeadroom:], pkt)
	_, err := f.inner.Write([][]byte{buf}, injectHeadroom)
	return err
}

// DirectInbound filters one packet received from a direct link (decrypted by the mesh
// WireGuard device), before it is written to the OS. pass reports whether to deliver it.
// When the packet opens a new flow that policy denies, reject holds a TCP RST (for TCP) or
// ICMP/ICMPv6 destination-unreachable (administratively prohibited) to send back over the
// direct link; otherwise reject is nil.
func (f *FilteringTUN) DirectInbound(pkt []byte) (pass bool, reject []byte) {
	var p packet.Packet
	if err := packet.Parse(pkt, &p); err != nil {
		f.dropsParse.Add(1)
		return false, nil
	}
	if p.FragmentOffset > 0 {
		f.dropsFragment.Add(1)
		return false, nil
	}
	// Load policy before peer map: SetMeshPeers stores the peer map before bumping the
	// policy pointer, so observing the new policy guarantees observing the new peer map.
	ps := f.policy.Load()
	if ps == nil || !ps.c.MeshDirectLinks() {
		f.dropsInbound.Add(1)
		return false, nil
	}
	mp := f.meshPeers.Load()
	if mp == nil {
		f.dropsInbound.Add(1)
		return false, nil
	}
	src := p.Src.Unmap()
	dst := p.Dst.Unmap()
	var local netip.Addr
	switch p.Version {
	case 4:
		if !src.Is4() || !dst.Is4() {
			f.dropsInbound.Add(1)
			return false, nil
		}
		local = mp.localV4
	case 6:
		if !src.Is6() || !dst.Is6() {
			f.dropsInbound.Add(1)
			return false, nil
		}
		local = mp.localV6
	default:
		f.dropsInbound.Add(1)
		return false, nil
	}
	if !local.IsValid() || dst != local {
		f.dropsInbound.Add(1)
		return false, nil
	}
	peer, ok := mp.byIP[src]
	if !ok {
		f.dropsInbound.Add(1)
		return false, nil
	}

	var key packet.FlowKey
	isQuoted := false
	if q, ok := quotedFlowKey(&p); ok {
		key = q // ICMP error quoting a tracked flow with this peer
		isQuoted = true
	} else {
		key = p.FlowKey().Reverse()
	}

	if e := f.ct.get(key); e != nil {
		if (!e.meshDirect && e.mesh) || e.key.Dst != src {
			f.dropsInbound.Add(1)
			return false, nil
		}
		v := e.v.Load()
		if v.ps != ps {
			if !f.reevaluate(e, ps, f.refreshClock()) {
				f.dropsPending.Add(1)
				return false, nil
			}
			v = e.v.Load()
		}
		if v.dec.Action != policy.ActionAllow {
			f.dropsInbound.Add(1)
			return false, nil
		}
		f.touchIn(e, &p, len(pkt), f.clock.Load())
		if e.dns && len(f.cfg.DNSServers) > 0 && p.Protocol == packet.ProtoUDP && p.SrcPort == 53 {
			f.cfg.DNS.SnoopResponse(netip.AddrPortFrom(p.Src, p.SrcPort), netip.AddrPortFrom(p.Dst, p.DstPort), p.Payload)
		}
		return true, nil
	}

	if isQuoted {
		f.dropsInbound.Add(1)
		return false, nil
	}
	proto, dstPort, opens := meshDirectOpen(&p)
	if !opens {
		f.dropsInbound.Add(1)
		return false, nil
	}

	now := f.refreshClock()
	ruleID, allowed := ps.c.MeshAllows(peer.UserID, peer.DeviceID, proto, dstPort)
	fl := policy.Flow{
		UID:      -1,
		Network:  *f.network.Load(),
		Protocol: proto,
		SrcIP:    dst.String(),
		DstIP:    src.String(),
	}
	if p.Protocol == packet.ProtoTCP || p.Protocol == packet.ProtoUDP {
		fl.DstPort = p.SrcPort // outbound orientation
	}
	if ruleID == "" {
		ruleID = RuleMeshInbound
	}
	dec := policy.Decision{Action: policy.ActionAllow, RuleID: ruleID, Layer: policy.LayerTenant, Log: true}
	if !allowed {
		// A denied flow is tracked as a blocked entry, so it is recorded once and its later
		// packets are dropped without new records: a peer cannot flood the flow log.
		dec = policy.Decision{Action: policy.ActionBlock, RuleID: RuleMeshInbound, Layer: policy.LayerTenant, Log: true}
		// Only within the peer's budget: a peer spraying new denied flows (for example UDP
		// from many source ports) must not evict other flows from conntrack or flood the
		// flow log. Over budget the packet is dropped silently, with no entry or reject.
		if !f.directDeny.allow(peer.DeviceID, now) {
			f.directDeny.dropped.Add(1)
			f.dropsInbound.Add(1)
			return false, nil
		}
	}
	ne := &entry{
		key:         key,
		flow:        fl,
		start:       time.Unix(0, now),
		app:         f.stats.get(""),
		meshDirect:  true,
		meshDevice:  peer.DeviceID,
		meshUser:    peer.UserID,
		meshProto:   proto,
		meshDstPort: dstPort,
	}
	ne.lastSeen.Store(now)
	ne.v.Store(&verdict{dec: dec, ps: ps})
	e, evicted := f.ct.insert(ne, now)
	for _, x := range evicted {
		f.finish(x, now)
	}
	if e == ne {
		f.started(e, dec, now)
		if !allowed {
			f.dropsInbound.Add(1)
			return false, buildDirectReject(&p, pkt)
		}
		f.touchIn(e, &p, len(pkt), now)
		return true, nil
	}
	// Another goroutine inserted an entry for the same key concurrently.
	if (!e.meshDirect && e.mesh) || e.key.Dst != src {
		f.dropsInbound.Add(1)
		return false, nil
	}
	v := e.v.Load()
	if v.ps != ps {
		if !f.reevaluate(e, ps, now) {
			f.dropsPending.Add(1)
			return false, nil
		}
		v = e.v.Load()
	}
	if v.dec.Action != policy.ActionAllow {
		f.dropsInbound.Add(1)
		return false, nil
	}
	f.touchIn(e, &p, len(pkt), now)
	return true, nil
}

// meshDirectOpen reports whether p may open a new direct-link inbound flow and returns the
// policy protocol name and destination port to pass to Compiled.MeshAllows.
func meshDirectOpen(p *packet.Packet) (proto string, dstPort uint16, ok bool) {
	if p.TransportLen == 0 {
		return "", 0, false
	}
	switch {
	case p.Protocol == packet.ProtoTCP && p.SYN() && !p.ACK() && !p.RST() && !p.FIN():
		return "tcp", p.DstPort, true
	case p.Protocol == packet.ProtoUDP:
		return "udp", p.DstPort, true
	case p.Version == 4 && p.Protocol == packet.ProtoICMP && p.ICMPType == 8:
		return "icmp", 0, true
	case p.Version == 6 && p.Protocol == packet.ProtoICMPv6 && p.ICMPType == 128:
		return "icmpv6", 0, true
	default:
		return "", 0, false
	}
}

// reevaluateMeshDirect re-checks an established direct-link inbound flow against the current
// snapshot and active direct-link peer map.
func (f *FilteringTUN) reevaluateMeshDirect(e *entry, old *verdict, ps *policyState, now int64) bool {
	dec := old.dec
	if old.dec.Action == policy.ActionAllow {
		if ruleID, ok := f.meshDirectStillAllowed(e, ps); ok {
			if ruleID != "" {
				dec.RuleID = ruleID
			}
		} else {
			dec = policy.Decision{Action: policy.ActionBlock, RuleID: RuleMeshInbound, Layer: policy.LayerTenant, Log: true}
		}
	}
	if e.v.CompareAndSwap(old, &verdict{dec: dec, ps: ps}) &&
		old.dec.Action == policy.ActionAllow && dec.Action != policy.ActionAllow {
		e.app.blocked.Add(1)
		f.record(e, dec, now, true)
	}
	return true
}

func (f *FilteringTUN) meshDirectStillAllowed(e *entry, ps *policyState) (string, bool) {
	if ps == nil || !ps.c.MeshDirectLinks() {
		return "", false
	}
	mp := f.meshPeers.Load()
	if mp == nil {
		return "", false
	}
	local := e.key.Src.Unmap()
	remote := e.key.Dst.Unmap()
	switch {
	case local.Is4():
		if !mp.localV4.IsValid() || local != mp.localV4 || !remote.Is4() {
			return "", false
		}
	case local.Is6():
		if !mp.localV6.IsValid() || local != mp.localV6 || !remote.Is6() {
			return "", false
		}
	default:
		return "", false
	}
	peer, ok := mp.byIP[remote]
	if !ok || peer.DeviceID != e.meshDevice || peer.UserID != e.meshUser {
		return "", false
	}
	return ps.c.MeshAllows(e.meshUser, e.meshDevice, e.meshProto, e.meshDstPort)
}

func buildDirectReject(p *packet.Packet, pkt []byte) []byte {
	if p.Protocol == packet.ProtoTCP {
		if p.RST() {
			return nil
		}
		var buf [packet.MaxTCPResetLen]byte
		n, err := packet.BuildTCPReset(p, pkt, buf[:])
		if err != nil || n == 0 {
			return nil
		}
		return append([]byte(nil), buf[:n]...)
	}
	var buf [packet.MaxICMPUnreachableLen]byte
	n, err := packet.BuildICMPUnreachable(pkt, buf[:])
	if err != nil || n == 0 {
		return nil
	}
	return append([]byte(nil), buf[:n]...)
}
