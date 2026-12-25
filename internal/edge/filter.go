package edge

import (
	"errors"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/yuky2020/opensase/internal/siteexit"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/policy"
)

const (
	pumpOffset   = 16    // headroom for the Linux TUN virtio header
	maxPacket    = 65535 // largest IP packet
	injectQueue  = 2048
	maxConns     = 1 << 18
	blockedHold  = 10 * time.Second
	closedHold   = 10 * time.Second
	tcpIdle      = 5 * time.Minute
	tcpSynIdle   = 30 * time.Second
	udpIdle      = 60 * time.Second
	localUDPIdle = 15 * time.Second
	icmpIdle     = 30 * time.Second
)

// Filter wraps the WireGuard TUN and enforces each device's Policy Snapshot in edge mode.
//
// Direction naming follows the device: Write carries packets decrypted from WireGuard peers
// toward the kernel ("outbound", device -> internet); Read carries packets from the kernel
// toward peers ("inbound", internet -> device). New flows are only accepted outbound;
// inbound packets must belong to an existing flow (stateful). Blocked flows are dropped and
// answered with a TCP RST or ICMP unreachable injected back into the tunnel.
type Filter struct {
	tun.Device
	e  *Edge
	ct *conntrack

	inject chan []byte
	pumpCh chan *readBatch
	ack    chan struct{}
	closed chan struct{}
	once   sync.Once
}

type readBatch struct {
	bufs  [][]byte
	sizes []int
	n     int
	err   error
}

func newFilter(inner tun.Device, e *Edge) *Filter {
	f := &Filter{
		Device: inner,
		e:      e,
		ct:     e.ct,
		inject: make(chan []byte, injectQueue),
		pumpCh: make(chan *readBatch),
		ack:    make(chan struct{}),
		closed: make(chan struct{}),
	}
	go f.pump()
	e.sites.setPeers(f.toPeer)
	return f
}

// toPeer queues a packet for the WireGuard peer that owns its destination address, without a
// policy check. pkt must not change afterwards. A full queue drops it and returns false.
func (f *Filter) toPeer(pkt []byte) bool {
	select {
	case f.inject <- pkt:
		return true
	default:
		return false
	}
}

// pump reads the kernel TUN so that Read can also deliver injected packets promptly.
func (f *Filter) pump() {
	bs := f.BatchSize()
	b := &readBatch{bufs: make([][]byte, bs), sizes: make([]int, bs)}
	for i := range b.bufs {
		b.bufs[i] = make([]byte, pumpOffset+maxPacket)
	}
	for {
		b.n, b.err = f.Device.Read(b.bufs, b.sizes, pumpOffset)
		select {
		case f.pumpCh <- b:
		case <-f.closed:
			return
		}
		select {
		case <-f.ack:
		case <-f.closed:
			return
		}
		if errors.Is(b.err, os.ErrClosed) {
			return
		}
	}
}

// Read implements tun.Device.
func (f *Filter) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		select {
		case pkt := <-f.inject:
			n := 0
			for {
				sizes[n] = copy(bufs[n][offset:], pkt)
				n++
				if n == len(bufs) {
					return n, nil
				}
				select {
				case pkt = <-f.inject:
				default:
					return n, nil
				}
			}
		case b := <-f.pumpCh:
			n := 0
			for i := 0; i < b.n && n < len(bufs); i++ {
				pkt := b.bufs[i][pumpOffset : pumpOffset+b.sizes[i]]
				if f.inbound(pkt) {
					sizes[n] = copy(bufs[n][offset:], pkt)
					n++
				}
			}
			err := b.err
			select {
			case f.ack <- struct{}{}:
			case <-f.closed: // the pump is gone; nobody takes the ack
				return 0, os.ErrClosed
			}
			if n > 0 || err != nil {
				return n, err
			}
		case <-f.closed:
			return 0, os.ErrClosed
		}
	}
}

// Write implements tun.Device. It is called concurrently by WireGuard receive routines.
func (f *Filter) Write(bufs [][]byte, offset int) (int, error) {
	out := make([][]byte, 0, len(bufs))
	for _, b := range bufs {
		if f.outbound(b[offset:]) {
			out = append(out, b)
		}
	}
	if len(out) > 0 {
		if _, err := f.Device.Write(out, offset); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}

// Close implements tun.Device.
func (f *Filter) Close() error {
	f.once.Do(func() { close(f.closed) })
	return f.Device.Close()
}

func protoName(p uint8) string {
	switch p {
	case packet.ProtoTCP:
		return "tcp"
	case packet.ProtoUDP:
		return "udp"
	case packet.ProtoICMP:
		return "icmp"
	case packet.ProtoICMPv6:
		return "icmpv6"
	}
	return ""
}

func isICMP(proto string) bool {
	return proto == "icmp" || proto == "icmpv6"
}

func isEchoRequest(p *packet.Packet) bool {
	return (p.Protocol == packet.ProtoICMP && p.ICMPType == 8) || (p.Protocol == packet.ProtoICMPv6 && p.ICMPType == 128)
}

func isICMPError(p *packet.Packet) bool {
	switch p.Protocol {
	case packet.ProtoICMP:
		return p.ICMPType == 3 || p.ICMPType == 11 || p.ICMPType == 12
	case packet.ProtoICMPv6:
		return p.ICMPType >= 1 && p.ICMPType <= 4
	}
	return false
}

// outbound decides a packet from a device. It returns true to forward it.
func (f *Filter) outbound(pkt []byte) bool {
	var p packet.Packet
	if packet.Parse(pkt, &p) != nil {
		return false
	}
	// WireGuard's cryptokey routing guarantees the source address belongs to the peer.
	d := f.e.reg.byTunnelIP(p.Src)
	if d == nil {
		return false
	}
	c := d.compiled.Load()
	if c == nil {
		return false
	}
	dst := p.Dst.Unmap()
	if p.FragmentOffset > 0 {
		return false // non-first fragments carry no ports; the client MTU avoids fragmentation
	}
	local := dst == EdgeIPv4 || dst == EdgeIPv6
	_, synthetic := synthV4(dst) // ZTNA address, IPv4 or its IPv6 form (issue #92)
	key := p.FlowKey()
	now := time.Now()
	if siteexit.Is(&p) && (TunnelPrefix4.Contains(dst) || TunnelPrefix6.Contains(dst)) {
		// Replies of a site exit (ADR-0060). From any other device this would be a way to use
		// the exit without the checks below.
		f.e.sites.fromDevice(d, pkt, now)
		return false
	}
	if !local && !synthetic {
		if TunnelPrefix4.Contains(dst) || TunnelPrefix6.Contains(dst) {
			return f.meshOutbound(&p, pkt, d, key, dst, now, false) // device to device (ADR-0034)
		}
		if target := f.e.reg.byTunnelIP(dst); target != nil && target.id != d.id && target.tenantID == d.tenantID && f.inRoute(target, dst) {
			return f.meshOutbound(&p, pkt, d, key, dst, now, true) // hosts in a routed site (ADR-0053)
		}
	}
	if cn := f.ct.get(key); cn != nil && cn.deviceID == d.id {
		if !f.e.recheck(cn, d, c, dst, now) {
			f.reject(&p, pkt)
			return false
		}
		if cn.real.IsValid() {
			dst = cn.real // steered flow (ADR-0060): decided on its real address
		}
		// Web control (ADR-0017): the first bytes of an allowed TCP flow name its host.
		if cn.peek != nil && len(p.Payload) > 0 && !f.inspect(cn, c, d, &p, pkt, dst, now) {
			return false
		}
		if cn.quic != nil && !f.inspectQUIC(cn, c, d, &p, pkt, dst, now) {
			return false
		}
		cn.touch(now, len(pkt), true, &p)
		if cn.site != "" {
			f.e.sites.send(d, cn.site, pkt, now) // never the kernel: the flow must not change exit
			return false
		}
		return true
	}
	proto := protoName(p.Protocol)
	switch {
	case proto == "":
		return false
	case p.Protocol == packet.ProtoTCP && (!p.SYN() || p.ACK()):
		return false // mid-stream segment without state
	case isICMP(proto) && !isEchoRequest(&p):
		return false
	}
	var steeredName string
	var orig netip.Addr
	if synthetic {
		var ok bool
		if steeredName, orig, ok = f.e.steeredAddr(d, c, dst, now); ok {
			dst, synthetic = orig, false // from here on, a normal flow to the real address
		}
	}
	steered := orig.IsValid()
	if synthetic {
		return f.ztnaOutbound(&p, pkt, d, c, key, dst, now)
	}
	if local {
		// The Edge serves DNS and answers pings on its tunnel address, and relays the video of
		// a browser isolation session to the session's own device (ADR-0059).
		if !isICMP(proto) && p.DstPort != 53 && !f.isolationMedia(&p, dst) {
			f.reject(&p, pkt)
			return false
		}
		return f.ct.add(key, &conn{deviceID: d.id, proto: p.Protocol, local: true, start: now}, now, len(pkt), &p)
	}
	flow := policy.Flow{Protocol: proto, SrcIP: p.Src.Unmap().String(), DstIP: dst.String(), DstPort: p.DstPort, Domain: f.e.snoop.lookup(d.id, dst)}
	if steered {
		flow.Domain = steeredName
	}
	if isICMP(proto) {
		flow.DstPort = 0
	}
	// Built-in Edge rules (metadata, internal networks, DNS bypass) come before any policy.
	dec, builtin := f.e.guard.check(dst, flow)
	if builtin && !steered && dec.RuleID == RuleDNSBypass && flow.DstPort == dnsPort && (dst.Is4() || f.e.ipv6) && c.RedirectDNS() {
		// Forced DNS (issue #63): the kernel DNATs it to the Edge resolver (redirectDNS).
		dec = policy.Decision{Action: policy.ActionAllow, RuleID: RuleDNSRedirect, Layer: LayerEdge, Log: true}
	}
	if !builtin {
		f.e.fillGeo(&flow)
		dec = c.Evaluate(flow, true)
		if dec.StepUp() {
			// Step-up (ADR-0048): blocked until the owner signs in again; the device prompts.
			dec.Action = policy.ActionBlock
		}
	}
	if dec.Action == policy.ActionAsk {
		cached, ok := f.e.dec.lookup(d.id, flow, now)
		if !ok {
			// First packet of an undecided flow is dropped; the retransmission finds the verdict.
			f.e.dec.request(d.id, flow)
			return false
		}
		dec = cached
	}
	// Inspection (ADR-0018): web flows that would escape the inspection path are refused,
	// so the browser falls back to TCP (and to IPv4 when IPv6 is not redirected).
	if dec.Action == policy.ActionAllow && f.e.insp != nil {
		if rule := webBlockRule(c, p.Protocol, dst, p.DstPort, f.e.redir.redirected(p.Src)); rule != "" {
			dec = policy.Decision{Action: policy.ActionBlock, RuleID: rule, Layer: LayerWeb, Log: true}
		}
	}
	// Categories on the destination (design 2026-12-15): IP entries, and the resolved name of
	// flows that carry none on the wire.
	if dec.Action == policy.ActionAllow {
		if cd, block := f.firstPacketCategory(c, d, flow, p.Protocol, dst); block {
			dec = cd
		}
	}
	// Read-only browsing (ADR-0057): a flow to a read-only name (from DNS) that will not reach
	// the inspected path is blocked here, or allowed and logged with FailOpen. TCP 443 and 80
	// are checked again on their first bytes (Filter.inspect).
	if dec.Action == policy.ActionAllow {
		if act, _, ro := f.e.inspectedHost(c, flow.Domain); ro && !f.readOnlyIntercepted(c, flow) {
			dec, _ = uninspected(c, act)
		}
	}
	// Forwarding control (ADR-0060): the exit of an allowed flow. A steered flow gets it from
	// the broker.
	forwardRule, site := "", ""
	if dec.Action == policy.ActionAllow {
		switch {
		case steered && isICMP(proto):
			dec = policy.Decision{Action: policy.ActionBlock, RuleID: ruleForwardICMP, Layer: LayerEdge, Log: true}
		case steered && p.Protocol == packet.ProtoUDP && !f.e.ztnaUDPEnabled():
			dec = policy.Decision{Action: policy.ActionBlock, RuleID: ruleForwardUDP, Layer: LayerEdge, Log: true}
		case !steered:
			x := f.unsteeredExit(c, d, flow, dst, now)
			if forwardRule, site = x.rule, x.site; x.block {
				dec = unavailable(x.rule)
			}
		}
	}
	cn := &conn{deviceID: d.id, proto: p.Protocol, flow: flow, decision: dec, start: now, real: orig, forwardRule: forwardRule, site: site}
	cn.pol.Store(c)
	if forwardRule != "" && dec.Action == policy.ActionAllow {
		if cn.egress = egressEdge; site != "" {
			cn.egress = egressSite + site
		}
	}
	if dec.Action != policy.ActionAllow {
		cn.blocked.Store(true)
		if f.ct.add(key, cn, now, len(pkt), &p) {
			f.e.flows.add(cn.record(now))
		}
		f.reject(&p, pkt)
		return false
	}
	if p.Protocol == packet.ProtoTCP {
		cn.peek = newHostPeek(&p)
	}
	if p.Protocol == packet.ProtoUDP && p.DstPort == 443 {
		cn.quic = &quicPeek{} // the QUIC server name (design 2026-12-15)
	}
	if !f.ct.add(key, cn, now, len(pkt), &p) {
		return false
	}
	if cn.quic != nil {
		if cur := f.ct.get(key); cur == cn && !f.inspectQUIC(cn, c, d, &p, pkt, dst, now) {
			return false
		}
	}
	if site != "" {
		f.e.sites.send(d, site, pkt, now)
		return false
	}
	return true
}

// ztnaOutbound decides the first packet of a flow to a synthetic PrivateApp address
// (ADR-0013, ADR-0049). It is the only exemption from the built-in deny of 100.64.0.0/10:
// TCP (and UDP when the UDP TPROXY listener is enabled and the app declares UDP ports) to an
// address that maps to a name entitled in this device's snapshot is handed to the kernel,
// where REDIRECT / TPROXY sends it to the broker listener, which re-checks the name, port
// and tenant and records the flow. Everything else is rejected here.
func (f *Filter) ztnaOutbound(p *packet.Packet, pkt []byte, d *device, c *policy.Compiled, key packet.FlowKey, dst netip.Addr, now time.Time) bool {
	flow := policy.Flow{Protocol: protoName(p.Protocol), SrcIP: p.Src.Unmap().String(), DstIP: dst.String(), DstPort: p.DstPort}
	if isICMP(flow.Protocol) {
		flow.DstPort = 0
	}
	rule := "ztna:tcp-only"
	switch p.Protocol {
	case packet.ProtoTCP:
		rule = "ztna:unknown-address"
		if name, ok := f.e.ztnaName(d, dst, now); ok {
			// Reported by the broker, with the real byte counts of the brokered stream.
			return f.ct.add(key, ztnaConn(d, c, p, now), now, len(pkt), p)
		} else if name != "" {
			flow.Domain = name
		}
	case packet.ProtoUDP:
		if f.e.ztnaUDPEnabled() {
			name, entitled, hasUDP := f.e.ztnaNameUDP(d, dst, p.DstPort, now)
			if name != "" {
				flow.Domain = name
			}
			if hasUDP {
				// Reported by the UDP broker, with payload byte counts of the brokered flow.
				return f.ct.add(key, ztnaConn(d, c, p, now), now, len(pkt), p)
			}
			if !entitled {
				rule = "ztna:unknown-address"
			}
		}
	}
	cn := &conn{deviceID: d.id, proto: p.Protocol, flow: flow, start: now,
		decision: policy.Decision{Action: policy.ActionBlock, RuleID: rule, Layer: LayerZTNA, Log: true}}
	cn.blocked.Store(true)
	if f.ct.add(key, cn, now, len(pkt), p) {
		f.e.flows.add(cn.record(now))
	}
	f.reject(p, pkt)
	return false
}

// ztnaConn is an open flow to a private app, which the broker reports.
func ztnaConn(d *device, c *policy.Compiled, p *packet.Packet, now time.Time) *conn {
	cn := &conn{deviceID: d.id, proto: p.Protocol, local: true, ztna: true, start: now}
	cn.pol.Store(c)
	return cn
}

// inbound decides a packet toward a device. It returns true to forward it.
func (f *Filter) inbound(pkt []byte) bool {
	var p packet.Packet
	if packet.Parse(pkt, &p) != nil {
		return false
	}
	d := f.e.reg.byTunnelIP(p.Dst)
	if d == nil {
		return false
	}
	if isICMPError(&p) {
		return true // PMTU and unreachable signals for known devices
	}
	cn := f.ct.get(p.FlowKey().Reverse())
	if cn == nil {
		// A mesh packet from another device comes back from the kernel in the direction of
		// the tracked flow (ADR-0034).
		if m := f.ct.get(p.FlowKey()); m != nil && m.mesh && !m.blocked.Load() {
			return true
		}
		return false
	}
	now := time.Now()
	if cn.mesh || cn.deviceID != d.id {
		if cn.blocked.Load() { // rechecked where the packet entered the Edge
			return false
		}
	} else {
		remote := p.Src.Unmap()
		if cn.real.IsValid() {
			remote = cn.real
		}
		if !f.e.recheck(cn, d, d.compiled.Load(), remote, now) {
			return false
		}
	}
	cn.touch(now, len(pkt), false, &p)
	return true
}

// inRoute reports whether dst falls inside one of target's routed subnets (not its tunnel
// address), using the registry's copy-on-write route index without taking reg.mu.
func (f *Filter) inRoute(target *device, dst netip.Addr) bool {
	return inRoute(f.e.reg, target, dst)
}

func inRoute(reg *registry, target *device, dst netip.Addr) bool {
	if reList := reg.routes.Load(); reList != nil {
		for _, re := range *reList {
			if re.device == target && re.prefix.Contains(dst) {
				return true
			}
		}
	}
	return false
}

// isFirstMeshPacket reports whether p may open a new mesh flow and returns its protocol name.
func isFirstMeshPacket(p *packet.Packet) (string, bool) {
	proto := protoName(p.Protocol)
	if proto == "" || (p.Protocol == packet.ProtoTCP && (!p.SYN() || p.ACK())) || (isICMP(proto) && !isEchoRequest(p)) {
		return "", false
	}
	return proto, true
}

// evalMeshPolicy builds the flow descriptor and evaluates target's mesh or site grants
// (ADR-0034, ADR-0050, ADR-0053) for a new flow from src to dst.
func evalMeshPolicy(src, target *device, p *packet.Packet, proto string, dst netip.Addr, site bool) (policy.Flow, policy.Decision) {
	flow := policy.Flow{Protocol: proto, SrcIP: p.Src.Unmap().String(), DstIP: dst.String(), DstPort: p.DstPort}
	if isICMP(proto) {
		flow.DstPort = 0
	}
	dec := policy.Decision{Action: policy.ActionBlock, RuleID: RuleMeshDenied, Layer: LayerEdge, Log: true}
	if src == nil || target == nil || target.tenantID != src.tenantID || target.id == src.id {
		return flow, dec
	}
	sc := src.compiled.Load()
	tc := target.compiled.Load()
	if sc == nil || tc == nil {
		return flow, dec
	}
	var (
		rule string
		ok   bool
	)
	if site {
		rule, ok = tc.SiteAllows(sc.UserID(), src.id, proto, flow.DstPort)
	} else {
		rule, ok = tc.MeshAllows(sc.UserID(), src.id, proto, flow.DstPort)
	}
	if ok {
		dec = policy.Decision{Action: policy.ActionAllow, RuleID: rule, Layer: LayerEdge, Log: true}
	}
	return flow, dec
}

// meshOutbound decides a packet from device d to another device's tunnel address
// (ADR-0034) or a host in another device's routed subnets (site == true, ADR-0053): replies
// of tracked mesh flows pass; a new flow passes if both devices are in one tenant, the
// target has a session here or on an up backbone Edge (ADR-0050), its snapshot grants the
// source, and the source's own snapshot allows the flow. The Edge that serves the source
// checks that last part; the target's Edge relies on it.
func (f *Filter) meshOutbound(p *packet.Packet, pkt []byte, d *device, key packet.FlowKey, dst netip.Addr, now time.Time, site bool) bool {
	if cn := f.ct.get(key.Reverse()); cn != nil && cn.mesh {
		if !f.e.recheckMesh(cn, f.e.reg.byTunnelIP(dst), d, now) {
			return false
		}
		cn.touch(now, len(pkt), false, p)
		return true
	}
	if cn := f.ct.get(key); cn != nil && cn.mesh && cn.deviceID == d.id {
		if !f.e.recheckMesh(cn, d, f.e.reg.byTunnelIP(dst), now) {
			return false
		}
		cn.touch(now, len(pkt), true, p)
		return true
	}
	proto, ok := isFirstMeshPacket(p)
	if !ok {
		return false
	}
	var target *device
	if t := f.e.reg.byTunnelIP(dst); t != nil && t.tenantID == d.tenantID && t.id != d.id {
		f.e.reg.mu.Lock()
		live := t.liveLocked()
		f.e.reg.mu.Unlock()
		if !live && f.e.bb != nil {
			live = f.e.bb.peerUpForDevice(t.id, t.tenantID)
		}
		if live {
			target = t
		}
	}
	flow, dec := evalMeshPolicy(d, target, p, proto, dst, site)
	if dec.Action == policy.ActionAllow {
		flow.Domain = f.e.snoop.lookup(d.id, dst)
		own, ok := f.sourceDecision(d, flow, now)
		if !ok {
			return false // undecided: the retransmission finds the verdict
		}
		if own.Action != policy.ActionAllow {
			dec = own
		}
	}
	cn := &conn{deviceID: d.id, proto: p.Protocol, flow: flow, decision: dec, start: now, mesh: true}
	if target != nil {
		cn.pol.Store(target.compiled.Load())
	}
	if dec.Action != policy.ActionAllow {
		cn.blocked.Store(true)
		if f.ct.add(key, cn, now, len(pkt), p) {
			f.e.flows.add(cn.record(now))
		}
		f.reject(p, pkt)
		return false
	}
	cn.srcPol.Store(d.compiled.Load())
	return f.ct.add(key, cn, now, len(pkt), p)
}

// sourceDecision evaluates the snapshot of the device that opens a mesh flow, as for any other
// flow of that device: the client does the same, but the Edge must not depend on it. The
// decision is allow or block; ok is false while the Control Plane is being asked.
func (f *Filter) sourceDecision(d *device, flow policy.Flow, now time.Time) (dec policy.Decision, ok bool) {
	c := d.compiled.Load()
	if c == nil {
		return policy.Decision{Action: policy.ActionBlock, RuleID: RuleMeshDenied, Layer: LayerEdge, Log: true}, true
	}
	f.e.fillGeo(&flow)
	dec = c.Evaluate(flow, true)
	if dec.StepUp() {
		dec.Action = policy.ActionBlock // until the owner signs in again (ADR-0048)
	}
	if dec.Action != policy.ActionAsk {
		return dec, true
	}
	if dec, ok = f.e.dec.lookup(d.id, flow, now); !ok {
		f.e.dec.request(d.id, flow)
	}
	return dec, ok
}

// reject sends a TCP RST or ICMP unreachable for pkt back into the tunnel.
func (f *Filter) reject(p *packet.Packet, pkt []byte) {
	out := make([]byte, packet.MaxICMPUnreachableLen)
	var n int
	var err error
	if p.Protocol == packet.ProtoTCP {
		n, err = packet.BuildTCPReset(p, pkt, out)
	} else {
		n, err = packet.BuildICMPUnreachable(pkt, out)
	}
	if err != nil || n == 0 {
		return
	}
	select {
	case f.inject <- out[:n]:
	default: // queue full: drop silently
	}
}

// conn is one tracked flow.
type conn struct {
	deviceID string
	proto    uint8
	start    time.Time
	local    bool      // to the Edge itself (DNS, ping, ZTNA broker): not reported by conntrack
	ztna     bool      // ZTNA brokered flow: keep standard udpIdle instead of localUDPIdle
	mesh     bool      // device to device (ADR-0034)
	peek     *hostPeek // allowed TCP flows until their host is known (ADR-0017); nil otherwise
	quic     *quicPeek // allowed UDP 443 flows until their QUIC server name is known; nil otherwise

	real netip.Addr // real destination of a steered flow (ADR-0060); invalid otherwise
	site string     // ID of the site the packets leave from (ADR-0060); "" for the kernel's route

	mu          sync.Mutex // guards the fields below, which web control and the broker may update
	flow        policy.Flow
	decision    policy.Decision
	egress      string // FlowRecord.Egress (ADR-0060)
	forwardRule string // FlowRecord.ForwardRule

	blocked atomic.Bool
	// pol is the snapshot that last allowed the flow: that of its device, or for a mesh flow
	// that of the target. nil for flows to the Edge itself, which stay open (see recheck).
	pol atomic.Pointer[policy.Compiled]
	// srcPol is, for a mesh flow, the snapshot of its source that last allowed it. nil on an
	// Edge that does not serve the source and so does not check it.
	srcPol atomic.Pointer[policy.Compiled]

	lastSeen atomic.Int64 // unix nanoseconds
	bytesOut atomic.Uint64
	bytesIn  atomic.Uint64
	state    atomic.Uint32 // tcp flag bits below
}

const (
	stEstablished = 1 << iota
	stFinOut
	stFinIn
	stRST
)

func (c *conn) touch(now time.Time, n int, out bool, p *packet.Packet) {
	c.lastSeen.Store(now.UnixNano())
	if out {
		c.bytesOut.Add(uint64(n))
	} else {
		c.bytesIn.Add(uint64(n))
	}
	if p.Protocol != packet.ProtoTCP {
		return
	}
	var bits uint32
	switch {
	case p.RST():
		bits = stRST
	case p.FIN() && out:
		bits = stFinOut
	case p.FIN():
		bits = stFinIn
	case !out && p.SYN() && p.ACK():
		bits = stEstablished
	}
	if bits != 0 {
		for {
			old := c.state.Load()
			if c.state.CompareAndSwap(old, old|bits) {
				break
			}
		}
	}
}

func (c *conn) record(end time.Time) api.FlowRecord {
	c.mu.Lock()
	flow, dec, egress, forwardRule := c.flow, c.decision, c.egress, c.forwardRule
	c.mu.Unlock()
	return api.FlowRecord{
		Start:    c.start,
		End:      end,
		Flow:     flow,
		Decision: dec,
		BytesOut: c.bytesOut.Load(),
		BytesIn:  c.bytesIn.Load(),
		Where:    "edge",
		DeviceID: c.deviceID,
		Egress:   egress, ForwardRule: forwardRule,
	}
}

// expired reports whether c has been idle past its timeout.
func (c *conn) expired(now time.Time) bool {
	idle := now.Sub(time.Unix(0, c.lastSeen.Load()))
	if c.blocked.Load() {
		return idle > blockedHold
	}
	switch c.proto {
	case packet.ProtoTCP:
		st := c.state.Load()
		switch {
		case st&stRST != 0, st&stFinOut != 0 && st&stFinIn != 0:
			return idle > closedHold
		case st&stEstablished == 0:
			return idle > tcpSynIdle
		}
		return idle > tcpIdle
	case packet.ProtoUDP:
		if c.local && !c.ztna {
			return idle > localUDPIdle
		}
		return idle > udpIdle
	}
	return idle > icmpIdle
}

// conntrack is the flow table.
type conntrack struct {
	mu sync.RWMutex
	m  map[packet.FlowKey]*conn
}

func newConntrack() *conntrack { return &conntrack{m: map[packet.FlowKey]*conn{}} }

func (t *conntrack) get(k packet.FlowKey) *conn {
	t.mu.RLock()
	c := t.m[k]
	t.mu.RUnlock()
	return c
}

// add inserts c unless the table is full or another goroutine won the race; it returns
// false when c was not inserted (the caller then drops the packet, except blocked entries
// which are only for de-duplicating reports).
func (t *conntrack) add(k packet.FlowKey, c *conn, now time.Time, n int, p *packet.Packet) bool {
	t.mu.Lock()
	if old, ok := t.m[k]; ok {
		t.mu.Unlock()
		if old.blocked.Load() || old.deviceID != c.deviceID {
			return false
		}
		old.touch(now, n, true, p)
		return true
	}
	if len(t.m) >= maxConns {
		t.mu.Unlock()
		return false
	}
	c.touch(now, n, true, p)
	t.m[k] = c
	t.mu.Unlock()
	return true
}

// sweep removes expired flows and flows of devices that no longer own their address, and
// returns the records of reportable flows that ended.
func (t *conntrack) sweep(now time.Time, owner func(packet.FlowKey) string) []api.FlowRecord {
	var out []api.FlowRecord
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, c := range t.m {
		gone := owner(k) != c.deviceID
		if !gone && !c.expired(now) {
			continue
		}
		delete(t.m, k)
		if !c.local && !c.blocked.Load() {
			out = append(out, c.record(time.Unix(0, c.lastSeen.Load())))
		}
	}
	return out
}

// isolationMedia reports whether p is a datagram from the device of an open isolation session
// to that session's relay port on the Edge IPv4 tunnel address (ADR-0059).
func (f *Filter) isolationMedia(p *packet.Packet, dst netip.Addr) bool {
	return p.Protocol == packet.ProtoUDP && dst == EdgeIPv4 && f.e.iso != nil && f.e.iso.relay.permits(p.DstPort, p.Src)
}
