package edge

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/tcpip"

	"github.com/yuky2020/opensase/internal/udpframe"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/netset"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/policy"
)

// Forwarding control (ADR-0060). A forwarding rule chooses where an allowed flow leaves the
// network; it never changes whether the flow is allowed.
//
//   - The resolver still resolves a forwarded name upstream, then answers with the name's
//     synthetic address and keeps the real one behind it (synthMap.setReal).
//   - The packet filter decides a flow to such an address on the real address and the name,
//     with every check of a normal flow, and only then lets the kernel hand it to the broker.
//   - The broker opens the exit: a Connector's /v1/forward stream or a direct connection. Web
//     flows of inspected devices go through the inspection proxy first, which uses the same exit.
//   - A site takes packets, so its rules apply to every flow, steered or not: the packet filter
//     sends the packets of a flow whose exit is a site to the site's connector (siteExits), and
//     the broker and the inspection proxy open their connections the same way.
//   - A flow that a connector rule matches but that did not come through a synthetic address
//     (hard-coded address, answer cached before the rule existed) cannot be carried to the
//     Connector: the rule's fallback applies.
const (
	ruleForwardUnavailable = "forward-unavailable:" // + forwarding rule ID
	ruleForwardICMP        = "forward-icmp"         // a connector carries only TCP and UDP
	ruleForwardUDP         = "forward-udp-off"      // the UDP broker is not running
	egressEdge             = "edge"
	egressConnector        = "connector:" // + connector ID
	egressSite             = "site:"      // + site ID
)

// errNoConnector reports that no connector of the group could take the stream.
var errNoConnector = errors.New("edge: no live connector for the forwarding rule")

// forwardUnavailableError is returned by dialOut when the target is down and the rule blocks.
type forwardUnavailableError struct{ rule string }

func (e *forwardUnavailableError) Error() string { return ruleForwardUnavailable + e.rule }

func unavailable(rule string) policy.Decision {
	return policy.Decision{Action: policy.ActionBlock, RuleID: ruleForwardUnavailable + rule, Layer: LayerEdge, Log: true}
}

// steerable reports whether the broker that carries steered flows is running.
func (e *Edge) steerable() bool { return e.cfg.ZTNAListen != "" && e.cfg.ZTNAListen != listenOff }

// steerAnswer rewrites the upstream answer for a forwarded name: the first address of the
// queried family is kept behind the name's synthetic address, which replaces the answer.
// HTTPS, SVCB and ANY answers, which can carry addresses, become empty.
func (rs *resolver) steerAnswer(resp *dns.Msg, tenant, name string, q dns.Question) (*dns.Msg, error) {
	switch q.Qtype {
	case dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeANY:
	default:
		return resp, nil
	}
	if resp.Rcode != dns.RcodeSuccess {
		return resp, nil
	}
	out := resp.Copy()
	out.Answer, out.Ns, out.Extra = nil, nil, nil
	out.AuthenticatedData = false
	var orig netip.Addr
	for _, rr := range resp.Answer {
		switch v := rr.(type) {
		case *dns.A:
			if q.Qtype == dns.TypeA {
				orig, _ = netip.AddrFromSlice(v.A.To4())
			}
		case *dns.AAAA:
			if q.Qtype == dns.TypeAAAA && rs.e.ipv6 {
				orig, _ = netip.AddrFromSlice(v.AAAA)
			}
		}
		if orig.IsValid() {
			break
		}
	}
	if !orig.IsValid() || (q.Qtype == dns.TypeAAAA && orig.Is4In6()) {
		return out, nil
	}
	ip, err := rs.e.synth.assignReal(tenant, name, orig, time.Now())
	if err != nil {
		return nil, err
	}
	hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: synthTTL}
	if q.Qtype == dns.TypeA {
		out.Answer = []dns.RR{&dns.A{Hdr: hdr, A: ip.AsSlice()}}
	} else {
		out.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: synth6(ip).AsSlice()}}
	}
	return out, nil
}

// steeredAddr returns the name and real address behind the synthetic address dst when it is a
// forwarded name for d. A private app that d may reach under the same name wins.
func (e *Edge) steeredAddr(d *device, c *policy.Compiled, dst netip.Addr, now time.Time) (name string, orig netip.Addr, ok bool) {
	v := d.ztna.Load()
	v4, synthetic := synthV4(dst)
	if v == nil || !synthetic {
		return "", netip.Addr{}, false
	}
	tenant, name, orig, ok := e.synth.lookupReal(v4, dst.Unmap().Is6(), now)
	if !ok || tenant != v.tenant || !c.ForwardsName(name) {
		return "", netip.Addr{}, false
	}
	if _, app := v.app(name); app {
		return "", netip.Addr{}, false
	}
	return name, orig, true
}

// webPath reports whether flow is handled by the inspection listener, which applies the
// forwarding rules itself (dialOut).
func (f *Filter) webPath(flow policy.Flow) bool {
	if flow.Protocol != "tcp" || (flow.DstPort != 80 && flow.DstPort != 443) || f.e.insp == nil {
		return false
	}
	src, err := netip.ParseAddr(flow.SrcIP)
	return err == nil && f.e.redir.redirected(src)
}

// flowExit is the exit of an allowed flow: the matching rule, if any, and the site it leaves
// from. Without a site it leaves from the Edge, or is blocked when block is set.
type flowExit struct {
	rule, site string
	block      bool
}

// unsteeredExit applies the forwarding rules to an allowed flow of d to dst that is not a
// synthetic address: it leaves from the site the matching rule names, or from the Edge. When
// the rule's exit cannot carry it (a Connector, a site that is not available, ping to a site)
// and the rule does not fall back to the Edge, it is blocked.
func (f *Filter) unsteeredExit(c *policy.Compiled, d *device, flow policy.Flow, dst netip.Addr, now time.Time) flowExit {
	fw, ok := c.Forward(flow)
	if !ok || f.webPath(flow) {
		return flowExit{}
	}
	x := flowExit{rule: fw.RuleID}
	switch fw.Via.Kind {
	case policy.ForwardingEdge:
		return x
	case policy.ForwardingSite:
		if !netset.IsPublic(dst) {
			return flowExit{} // forwarding is only for public destinations
		}
		if _, up := f.e.sites.route(d.tenantID, fw.Via.Site, now); up && !isICMP(flow.Protocol) {
			x.site = fw.Via.Site
			return x
		}
	}
	x.block = fw.Fallback != policy.ForwardingFallbackEdge
	return x
}

// wireExit re-applies the forwarding rules when the first bytes of cn named its host. A host
// whose rule wants another exit than the one the flow already took is blocked, unless that
// rule falls back to the Edge.
func (f *Filter) wireExit(c *policy.Compiled, cn *conn, flow policy.Flow, resolved string) (policy.Decision, bool) {
	fw, ok := c.Forward(flow)
	if !ok || f.webPath(flow) || fw.Via.Kind == policy.ForwardingEdge || fw.Fallback == policy.ForwardingFallbackEdge {
		return policy.Decision{}, false
	}
	if fw.Via.Kind == policy.ForwardingSite && fw.Via.Site == cn.site {
		return policy.Decision{}, false // it already leaves from there
	}
	if cn.real.IsValid() {
		flow.Domain = resolved
		if cur, ok := c.Forward(flow); ok && cur.Via == fw.Via {
			return policy.Decision{}, false
		}
	}
	return unavailable(fw.RuleID), true
}

// noteExit stores where the tracked flow key left the network, for its flow record.
func (e *Edge) noteExit(key packet.FlowKey, egress, rule string) {
	if cn := e.ct.get(key); cn != nil {
		cn.mu.Lock()
		cn.egress, cn.forwardRule = egress, rule
		cn.mu.Unlock()
	}
}

// exitFailed blocks and records the tracked flow key because its exit is unavailable.
func (e *Edge) exitFailed(key packet.FlowKey, rule string) {
	cn := e.ct.get(key)
	if cn == nil {
		return
	}
	cn.mu.Lock()
	cn.decision, cn.forwardRule, cn.egress = unavailable(rule), rule, ""
	cn.mu.Unlock()
	if !cn.blocked.Swap(true) {
		e.flows.add(cn.record(time.Now()))
	}
}

// outFlow is a TCP flow that the Edge itself opens toward the destination.
type outFlow struct {
	d      *device
	c      *policy.Compiled
	tenant string
	key    packet.FlowKey // tracked flow from the device
	src    netip.AddrPort
	dst    netip.AddrPort // real destination, already allowed by the packet filter
	names  []string       // names of the destination, most specific evidence first; "" ignored
}

// forward returns the exit of o and the name that selected it.
func (e *Edge) forward(proto string, o outFlow) (policy.ForwardDecision, string, bool) {
	flow := policy.Flow{Protocol: proto, SrcIP: o.src.Addr().String(), DstIP: o.dst.Addr().String(), DstPort: o.dst.Port()}
	e.fillGeo(&flow)
	for _, n := range append(o.names[:len(o.names):len(o.names)], "") {
		flow.Domain = normalize(n)
		if fw, ok := o.c.Forward(flow); ok {
			return fw, flow.Domain, true
		}
	}
	return policy.ForwardDecision{}, "", false
}

// dialOut opens the upstream connection of o through the exit its forwarding rule chooses.
// Only an unavailable target falls back; a Connector that refuses or cannot reach the
// destination is an error, so such a flow never leaves from the Edge unexpectedly.
func (e *Edge) dialOut(ctx context.Context, o outFlow) (net.Conn, error) {
	direct := func() (net.Conn, error) {
		addr := o.dst.String()
		if e.insp != nil {
			addr = e.insp.upstreamAddr(o.dst)
		}
		return e.egressTCPDialer(o.tenant, o.dst.Addr(), inspectDialTimeout).DialContext(ctx, "tcp", addr)
	}
	fw, name, ok := e.forward("tcp", o)
	if !ok {
		return direct()
	}
	if fw.Via.Kind == policy.ForwardingConnector {
		c, id, err := e.forwardStream(ctx, o.tenant, fw.Via.ConnectorGroup, net.JoinHostPort(name, strconv.Itoa(int(o.dst.Port()))), fw.RuleID, o.d.id)
		if !errors.Is(err, errNoConnector) {
			if id != "" {
				e.noteExit(o.key, egressConnector+id, fw.RuleID)
			}
			return c, err
		}
	}
	if fw.Via.Kind == policy.ForwardingSite {
		if !netset.IsPublic(o.dst.Addr()) {
			return direct()
		}
		c, err := e.sites.dial(ctx, "tcp", o.d, fw.Via.Site, o.dst)
		if !errors.Is(err, errNoSite) {
			e.noteExit(o.key, egressSite+fw.Via.Site, fw.RuleID)
			return c, err
		}
	}
	if fw.Via.Kind != policy.ForwardingEdge && fw.Fallback != policy.ForwardingFallbackEdge {
		return nil, &forwardUnavailableError{fw.RuleID}
	}
	e.noteExit(o.key, egressEdge, fw.RuleID)
	return direct()
}

// forwardStream opens a /v1/forward stream to target on a live connector of group and
// returns it with the connector's ID. errNoConnector means that none could take it.
func (e *Edge) forwardStream(ctx context.Context, tenant, group, target, rule, device string) (net.Conn, string, error) {
	conns := e.hub.pick(tenant, group)
	for _, b := range conns[:min(len(conns), 2)] {
		// The stream outlives ctx, which may cover only the dial (http.Transport).
		sctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		pr, pw := io.Pipe()
		req, err := http.NewRequestWithContext(sctx, http.MethodPost, "https://connector/v1/forward", pr)
		if err != nil {
			cancel()
			return nil, "", err
		}
		req.Header.Set(api.BrokerHeaderTarget, target)
		req.Header.Set(api.BrokerHeaderApp, rule)
		req.Header.Set(api.BrokerHeaderDevice, device)
		req.ContentLength = -1
		stop := context.AfterFunc(ctx, cancel)
		timer := time.AfterFunc(brokerDialWait, cancel)
		resp, err := b.cc.RoundTrip(req)
		timer.Stop()
		stop()
		if err != nil {
			cancel()
			_ = pw.CloseWithError(err)
			if ctx.Err() != nil {
				return nil, "", ctx.Err()
			}
			e.log.Warn("forward via connector failed", "connector", b.id, "target", target, "err", err)
			continue
		}
		if resp.StatusCode == http.StatusOK {
			return &exitConn{r: resp.Body, w: pw, cancel: cancel}, b.id, nil
		}
		_ = resp.Body.Close()
		_ = pw.CloseWithError(errors.New("refused"))
		cancel()
		if resp.StatusCode == http.StatusNotFound { // a connector without forwarding support
			e.log.Warn("connector does not support forwarding", "connector", b.id)
			continue
		}
		e.log.Info("connector refused a forwarded name", "connector", b.id, "target", target, "rule", rule, "status", resp.StatusCode)
		return nil, b.id, errors.New("edge: connector answered " + strconv.Itoa(resp.StatusCode))
	}
	return nil, "", errNoConnector
}

// exitConn is a brokered HTTP/2 stream as a net.Conn. Deadlines are not supported: its users
// (pipe, http.Transport) end a stalled stream by closing it.
type exitConn struct {
	r      io.ReadCloser
	w      *io.PipeWriter
	cancel context.CancelFunc
}

type exitAddr struct{}

func (exitAddr) Network() string { return "connector" }
func (exitAddr) String() string  { return "connector" }

func (s *exitConn) Read(b []byte) (int, error)  { return s.r.Read(b) }
func (s *exitConn) Write(b []byte) (int, error) { return s.w.Write(b) }
func (s *exitConn) CloseWrite() error           { return s.w.Close() }
func (s *exitConn) Close() error {
	_ = s.w.CloseWithError(net.ErrClosed)
	s.cancel()
	return s.r.Close()
}
func (*exitConn) LocalAddr() net.Addr              { return exitAddr{} }
func (*exitConn) RemoteAddr() net.Addr             { return exitAddr{} }
func (*exitConn) SetDeadline(time.Time) error      { return nil }
func (*exitConn) SetReadDeadline(time.Time) error  { return nil }
func (*exitConn) SetWriteDeadline(time.Time) error { return nil }

// steeredConn returns the tracked flow of a steered connection or datagram, as the packet
// filter allowed it. The broker acts only on such flows and on the address decided there.
func (e *Edge) steeredConn(proto uint8, d *device, src, dst netip.AddrPort) (packet.FlowKey, *conn) {
	key := packet.FlowKey{Proto: proto, Src: src.Addr(), Dst: dst.Addr(), SrcPort: src.Port(), DstPort: dst.Port()}
	cn := e.ct.get(key)
	if cn == nil || cn.deviceID != d.id || cn.blocked.Load() || !cn.real.IsValid() {
		return key, nil
	}
	return key, cn
}

// forwardConn carries a device's TCP connection to a steered address.
func (e *Edge) forwardConn(ctx context.Context, c net.Conn, d *device, cp *policy.Compiled, tenant, name string, src, dst netip.AddrPort) {
	key, cn := e.steeredConn(packet.ProtoTCP, d, src, dst)
	if cn == nil {
		resetClose(c)
		return
	}
	orig := netip.AddrPortFrom(cn.real, dst.Port())
	if (dst.Port() == 80 || dst.Port() == 443) && e.insp != nil && wantsInspection(d) {
		e.webConnKeyed(ctx, c, src, orig, originDevice, "", key, name, nil)
		return
	}
	up, err := e.dialOut(ctx, outFlow{d: d, c: cp, tenant: tenant, key: key, src: src, dst: orig, names: []string{name}})
	if err != nil {
		var fu *forwardUnavailableError
		if errors.As(err, &fu) {
			e.exitFailed(key, fu.rule)
		}
		resetClose(c)
		return
	}
	defer c.Close()
	defer up.Close()
	pipe(ctx, c, up, brokerIdle)
}

// directUDP is the udpConnector of a steered UDP flow that leaves from the Edge.
type directUDP struct {
	e      *Edge
	tenant string
	dst    netip.AddrPort
	d      *device // with site: the exit is the site, not the Edge (ADR-0060)
	site   string
}

func (directUDP) id() string { return "" }

// dial opens the socket of u at its exit.
func (u directUDP) dial(ctx context.Context) (net.Conn, error) {
	if u.site != "" {
		return u.e.sites.dial(ctx, "udp", u.d, u.site, u.dst)
	}
	dialer := &net.Dialer{Timeout: inspectDialTimeout}
	if u.e.egress != nil {
		if ip, ok := u.e.egress.addrFor(u.tenant, u.dst.Addr().Is6()); ok {
			dialer.LocalAddr = &net.UDPAddr{IP: ip.AsSlice()}
		}
	}
	return dialer.DialContext(ctx, "udp", u.dst.String())
}

// connRefused reports whether a UDP read failed because the peer answered an earlier datagram
// with an ICMP error. The socket reports it once and stays usable. The user-space stack of a
// site exit has its own error text.
func connRefused(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, syscall.ECONNREFUSED) || strings.HasSuffix(err.Error(), (&tcpip.ErrConnectionRefused{}).String())
}

// roundTrip relays the framed datagrams of r to dst and back until r's context ends or its
// body is closed.
func (u directUDP) roundTrip(r *http.Request) (*http.Response, error) {
	c, err := u.dial(r.Context())
	if err != nil {
		return nil, err
	}
	return relayUDP(r, c), nil
}

func relayUDP(r *http.Request, c net.Conn) *http.Response {
	stop := context.AfterFunc(r.Context(), func() { _ = c.Close() })
	pr, pw := io.Pipe()
	go func() {
		defer stop()
		defer c.Close()
		buf := make([]byte, api.BrokerMaxDatagram)
		for {
			n, err := udpframe.ReadDatagram(r.Body, buf)
			if err != nil {
				return
			}
			_, _ = c.Write(buf[:n]) // UDP: a lost datagram is not an error
		}
	}()
	go func() {
		buf := make([]byte, api.BrokerMaxDatagram)
		for {
			n, err := c.Read(buf)
			if connRefused(err) {
				continue // an ICMP error for one datagram; the flow idles out
			}
			if err != nil {
				_ = c.Close()
				_ = pw.CloseWithError(io.EOF)
				return
			}
			if err := udpframe.WriteDatagram(pw, buf[:n]); err != nil {
				_ = c.Close()
				return
			}
		}
	}()
	return &http.Response{StatusCode: http.StatusOK, Body: pr}
}
