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
	"time"

	"github.com/miekg/dns"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/policy"
)

// Session egress (ADR-0059). The remote Chromium has no network of its own: the node agent
// sends each of its connections to the Edge as an HTTP/2 CONNECT on the node link, with the
// session ID in IsolationSessionHeader. The Edge treats the connection as web traffic of the
// device that opened the session, on the inspected path, with two differences: isolate and
// readonly act as allow (the session is the isolation), and ask or a step-up acts as block
// (nobody can answer a prompt inside the session).

// flowOrigin says where a connection on the web path comes from.
type flowOrigin uint8

const (
	originDevice    flowOrigin = iota // redirected from a device's tunnel
	originIsolation                   // a CONNECT from an isolation session
)

// Rules recorded for refused session egress.
const (
	ruleIsolationEgress   = "isolate:egress"        // destination not allowed for a session
	ruleIsolationHostWire = "isolate:host-mismatch" // TLS SNI or Host differs from the CONNECT host
	isolationResolveLimit = 5 * time.Second
)

// isolationEgressAddrOK reports whether a session may reach a: public unicast only.
func isolationEgressAddrOK(a netip.Addr) bool {
	a = a.Unmap()
	return upstreamOK(a) && a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat.Contains(a)
}

// serveConnect handles a CONNECT from node n: one connection of a session's browser.
func (h *isolationHub) serveConnect(n *isoNode, w http.ResponseWriter, r *http.Request) {
	s := h.nodeSession(n, r.Header.Get(api.IsolationSessionHeader))
	if s == nil || h.egress == nil {
		http.Error(w, "no such session", http.StatusForbidden)
		return
	}
	host, port, err := connectTarget(r.Host)
	if err != nil {
		http.Error(w, "bad target", http.StatusBadRequest)
		return
	}
	h.egress(r.Context(), s, host, port, w, r)
}

// connectTarget parses a CONNECT authority. Only web ports are tunnelled: the session's
// traffic goes through the web path, which handles nothing else.
func connectTarget(authority string) (string, uint16, error) {
	host, p, err := net.SplitHostPort(authority)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil || (port != 80 && port != 443) {
		return "", 0, errors.New("port not allowed")
	}
	host = normHost(host)
	if host == "" {
		return "", 0, errors.New("empty host")
	}
	return host, uint16(port), nil
}

// isolationEgress vets and serves one CONNECT of session s to host:port.
func (e *Edge) isolationEgress(ctx context.Context, s *isoSession, host string, port uint16, w http.ResponseWriter, r *http.Request) {
	d := e.reg.byTunnelIP(s.device)
	var cp *policy.Compiled
	if d != nil && d.id == s.deviceID {
		cp = d.compiled.Load()
	}
	if cp == nil {
		http.Error(w, "device gone", http.StatusForbidden)
		return
	}
	src := netip.AddrPortFrom(s.device, 0)
	refuse := func(dst netip.Addr, dec policy.Decision) {
		e.recordIsolationEgress(s, src, netip.AddrPortFrom(dst, port), host, dec)
		http.Error(w, "refused", http.StatusForbidden)
	}
	block := policy.Decision{Action: policy.ActionBlock, RuleID: ruleIsolationEgress, Layer: LayerWeb, Log: true}
	// Names the tenant defines (internal zone, admin records, forwarders, private apps) and
	// literal addresses are not for a session: it reaches the public web only.
	if _, err := netip.ParseAddr(host); err == nil || tenantName(cp, d, host) {
		refuse(netip.Addr{}, block)
		return
	}
	rctx, cancel := context.WithTimeout(ctx, isolationResolveLimit)
	addrs, aliases, err := e.isoResolve(rctx, s.tenant, host)
	cancel()
	// CNAME cloaking, as in the resolver: an alias of a blocked name is blocked too.
	for _, alias := range aliases {
		if blocked, list := cp.EvaluateDNS(alias); blocked {
			refuse(netip.Addr{}, policy.Decision{Action: policy.ActionBlock, RuleID: "dns:" + list, Layer: LayerWeb, Log: true})
			return
		}
		if cat, ok := e.categoryFor(cp, d, alias, true); ok {
			refuse(netip.Addr{}, catBlock(cat))
			return
		}
	}
	if err != nil || len(addrs) == 0 {
		http.Error(w, "cannot resolve", http.StatusBadGateway)
		return
	}
	// Every address must be public: a name that also resolves to a private address could be
	// served from it on a retry.
	for _, a := range addrs {
		if !e.isoAddrOK(a) {
			refuse(a, block)
			return
		}
	}
	dst := addrs[0].Unmap()
	if dec, blocked := e.isolationHostDecision(cp, d, host, dst, port, src.Addr()); blocked {
		refuse(dst, dec)
		return
	}
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	if rc.Flush() != nil {
		return
	}
	// The web path runs on one end of a pipe; this handler copies the other end to and from
	// the stream, so nothing writes to w once the handler returns.
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		to := netip.AddrPortFrom(dst, port)
		key := packet.FlowKey{Proto: packet.ProtoTCP, Src: src.Addr(), Dst: dst, SrcPort: src.Port(), DstPort: port}
		e.webConnKeyed(ctx, a, src, to, originIsolation, host, key, "", s)
		_ = a.Close()
	}()
	pipeStream(ctx, b, r.Body, w, rc)
	_ = b.Close()
	<-done
}

// isolationHostDecision applies the device's flow-level policy to a session connection, as
// the packet filter does for the device's own flows: built-in deny list, DNS block lists,
// safe search, blocked categories and the firewall. Ask and step-up block.
func (e *Edge) isolationHostDecision(c *policy.Compiled, d *device, host string, dst netip.Addr, port uint16, src netip.Addr) (policy.Decision, bool) {
	flow := policy.Flow{Protocol: "tcp", SrcIP: src.String(), DstIP: dst.String(), DstPort: port, Domain: host}
	if dec, builtin := e.guard.check(dst, flow); builtin && dec.Action != policy.ActionAllow {
		return dec, true
	}
	if blocked, list := c.EvaluateDNS(host); blocked {
		rule := list
		if !strings.HasPrefix(list, "saas:") {
			rule = "dns:" + list
		}
		return policy.Decision{Action: policy.ActionBlock, RuleID: rule, Layer: LayerWeb, Log: true}, true
	}
	if dec, block := e.safeSearchDecision(c, host, dst); block {
		return dec, true
	}
	if cat, ok := e.categoryFor(c, d, host, false); ok {
		return catBlock(cat), true
	}
	e.fillGeo(&flow)
	dec := c.Evaluate(flow, true)
	if dec.Action == policy.ActionBlock || dec.Action == policy.ActionAsk || dec.StepUp() {
		rule := dec.Layer
		if dec.RuleID != "" {
			rule += ":" + dec.RuleID
		}
		return policy.Decision{Action: policy.ActionBlock, RuleID: rule, Layer: LayerWeb, Log: true}, true
	}
	return policy.Decision{}, false
}

// recordIsolationEgress records a decision on a session connection refused before the web
// path saw it.
func (e *Edge) recordIsolationEgress(s *isoSession, src, dst netip.AddrPort, host string, dec policy.Decision) {
	now := time.Now()
	f := policy.Flow{Protocol: "tcp", SrcIP: src.Addr().String(), DstPort: dst.Port(), Domain: host}
	if dst.Addr().IsValid() {
		f.DstIP = dst.Addr().String()
	}
	e.flows.add(api.FlowRecord{Start: now, End: now, Where: "isolation", DeviceID: s.deviceID, Flow: f, Decision: dec})
}

// resolveIsolation looks host up through the Edge's upstream resolver (A, then AAAA). aliases
// are the CNAME targets of the answers.
func (e *Edge) resolveIsolation(ctx context.Context, tenant, host string) (out []netip.Addr, aliases []string, err error) {
	rs := newResolver(e, e.cfg.Upstream)
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		req := new(dns.Msg)
		req.SetQuestion(dns.Fqdn(host), qt)
		req.RecursionDesired = true
		resp, err := rs.exchange(ctx, tenant, req, e.cfg.Upstream)
		if err != nil || resp == nil || resp.Rcode != dns.RcodeSuccess {
			continue
		}
		for _, rr := range resp.Answer {
			switch v := rr.(type) {
			case *dns.CNAME:
				aliases = append(aliases, normalize(v.Target))
			case *dns.A:
				if a, ok := netip.AddrFromSlice(v.A); ok {
					out = append(out, a.Unmap())
				}
			case *dns.AAAA:
				if a, ok := netip.AddrFromSlice(v.AAAA); ok {
					out = append(out, a)
				}
			}
		}
		if len(out) > 0 {
			return out, aliases, nil
		}
	}
	return nil, aliases, errors.New("no address")
}

// pipeStream copies between the local end of a pipe and an HTTP/2 CONNECT stream until one
// side ends.
func pipeStream(ctx context.Context, c net.Conn, body io.Reader, w http.ResponseWriter, rc *http.ResponseController) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		_ = c.Close()
	}()
	go func() {
		defer cancel()
		buf := make([]byte, 32<<10)
		for {
			n, err := body.Read(buf)
			if n > 0 {
				if _, werr := c.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 32<<10)
	for {
		n, err := c.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil || rc.Flush() != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}
