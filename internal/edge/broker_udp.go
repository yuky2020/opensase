package edge

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yuky2020/opensase/internal/udpframe"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/metrics"
	"github.com/yuky2020/opensase/pkg/netset"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/policy"
)

// UDP broker limits and defaults (ADR-0049).
const (
	udpBrokerIdle        = 60 * time.Second
	udpBrokerDNSIdle     = 30 * time.Second
	udpBrokerJanitorTick = 5 * time.Second
	udpBrokerDenyWindow  = 10 * time.Second
	maxUDPFlowsPerDevice = 256
	maxUDPPendingQueue   = 16
	maxUDPDenyEntries    = 16384
	tproxyMarkMask       = "0x1/0x1"
	tproxyRouteTable     = "100"
)

var errNoOrigDst = errors.New("edge: missing original destination control message")

// udpReplySink sends response datagrams from the original synthetic destination back to a
// client tunnel address:port. Tests substitute an in-memory sink.
type udpReplySink interface {
	send(dst netip.AddrPort, payload []byte) error
	close() error
}

// udpConnector opens a POST /v1/dial-udp stream on a Connector.
type udpConnector interface {
	id() string
	roundTrip(*http.Request) (*http.Response, error)
}

type hubUDPConnector struct{ b *brokerConn }

func (c hubUDPConnector) id() string { return c.b.id }
func (c hubUDPConnector) roundTrip(r *http.Request) (*http.Response, error) {
	return c.b.cc.RoundTrip(r)
}

type udpFlowKey struct {
	src netip.AddrPort
	dst netip.AddrPort
}

type udpFlow struct {
	key      udpFlowKey
	deviceID string
	app      policy.PrivateApp // for a forwarded flow only its ID is set, to the rule ID
	forward  *packet.FlowKey   // tracked flow of a forwarded name (ADR-0060); nil for private apps
	name     string
	flow     policy.Flow
	start    time.Time
	idle     time.Duration
	queue    chan []byte
	cancel   context.CancelFunc
	lastSeen atomic.Int64 // unix nanoseconds
}

// udpBroker relays UDP flows to synthetic PrivateApp addresses received via Linux TPROXY
// onto per-flow HTTP/2 POST /v1/dial-udp streams on live Connectors (ADR-0049).
type udpBroker struct {
	e *Edge

	idle         time.Duration
	dnsIdle      time.Duration
	janitorTick  time.Duration
	denyWindow   time.Duration
	dialWait     time.Duration
	maxPerDevice int
	queueCap     int

	pick      func(tenant, group string) []udpConnector
	openReply func(ctx context.Context, origDst netip.AddrPort) (udpReplySink, error)
	nowFn     func() time.Time

	flowsTotal *metrics.Counter
	dropped    *metrics.Counter

	mu           sync.Mutex
	flows        map[udpFlowKey]*udpFlow
	byDevice     map[string]int
	denyLast     map[udpFlowKey]time.Time
	shuttingDown bool

	wg sync.WaitGroup
}

func newUDPBroker(e *Edge) *udpBroker {
	ub := &udpBroker{
		e:            e,
		idle:         udpBrokerIdle,
		dnsIdle:      udpBrokerDNSIdle,
		janitorTick:  udpBrokerJanitorTick,
		denyWindow:   udpBrokerDenyWindow,
		dialWait:     brokerDialWait,
		maxPerDevice: maxUDPFlowsPerDevice,
		queueCap:     maxUDPPendingQueue,
		openReply:    openTransparentReply,
		nowFn:        time.Now,
		flows:        map[udpFlowKey]*udpFlow{},
		byDevice:     map[string]int{},
		denyLast:     map[udpFlowKey]time.Time{},
	}
	ub.pick = func(tenant, group string) []udpConnector {
		bs := e.hub.pick(tenant, group)
		if len(bs) == 0 {
			return nil
		}
		out := make([]udpConnector, len(bs))
		for i, b := range bs {
			out[i] = hubUDPConnector{b}
		}
		return out
	}
	if e.obs != nil && e.obs.reg != nil {
		ub.flowsTotal = e.obs.reg.NewCounter("opensase_edge_ztna_udp_flows_total", "ZTNA UDP flows handled by the Edge broker, by result.", "result")
		ub.dropped = e.obs.reg.NewCounter("opensase_edge_ztna_udp_dropped_total", "ZTNA UDP datagrams dropped by the Edge broker, by reason.", "reason")
	}
	return ub
}

func (ub *udpBroker) now() time.Time {
	if ub.nowFn != nil {
		return ub.nowFn()
	}
	return time.Now()
}

// serve reads TPROXY-redirected UDP datagrams from pc until ctx is cancelled.
func (ub *udpBroker) serve(ctx context.Context, pc *net.UDPConn) {
	go func() {
		<-ctx.Done()
		_ = pc.Close()
	}()
	buf := make([]byte, api.BrokerMaxDatagram+1)
	oob := make([]byte, 128)
	warnedNoOrigDst := false
	for {
		n, src, dst, truncated, err := readTPROXYUDP(pc, buf, oob)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, errNoOrigDst) {
				ub.dropped.Inc("no_orig_dst")
				if !warnedNoOrigDst {
					warnedNoOrigDst = true
					ub.e.log.Warn("ztna udp datagram without its original destination dropped (IP_RECVORIGDSTADDR)", "err", err)
				}
				continue
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			ub.e.log.Warn("ztna udp broker listener stopped", "err", err)
			return
		}
		if truncated || n > api.BrokerMaxDatagram {
			ub.dropped.Inc("oversized")
			continue
		}
		ub.handleDatagram(ctx, src, dst, buf[:n])
	}
}

// handleDatagram processes one client datagram from tunnel address src to synthetic orig dst.
func (ub *udpBroker) handleDatagram(ctx context.Context, src, dst netip.AddrPort, payload []byte) {
	if len(payload) > api.BrokerMaxDatagram {
		ub.dropped.Inc("oversized")
		return
	}
	src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	key := udpFlowKey{src: src, dst: dst}
	now := ub.now()

	ub.mu.Lock()
	if f := ub.flows[key]; f != nil {
		ub.mu.Unlock()
		ub.enqueue(f, payload, now)
		return
	}
	if ub.shuttingDown {
		ub.mu.Unlock()
		return
	}
	ub.mu.Unlock()

	flow := policy.Flow{
		Protocol: "udp",
		SrcIP:    src.Addr().String(),
		DstIP:    dst.Addr().String(),
		DstPort:  dst.Port(),
	}
	deny := func(deviceID, rule, dropReason, flowResult, msg string, args ...any) {
		dec := policy.Decision{Action: policy.ActionBlock, RuleID: rule, Layer: LayerZTNA, Log: true}
		ub.recordDeny(key, deviceID, flow, dec, dropReason, flowResult, msg, args...)
	}

	d := ub.e.reg.byTunnelIP(src.Addr())
	dst4, synthetic := synthV4(dst.Addr())
	if d == nil || !synthetic {
		deny("", "ztna:unknown-device", "denied", "denied", "not from a tunnel device")
		return
	}
	c4, v := d.compiled.Load(), d.ztna.Load()
	if c4 == nil || v == nil {
		deny(d.id, "ztna:no-snapshot", "denied", "denied", "no snapshot")
		return
	}
	tenant, name, ok := ub.e.synth.lookup(dst4, now)
	if !ok || tenant != v.tenant {
		deny(d.id, "ztna:unknown-address", "denied", "denied", "address does not map to a name of this tenant")
		return
	}
	if fname, _, fwd := ub.e.steeredAddr(d, c4, dst.Addr(), now); fwd {
		ub.forwardDatagram(ctx, key, d, c4, tenant, fname, payload, now)
		return
	}
	flow.Domain = name
	app, ok := v.accessUDP(name, dst.Port())
	if !ok {
		rule := "ztna:not-entitled"
		if a, found := v.app(name); found {
			rule = "ztna:" + a.ID + ":port"
		}
		deny(d.id, rule, "denied", "denied", "name and udp port not entitled", "name", name)
		return
	}
	// Tenant and user rules still apply to private apps (ADR-0013, ADR-0049).
	ub.e.fillGeo(&flow)
	dec, ask := appRule(c4, flow)
	if ask {
		verdict, ok := ub.e.dec.lookup(d.id, flow, now)
		if !ok {
			// Dropped, as in the packet filter: the next datagram finds the verdict.
			ub.e.dec.request(d.id, flow) //nolint:contextcheck // the decision outlives the datagram
			ub.dropped.Inc("undecided")
			return
		}
		dec = verdict
	}
	if dec.Action == policy.ActionBlock {
		ub.recordDeny(key, d.id, flow, dec, "denied", "denied", "blocked by "+dec.Layer+" rule", "name", name)
		return
	}
	ruleID := "ztna:" + app.ID
	conns := ub.pick(tenant, app.ConnectorGroup)
	if len(conns) == 0 {
		deny(d.id, ruleID+":no-connector", "denied", "error", "no live connector", "app", app.ID, "group", app.ConnectorGroup)
		return
	}

	ub.start(ctx, &udpFlow{key: key, deviceID: d.id, app: app, name: name, flow: flow}, conns, payload, now)
}

// forwardDatagram opens the exit of a UDP flow to a forwarded name (ADR-0060) that the packet
// filter allowed. The packet filter reports the flow.
func (ub *udpBroker) forwardDatagram(ctx context.Context, key udpFlowKey, d *device, c *policy.Compiled, tenant, name string, payload []byte, now time.Time) {
	fk, cn := ub.e.steeredConn(packet.ProtoUDP, d, key.src, key.dst)
	if cn == nil {
		ub.dropped.Inc("denied")
		return
	}
	dst := netip.AddrPortFrom(cn.real, key.dst.Port())
	fw, _, ok := ub.e.forward("udp", outFlow{d: d, c: c, tenant: tenant, key: fk, src: key.src, dst: dst, names: []string{name}})
	var conns []udpConnector
	if ok && fw.Via.Kind == policy.ForwardingConnector {
		conns = ub.pick(tenant, fw.Via.ConnectorGroup)
	}
	if ok && fw.Via.Kind == policy.ForwardingSite {
		if !netset.IsPublic(dst.Addr()) {
			ok = false // forwarding is only for public destinations
		} else if _, up := ub.e.sites.route(d.tenantID, fw.Via.Site, now); up {
			ub.e.noteExit(fk, egressSite+fw.Via.Site, fw.RuleID)
			conns = []udpConnector{directUDP{e: ub.e, tenant: tenant, dst: dst, d: d, site: fw.Via.Site}}
		}
	}
	if len(conns) == 0 {
		if ok && fw.Via.Kind != policy.ForwardingEdge && fw.Fallback != policy.ForwardingFallbackEdge {
			ub.dropped.Inc("denied")
			ub.e.exitFailed(fk, fw.RuleID)
			return
		}
		if ok {
			ub.e.noteExit(fk, egressEdge, fw.RuleID)
		}
		conns = []udpConnector{directUDP{e: ub.e, tenant: tenant, dst: dst}}
	}
	ub.start(ctx, &udpFlow{key: key, deviceID: d.id, app: policy.PrivateApp{ID: fw.RuleID}, forward: &fk, name: name, flow: cn.record(now).Flow}, conns, payload, now)
}

// start registers f, whose identity fields are set, and relays it over one of conns.
func (ub *udpBroker) start(ctx context.Context, f *udpFlow, conns []udpConnector, payload []byte, now time.Time) {
	key := f.key
	ub.mu.Lock()
	if ub.shuttingDown {
		ub.mu.Unlock()
		return
	}
	if existing := ub.flows[key]; existing != nil {
		ub.mu.Unlock()
		ub.enqueue(existing, payload, now)
		return
	}
	if ub.byDevice[f.deviceID] >= ub.maxPerDevice {
		ub.mu.Unlock()
		dec := policy.Decision{Action: policy.ActionBlock, RuleID: "ztna:udp-limit", Layer: LayerZTNA, Log: true}
		ub.recordDeny(key, f.deviceID, f.flow, dec, "limit", "denied", "per-device UDP flow limit reached", "limit", ub.maxPerDevice)
		return
	}
	idle := ub.idle
	if key.dst.Port() == 53 && ub.dnsIdle > 0 {
		idle = ub.dnsIdle
	}
	fctx, fcancel := context.WithCancel(ctx)
	f.start, f.idle, f.queue, f.cancel = now, idle, make(chan []byte, ub.queueCap), fcancel
	f.lastSeen.Store(now.UnixNano())
	f.queue <- append([]byte(nil), payload...)
	ub.flows[key] = f
	ub.byDevice[f.deviceID]++
	ub.wg.Add(1)
	ub.mu.Unlock()

	go ub.runFlow(fctx, f, conns)
}

func (ub *udpBroker) enqueue(f *udpFlow, payload []byte, now time.Time) {
	pkt := append([]byte(nil), payload...)
	select {
	case f.queue <- pkt:
		f.lastSeen.Store(now.UnixNano())
	default:
		ub.dropped.Inc("queue_full")
	}
}

func (ub *udpBroker) allowDenyLog(key udpFlowKey, now time.Time) bool {
	ub.mu.Lock()
	defer ub.mu.Unlock()
	if last, ok := ub.denyLast[key]; ok && now.Sub(last) < ub.denyWindow {
		return false
	}
	if len(ub.denyLast) >= maxUDPDenyEntries {
		for k, t := range ub.denyLast {
			if now.Sub(t) >= ub.denyWindow {
				delete(ub.denyLast, k)
			}
		}
		if len(ub.denyLast) >= maxUDPDenyEntries {
			return false
		}
	}
	ub.denyLast[key] = now
	return true
}

func (ub *udpBroker) recordDeny(key udpFlowKey, deviceID string, flow policy.Flow, dec policy.Decision, dropReason, flowResult, msg string, args ...any) {
	ub.dropped.Inc(dropReason)
	now := ub.now()
	if !ub.allowDenyLog(key, now) {
		return
	}
	ub.flowsTotal.Inc(flowResult)
	if deviceID != "" {
		ub.e.flows.add(api.FlowRecord{
			Start:    now,
			End:      now,
			Flow:     flow,
			Decision: dec,
			Where:    "edge",
			DeviceID: deviceID,
		})
	}
	ub.e.log.Info("ztna udp flow refused: "+msg, append([]any{"src", key.src, "dst", key.dst, "device", deviceID, "rule", dec.RuleID}, args...)...)
}

func (ub *udpBroker) removeFlow(f *udpFlow) {
	ub.mu.Lock()
	if ub.flows[f.key] == f {
		delete(ub.flows, f.key)
		if n := ub.byDevice[f.deviceID] - 1; n <= 0 {
			delete(ub.byDevice, f.deviceID)
		} else {
			ub.byDevice[f.deviceID] = n
		}
	}
	ub.mu.Unlock()
}

func (ub *udpBroker) runFlow(sctx context.Context, f *udpFlow, conns []udpConnector) {
	defer func() {
		f.cancel()
		ub.removeFlow(f)
		ub.wg.Done()
	}()

	target := net.JoinHostPort(f.name, strconv.Itoa(int(f.key.dst.Port())))
	ruleID, path := "ztna:"+f.app.ID, "/v1/dial-udp"
	if f.forward != nil {
		path = "/v1/forward-udp"
	}
	var resp *http.Response
	var pw *io.PipeWriter
	var used udpConnector
	var timedOut atomic.Bool

	for _, b := range conns[:min(len(conns), 2)] {
		pr, w := io.Pipe()
		req, err := http.NewRequestWithContext(sctx, http.MethodPost, "https://connector"+path, pr)
		if err != nil {
			_ = w.CloseWithError(err)
			break
		}
		req.Header.Set(api.BrokerHeaderTarget, target)
		req.Header.Set(api.BrokerHeaderApp, f.app.ID)
		req.Header.Set(api.BrokerHeaderDevice, f.deviceID)
		req.ContentLength = -1
		timer := time.AfterFunc(ub.dialWait, func() {
			timedOut.Store(true)
			f.cancel()
		})
		r, err := b.roundTrip(req) //nolint:bodyclose // kept as resp, closed by the defer below
		timer.Stop()
		if err != nil {
			_ = w.CloseWithError(err)
			ub.e.log.Warn("ztna udp dial via connector failed", "connector", b.id(), "target", target, "err", err)
			if sctx.Err() != nil {
				break
			}
			continue
		}
		resp, pw, used = r, w, b
		break
	}
	if resp == nil {
		if sctx.Err() != nil && !timedOut.Load() {
			return
		}
		if f.forward != nil {
			ub.dropped.Inc("denied")
			ub.e.exitFailed(*f.forward, f.app.ID)
			return
		}
		dec := policy.Decision{Action: policy.ActionBlock, RuleID: ruleID + ":connector-error", Layer: LayerZTNA, Log: true}
		ub.recordDeny(f.key, f.deviceID, f.flow, dec, "denied", "error", "connector stream failed", "app", f.app.ID)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = pw.CloseWithError(errors.New("refused"))
		if f.forward != nil {
			ub.dropped.Inc("denied")
			ub.e.exitFailed(*f.forward, f.app.ID)
			return
		}
		rule := ruleID + ":connector-" + strconv.Itoa(resp.StatusCode)
		result := "error"
		if resp.StatusCode == http.StatusForbidden {
			result = "denied"
		}
		dec := policy.Decision{Action: policy.ActionBlock, RuleID: rule, Layer: LayerZTNA, Log: true}
		ub.recordDeny(f.key, f.deviceID, f.flow, dec, "denied", result, "connector refused", "app", f.app.ID, "connector", used.id(), "status", resp.StatusCode)
		return
	}

	if f.forward != nil && used.id() != "" {
		ub.e.noteExit(*f.forward, egressConnector+used.id(), f.app.ID)
	}

	reply, err := ub.openReply(sctx, f.key.dst)
	if err != nil {
		_ = pw.CloseWithError(err)
		if sctx.Err() != nil {
			return
		}
		dec := policy.Decision{Action: policy.ActionBlock, RuleID: ruleID + ":reply-error", Layer: LayerZTNA, Log: true}
		ub.recordDeny(f.key, f.deviceID, f.flow, dec, "reply_error", "error", "transparent reply socket failed", "app", f.app.ID, "err", err)
		return
	}

	var closeOnce sync.Once
	closeIO := func() {
		closeOnce.Do(func() {
			f.cancel()
			_ = pw.Close()
			_ = resp.Body.Close()
			_ = reply.close()
		})
	}
	stop := context.AfterFunc(sctx, closeIO)
	defer stop()
	defer closeIO()

	var bytesOut, bytesIn atomic.Uint64
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		defer closeIO()
		buf := make([]byte, api.BrokerMaxDatagram)
		for {
			n, err := udpframe.ReadDatagram(resp.Body, buf)
			if err != nil {
				return
			}
			if err := reply.send(f.key.src, buf[:n]); err != nil {
				ub.dropped.Inc("reply_error")
				if sctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			bytesIn.Add(uint64(n))
			f.lastSeen.Store(ub.now().UnixNano())
		}
	}()

	ub.e.log.Info("ztna udp flow brokered", "device", f.deviceID, "app", f.app.ID, "target", target, "connector", used.id())
writeLoop:
	for {
		select {
		case <-sctx.Done():
			break writeLoop
		case pkt := <-f.queue:
			if err := udpframe.WriteDatagram(pw, pkt); err != nil {
				break writeLoop
			}
			bytesOut.Add(uint64(len(pkt)))
			f.lastSeen.Store(ub.now().UnixNano())
		}
	}

	closeIO()
	<-readDone
	ub.flowsTotal.Inc("allowed")
	if f.forward != nil {
		return // reported by the packet filter
	}
	ub.e.flows.add(api.FlowRecord{
		Start:    f.start,
		End:      ub.now(),
		Flow:     f.flow,
		Decision: policy.Decision{Action: policy.ActionAllow, RuleID: ruleID, Layer: LayerZTNA, Log: true},
		BytesOut: bytesOut.Load(),
		BytesIn:  bytesIn.Load(),
		Where:    "edge",
		DeviceID: f.deviceID,
	})
}

// runJanitor expires idle UDP flows and old deny-log entries, and drains active flows on
// ctx cancellation.
func (ub *udpBroker) runJanitor(ctx context.Context) {
	t := time.NewTicker(ub.janitorTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			ub.close()
			return
		case <-t.C:
			ub.sweep(ub.now())
		}
	}
}

func (ub *udpBroker) sweep(now time.Time) {
	var expired []*udpFlow
	ub.mu.Lock()
	for _, f := range ub.flows {
		last := time.Unix(0, f.lastSeen.Load())
		if now.Sub(last) >= f.idle {
			expired = append(expired, f)
		}
	}
	for k, t := range ub.denyLast {
		if now.Sub(t) >= ub.denyWindow {
			delete(ub.denyLast, k)
		}
	}
	ub.mu.Unlock()
	for _, f := range expired {
		f.cancel()
	}
}

// close prevents new UDP flows, cancels all active ones, and waits for their goroutines to
// finish and record their flows.
func (ub *udpBroker) close() {
	ub.mu.Lock()
	ub.shuttingDown = true
	active := make([]*udpFlow, 0, len(ub.flows))
	for _, f := range ub.flows {
		active = append(active, f)
	}
	ub.mu.Unlock()
	for _, f := range active {
		f.cancel()
	}
	ub.wg.Wait()
}
