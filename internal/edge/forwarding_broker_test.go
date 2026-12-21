package edge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/connector"
	"github.com/yuky2020/opensase/internal/udpframe"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/policy"
)

type fwdRecordingResolver struct {
	mu    sync.Mutex
	hosts []string
}

func (r *fwdRecordingResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	r.hosts = append(r.hosts, host)
	r.mu.Unlock()
	return stubResolver{}.LookupNetIP(ctx, network, host)
}

func (r *fwdRecordingResolver) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.hosts...)
}

type fwdErrResolver struct{}

func (fwdErrResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errors.New("resolve failed")
}

type fwdStatusRecorder struct {
	http.ResponseWriter
	code *atomic.Int64
}

func (r *fwdStatusRecorder) WriteHeader(code int) {
	r.code.Store(int64(code))
	r.ResponseWriter.WriteHeader(code)
}

func (r *fwdStatusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

type fwdBrokerFixture struct {
	*fixture
	ctx context.Context
	dev *device
}

func newFwdBrokerFixture(t *testing.T, rules []policy.ForwardingRule, extraPeers ...string) *fwdBrokerFixture {
	t.Helper()
	fx := newFixture(t)
	fx.forwarding = rules
	fx.setPeer("d1", 1)
	for _, id := range extraPeers {
		fx.setPeer(id, 1)
	}
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	d := fx.e.reg.get("d1")
	fx.e.reg.mu.Lock()
	_ = fx.e.reg.allocateLocked(d)
	for _, id := range extraPeers {
		_ = fx.e.reg.allocateLocked(fx.e.reg.devices[id])
	}
	fx.e.reg.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return &fwdBrokerFixture{fixture: fx, ctx: ctx, dev: d}
}

func (f *fwdBrokerFixture) assignReal(name string, real netip.Addr) netip.Addr {
	f.t.Helper()
	ip, err := f.e.synth.assignReal("acme", name, real, time.Now())
	if err != nil {
		f.t.Fatalf("assignReal(%q, %v): %v", name, real, err)
	}
	return ip
}

func (f *fwdBrokerFixture) dial(src, dst netip.AddrPort) (*net.TCPConn, <-chan struct{}) {
	f.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		f.t.Fatal(err)
	}
	s, err := ln.Accept()
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = c.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.e.brokerConn(f.ctx, s, src, dst)
	}()
	return c.(*net.TCPConn), done
}

func fwdStartConnector(t *testing.T, fx *fixture, ctx context.Context, id, group string, h http.Handler) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go fx.e.serveConnectors(ctx, ln)

	cert := fx.connectorCert("acme", id)
	fx.cp.mu.Lock()
	fx.cp.peers.Connectors = append(fx.cp.peers.Connectors, api.EdgeConnector{
		ConnectorID: id,
		TenantID:    "acme",
		Group:       group,
	})
	fx.cp.mu.Unlock()
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(fx.auth.Root.Cert)
	link := &connector.Link{
		Edge:    api.EdgeInfo{ID: "edge-1", BrokerAddr: ln.Addr().String()},
		TLS:     connector.EdgeTLSConfig(pool, func() *tls.Certificate { return &cert }, "edge-1", "localhost"),
		Handler: h,
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	go link.Run(ctx)
	waitFor(t, func() bool { return slices.Contains(fx.e.hub.liveIDs(), id) })
}

func fwdInsertFlow(e *Edge, proto uint8, deviceID string, src, dst netip.AddrPort, real netip.Addr, domain string, blocked bool) *conn {
	now := time.Now()
	key := packet.FlowKey{
		Proto:   proto,
		Src:     src.Addr(),
		Dst:     dst.Addr(),
		SrcPort: src.Port(),
		DstPort: dst.Port(),
	}
	cn := &conn{
		deviceID: deviceID,
		proto:    proto,
		start:    now,
		real:     real,
		flow: policy.Flow{
			Protocol: protoName(proto),
			SrcIP:    src.Addr().String(),
			DstIP:    real.String(),
			DstPort:  dst.Port(),
			Domain:   domain,
		},
		decision: policy.Decision{
			Action: policy.ActionAllow,
			Layer:  policy.LayerDefault,
			Log:    true,
		},
	}
	cn.lastSeen.Store(now.UnixNano())
	if blocked {
		cn.blocked.Store(true)
	}
	e.ct.mu.Lock()
	e.ct.m[key] = cn
	e.ct.mu.Unlock()
	return cn
}

func fwdCountingEcho(t *testing.T) (uint16, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var accepts atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port), &accepts
}

func fwdUDPEcho(t *testing.T) uint16 {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, api.BrokerMaxDatagram+64)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

func fwdFlowRecords(e *Edge) []api.FlowRecord {
	e.flows.mu.Lock()
	defer e.flows.mu.Unlock()
	return append([]api.FlowRecord(nil), e.flows.recs...)
}

func fwdExpectReset(t *testing.T, c *net.TCPConn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 16)
	n, err := c.Read(buf)
	if n != 0 {
		t.Fatalf("got %d bytes %q, want reset", n, buf[:n])
	}
	if !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("read err = %v, want ECONNRESET", err)
	}
}

func fwdWaitClosed(t *testing.T, ch <-chan struct{}, msg string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal(msg)
	}
}

func fwdUDPEchoHTTP2Handler(onOpen func(r *http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/forward-udp" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if onOpen != nil {
			onOpen(r)
		}
		rc := http.NewResponseController(w)
		_ = rc.EnableFullDuplex()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		if err := rc.Flush(); err != nil {
			return
		}
		buf := make([]byte, api.BrokerMaxDatagram)
		for {
			n, err := udpframe.ReadDatagram(r.Body, buf)
			if err != nil {
				return
			}
			if err := udpframe.WriteDatagram(w, buf[:n]); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		}
	})
}

func TestForwardConn(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")

	t.Run("via connector", func(t *testing.T) {
		backendPort := echoServer(t)
		f := newFwdBrokerFixture(t, []policy.ForwardingRule{{
			ID:       "fwd-saas",
			Priority: 1,
			Match:    policy.Match{Domains: []string{"saas.example"}, Ports: []policy.PortRange{{From: backendPort}}},
			Via:      policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: "default"},
			Fallback: policy.ForwardingFallbackBlock,
		}})

		var connHits atomic.Int64
		var mu sync.Mutex
		var gotPath, gotTarget, gotApp, gotDevice string
		res := &fwdRecordingResolver{}
		dh := &connector.DialHandler{
			Forward: func() []api.ConnectorForward {
				return []api.ConnectorForward{{
					Domains: []string{"saas.example"},
					Ports:   []policy.PortRange{{From: backendPort}},
				}}
			},
			Resolver:      res,
			AllowLoopback: true,
			Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		}
		fwdStartConnector(t, f.fixture, f.ctx, "c1", "default", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			connHits.Add(1)
			mu.Lock()
			gotPath = r.URL.Path
			gotTarget = r.Header.Get(api.BrokerHeaderTarget)
			gotApp = r.Header.Get(api.BrokerHeaderApp)
			gotDevice = r.Header.Get(api.BrokerHeaderDevice)
			mu.Unlock()
			dh.ServeHTTP(w, r)
		}))

		synthIP := f.assignReal("saas.example", loopback)
		src := netip.AddrPortFrom(f.dev.ip4, 40001)
		dst := netip.AddrPortFrom(synthIP, backendPort)
		cn := fwdInsertFlow(f.e, packet.ProtoTCP, f.dev.id, src, dst, loopback, "saas.example", false)

		c, done := f.dial(src, dst)
		got, err := roundTrip(t, c, "hello forwarded")
		if err != nil || got != "hello forwarded" {
			t.Fatalf("roundTrip = %q, %v; want %q", got, err, "hello forwarded")
		}
		fwdWaitClosed(t, done, "brokerConn did not finish")

		rec := cn.record(time.Now())
		if rec.Egress != "connector:c1" || rec.ForwardRule != "fwd-saas" {
			t.Fatalf("tracked flow egress=%q rule=%q, want connector:c1 / fwd-saas", rec.Egress, rec.ForwardRule)
		}
		if connHits.Load() != 1 {
			t.Fatalf("connector hits = %d, want 1", connHits.Load())
		}
		wantTarget := net.JoinHostPort("saas.example", strconv.Itoa(int(backendPort)))
		mu.Lock()
		path, target, app, dev := gotPath, gotTarget, gotApp, gotDevice
		mu.Unlock()
		if path != "/v1/forward" || target != wantTarget || app != "fwd-saas" || dev != "d1" {
			t.Fatalf("connector request path=%q target=%q app=%q device=%q, want /v1/forward %q fwd-saas d1", path, target, app, dev, wantTarget)
		}
		host, _, err := net.SplitHostPort(target)
		if err != nil {
			t.Fatalf("SplitHostPort(%q): %v", target, err)
		}
		if _, err := netip.ParseAddr(host); err == nil {
			t.Fatalf("connector received address %q instead of name", host)
		}
		if !slices.Equal(res.seen(), []string{"saas.example"}) {
			t.Fatalf("connector resolved %v, want [saas.example]", res.seen())
		}
	})

	t.Run("no live connector", func(t *testing.T) {
		tests := []struct {
			name     string
			fallback string
		}{
			{name: "fallback block", fallback: policy.ForwardingFallbackBlock},
			{name: "fallback edge", fallback: policy.ForwardingFallbackEdge},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				backendPort, accepts := fwdCountingEcho(t)
				f := newFwdBrokerFixture(t, []policy.ForwardingRule{{
					ID:       "fwd-none",
					Priority: 1,
					Match:    policy.Match{Domains: []string{"saas.example"}, Ports: []policy.PortRange{{From: backendPort}}},
					Via:      policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: "default"},
					Fallback: tc.fallback,
				}})

				synthIP := f.assignReal("saas.example", loopback)
				src := netip.AddrPortFrom(f.dev.ip4, 40002)
				dst := netip.AddrPortFrom(synthIP, backendPort)
				cn := fwdInsertFlow(f.e, packet.ProtoTCP, f.dev.id, src, dst, loopback, "saas.example", false)

				c, done := f.dial(src, dst)
				if tc.fallback == policy.ForwardingFallbackBlock {
					fwdExpectReset(t, c)
					fwdWaitClosed(t, done, "brokerConn did not finish")
					if accepts.Load() != 0 {
						t.Fatalf("real address accepts = %d, want 0", accepts.Load())
					}
					recs := fwdFlowRecords(f.e)
					if len(recs) != 1 {
						t.Fatalf("recorded %d flows, want 1: %+v", len(recs), recs)
					}
					r := recs[0]
					if r.Decision.Action != policy.ActionBlock || r.Decision.RuleID != "forward-unavailable:fwd-none" || r.ForwardRule != "fwd-none" || r.Egress != "" {
						t.Fatalf("unexpected block record: %+v", r)
					}
					return
				}

				got, err := roundTrip(t, c, "via-edge")
				if err != nil || got != "via-edge" {
					t.Fatalf("roundTrip = %q, %v; want %q", got, err, "via-edge")
				}
				fwdWaitClosed(t, done, "brokerConn did not finish")
				if accepts.Load() != 1 {
					t.Fatalf("real address accepts = %d, want 1", accepts.Load())
				}
				rec := cn.record(time.Now())
				if rec.Egress != "edge" || rec.ForwardRule != "fwd-none" {
					t.Fatalf("tracked flow egress=%q rule=%q, want edge / fwd-none", rec.Egress, rec.ForwardRule)
				}
				if recs := fwdFlowRecords(f.e); len(recs) != 0 {
					t.Fatalf("unexpected flow records on edge fallback: %+v", recs)
				}
			})
		}
	})

	t.Run("connector error does not fall back to edge", func(t *testing.T) {
		tests := []struct {
			name       string
			allowFwd   bool
			resolver   connector.Resolver
			wantStatus int
		}{
			{name: "403 forbidden", allowFwd: false, resolver: stubResolver{}, wantStatus: http.StatusForbidden},
			{name: "502 bad gateway", allowFwd: true, resolver: fwdErrResolver{}, wantStatus: http.StatusBadGateway},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				backendPort, accepts := fwdCountingEcho(t)
				f := newFwdBrokerFixture(t, []policy.ForwardingRule{{
					ID:       "fwd-err",
					Priority: 1,
					Match:    policy.Match{Domains: []string{"saas.example"}, Ports: []policy.PortRange{{From: backendPort}}},
					Via:      policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: "default"},
					Fallback: policy.ForwardingFallbackEdge,
				}})

				var connHits atomic.Int64
				var gotCode atomic.Int64
				dh := &connector.DialHandler{
					Resolver:      tc.resolver,
					AllowLoopback: true,
					Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
				}
				if tc.allowFwd {
					dh.Forward = func() []api.ConnectorForward {
						return []api.ConnectorForward{{
							Domains: []string{"saas.example"},
							Ports:   []policy.PortRange{{From: backendPort}},
						}}
					}
				}
				fwdStartConnector(t, f.fixture, f.ctx, "c1", "default", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					connHits.Add(1)
					sr := &fwdStatusRecorder{ResponseWriter: w, code: &gotCode}
					dh.ServeHTTP(sr, r)
				}))

				synthIP := f.assignReal("saas.example", loopback)
				src := netip.AddrPortFrom(f.dev.ip4, 40003)
				dst := netip.AddrPortFrom(synthIP, backendPort)
				fwdInsertFlow(f.e, packet.ProtoTCP, f.dev.id, src, dst, loopback, "saas.example", false)

				c, done := f.dial(src, dst)
				fwdExpectReset(t, c)
				fwdWaitClosed(t, done, "brokerConn did not finish")

				if connHits.Load() != 1 || gotCode.Load() != int64(tc.wantStatus) {
					t.Fatalf("connector hits=%d status=%d, want 1 / %d", connHits.Load(), gotCode.Load(), tc.wantStatus)
				}
				if accepts.Load() != 0 {
					t.Fatalf("real address was contacted %d times, want 0", accepts.Load())
				}
			})
		}
	})

	t.Run("connector 404 counts as unavailable", func(t *testing.T) {
		tests := []struct {
			name     string
			fallback string
		}{
			{name: "fallback block", fallback: policy.ForwardingFallbackBlock},
			{name: "fallback edge", fallback: policy.ForwardingFallbackEdge},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				backendPort, accepts := fwdCountingEcho(t)
				f := newFwdBrokerFixture(t, []policy.ForwardingRule{{
					ID:       "fwd-404",
					Priority: 1,
					Match:    policy.Match{Domains: []string{"saas.example"}, Ports: []policy.PortRange{{From: backendPort}}},
					Via:      policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: "default"},
					Fallback: tc.fallback,
				}})

				var connHits atomic.Int64
				fwdStartConnector(t, f.fixture, f.ctx, "c1", "default", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					connHits.Add(1)
					http.NotFound(w, r)
				}))

				synthIP := f.assignReal("saas.example", loopback)
				src := netip.AddrPortFrom(f.dev.ip4, 40004)
				dst := netip.AddrPortFrom(synthIP, backendPort)
				cn := fwdInsertFlow(f.e, packet.ProtoTCP, f.dev.id, src, dst, loopback, "saas.example", false)

				c, done := f.dial(src, dst)
				if tc.fallback == policy.ForwardingFallbackBlock {
					fwdExpectReset(t, c)
					fwdWaitClosed(t, done, "brokerConn did not finish")
					if connHits.Load() != 1 {
						t.Fatalf("connector hits = %d, want 1", connHits.Load())
					}
					if accepts.Load() != 0 {
						t.Fatalf("real address accepts = %d, want 0", accepts.Load())
					}
					recs := fwdFlowRecords(f.e)
					if len(recs) != 1 {
						t.Fatalf("recorded %d flows, want 1: %+v", len(recs), recs)
					}
					r := recs[0]
					if r.Decision.Action != policy.ActionBlock || r.Decision.RuleID != "forward-unavailable:fwd-404" || r.ForwardRule != "fwd-404" || r.Egress != "" {
						t.Fatalf("unexpected block record: %+v", r)
					}
					return
				}

				got, err := roundTrip(t, c, "after-404")
				if err != nil || got != "after-404" {
					t.Fatalf("roundTrip = %q, %v; want %q", got, err, "after-404")
				}
				fwdWaitClosed(t, done, "brokerConn did not finish")
				if connHits.Load() != 1 {
					t.Fatalf("connector hits = %d, want 1", connHits.Load())
				}
				if accepts.Load() != 1 {
					t.Fatalf("real address accepts = %d, want 1", accepts.Load())
				}
				rec := cn.record(time.Now())
				if rec.Egress != "edge" || rec.ForwardRule != "fwd-404" {
					t.Fatalf("tracked flow egress=%q rule=%q, want edge / fwd-404", rec.Egress, rec.ForwardRule)
				}
				if recs := fwdFlowRecords(f.e); len(recs) != 0 {
					t.Fatalf("unexpected flow records on 404 edge fallback: %+v", recs)
				}
			})
		}
	})

	t.Run("unlisted port goes straight to real address with empty egress", func(t *testing.T) {
		fwdPort := echoServer(t)
		otherPort, otherAccepts := fwdCountingEcho(t)
		f := newFwdBrokerFixture(t, []policy.ForwardingRule{{
			ID:       "fwd-port",
			Priority: 1,
			Match:    policy.Match{Domains: []string{"saas.example"}, Ports: []policy.PortRange{{From: fwdPort}}},
			Via:      policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: "default"},
			Fallback: policy.ForwardingFallbackBlock,
		}})

		var connHits atomic.Int64
		dh := &connector.DialHandler{
			Forward: func() []api.ConnectorForward {
				return []api.ConnectorForward{{
					Domains: []string{"saas.example"},
					Ports:   []policy.PortRange{{From: fwdPort}, {From: otherPort}},
				}}
			},
			Resolver:      stubResolver{},
			AllowLoopback: true,
			Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		}
		fwdStartConnector(t, f.fixture, f.ctx, "c1", "default", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			connHits.Add(1)
			dh.ServeHTTP(w, r)
		}))

		synthIP := f.assignReal("saas.example", loopback)
		src := netip.AddrPortFrom(f.dev.ip4, 40005)
		dst := netip.AddrPortFrom(synthIP, otherPort)
		cn := fwdInsertFlow(f.e, packet.ProtoTCP, f.dev.id, src, dst, loopback, "saas.example", false)

		c, done := f.dial(src, dst)
		got, err := roundTrip(t, c, "direct-port")
		if err != nil || got != "direct-port" {
			t.Fatalf("roundTrip = %q, %v; want %q", got, err, "direct-port")
		}
		fwdWaitClosed(t, done, "brokerConn did not finish")

		if connHits.Load() != 0 {
			t.Fatalf("connector hits = %d, want 0", connHits.Load())
		}
		if otherAccepts.Load() != 1 {
			t.Fatalf("real address accepts = %d, want 1", otherAccepts.Load())
		}
		rec := cn.record(time.Now())
		if rec.Egress != "" || rec.ForwardRule != "" {
			t.Fatalf("tracked flow egress=%q rule=%q, want empty", rec.Egress, rec.ForwardRule)
		}
	})

	t.Run("invalid tracked flow is reset without dialling", func(t *testing.T) {
		tests := []struct {
			name     string
			insert   bool
			deviceID string
			blocked  bool
		}{
			{name: "no tracked flow", insert: false},
			{name: "blocked tracked flow", insert: true, deviceID: "d1", blocked: true},
			{name: "other device flow", insert: true, deviceID: "d2", blocked: false},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				backendPort, accepts := fwdCountingEcho(t)
				f := newFwdBrokerFixture(t, []policy.ForwardingRule{{
					ID:       "fwd-check",
					Priority: 1,
					Match:    policy.Match{Domains: []string{"saas.example"}, Ports: []policy.PortRange{{From: backendPort}}},
					Via:      policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: "default"},
					Fallback: policy.ForwardingFallbackEdge,
				}}, "d2")

				var connHits atomic.Int64
				dh := &connector.DialHandler{
					Forward: func() []api.ConnectorForward {
						return []api.ConnectorForward{{
							Domains: []string{"saas.example"},
							Ports:   []policy.PortRange{{From: backendPort}},
						}}
					},
					Resolver:      stubResolver{},
					AllowLoopback: true,
					Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
				}
				fwdStartConnector(t, f.fixture, f.ctx, "c1", "default", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					connHits.Add(1)
					dh.ServeHTTP(w, r)
				}))

				synthIP := f.assignReal("saas.example", loopback)
				src := netip.AddrPortFrom(f.dev.ip4, 40006)
				dst := netip.AddrPortFrom(synthIP, backendPort)
				if tc.insert {
					fwdInsertFlow(f.e, packet.ProtoTCP, tc.deviceID, src, dst, loopback, "saas.example", tc.blocked)
				}

				c, done := f.dial(src, dst)
				fwdExpectReset(t, c)
				fwdWaitClosed(t, done, "brokerConn did not finish")

				if connHits.Load() != 0 {
					t.Fatalf("connector hits = %d, want 0", connHits.Load())
				}
				if accepts.Load() != 0 {
					t.Fatalf("real address accepts = %d, want 0", accepts.Load())
				}
			})
		}
	})

	t.Run("closing client ends connector stream", func(t *testing.T) {
		t.Run("clean close on echo server", func(t *testing.T) {
			backendPort := echoServer(t)
			f := newFwdBrokerFixture(t, []policy.ForwardingRule{{
				ID:       "fwd-close",
				Priority: 1,
				Match:    policy.Match{Domains: []string{"saas.example"}, Ports: []policy.PortRange{{From: backendPort}}},
				Via:      policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: "default"},
				Fallback: policy.ForwardingFallbackBlock,
			}})

			started := make(chan struct{})
			ended := make(chan struct{})
			var startOnce, endOnce sync.Once
			dh := &connector.DialHandler{
				Forward: func() []api.ConnectorForward {
					return []api.ConnectorForward{{
						Domains: []string{"saas.example"},
						Ports:   []policy.PortRange{{From: backendPort}},
					}}
				},
				Resolver:      stubResolver{},
				AllowLoopback: true,
				Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
			}
			fwdStartConnector(t, f.fixture, f.ctx, "c1", "default", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				startOnce.Do(func() { close(started) })
				defer endOnce.Do(func() { close(ended) })
				dh.ServeHTTP(w, r)
			}))

			synthIP := f.assignReal("saas.example", loopback)
			src := netip.AddrPortFrom(f.dev.ip4, 40007)
			dst := netip.AddrPortFrom(synthIP, backendPort)
			fwdInsertFlow(f.e, packet.ProtoTCP, f.dev.id, src, dst, loopback, "saas.example", false)

			c, done := f.dial(src, dst)
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Write([]byte("ping")); err != nil {
				t.Fatalf("write: %v", err)
			}
			buf := make([]byte, 4)
			if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
				t.Fatalf("read = %q, %v; want ping", buf, err)
			}
			select {
			case <-started:
			default:
				t.Fatal("connector stream did not start")
			}
			select {
			case <-ended:
				t.Fatal("connector stream ended before client closed")
			default:
			}

			_ = c.Close()
			fwdWaitClosed(t, ended, "connector stream did not end after client close")
			fwdWaitClosed(t, done, "brokerConn did not return after client close")
		})

		t.Run("reset on held-open backend", func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			hold := make(chan struct{})
			t.Cleanup(func() {
				close(hold)
				_ = ln.Close()
			})
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func() {
						defer c.Close()
						_, _ = c.Write([]byte("ok"))
						<-hold
					}()
				}
			}()
			backendPort := uint16(ln.Addr().(*net.TCPAddr).Port)

			f := newFwdBrokerFixture(t, []policy.ForwardingRule{{
				ID:       "fwd-reset",
				Priority: 1,
				Match:    policy.Match{Domains: []string{"saas.example"}, Ports: []policy.PortRange{{From: backendPort}}},
				Via:      policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: "default"},
				Fallback: policy.ForwardingFallbackBlock,
			}})

			started := make(chan struct{})
			ended := make(chan struct{})
			var startOnce, endOnce sync.Once
			dh := &connector.DialHandler{
				Forward: func() []api.ConnectorForward {
					return []api.ConnectorForward{{
						Domains: []string{"saas.example"},
						Ports:   []policy.PortRange{{From: backendPort}},
					}}
				},
				Resolver:      stubResolver{},
				AllowLoopback: true,
				Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
			}
			fwdStartConnector(t, f.fixture, f.ctx, "c1", "default", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				startOnce.Do(func() { close(started) })
				defer endOnce.Do(func() { close(ended) })
				dh.ServeHTTP(w, r)
			}))

			synthIP := f.assignReal("saas.example", loopback)
			src := netip.AddrPortFrom(f.dev.ip4, 40008)
			dst := netip.AddrPortFrom(synthIP, backendPort)
			fwdInsertFlow(f.e, packet.ProtoTCP, f.dev.id, src, dst, loopback, "saas.example", false)

			c, done := f.dial(src, dst)
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			buf := make([]byte, 2)
			if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ok" {
				t.Fatalf("read = %q, %v; want ok", buf, err)
			}
			select {
			case <-started:
			default:
				t.Fatal("connector stream did not start")
			}
			select {
			case <-ended:
				t.Fatal("connector stream ended before client closed")
			default:
			}

			_ = c.SetLinger(0)
			_ = c.Close()
			fwdWaitClosed(t, ended, "connector stream did not end after client reset")
			fwdWaitClosed(t, done, "brokerConn did not return after client reset")
		})
	})
}

func TestForwardUDP(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")

	setup := func(t *testing.T, port uint16, fallback string) (*fixture, *device, netip.Addr, *conn, chan memReplyPacket) {
		t.Helper()
		fx := newFixtureCfg(t, func(c *Config) { c.ZTNAUDPListen = DefaultZTNAUDPListen })
		fx.forwarding = []policy.ForwardingRule{{
			ID:       "fwd-udp",
			Priority: 1,
			Match: policy.Match{
				Domains:   []string{"udp.example"},
				Protocols: []string{"udp"},
				Ports:     []policy.PortRange{{From: port}},
			},
			Via:      policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: "default"},
			Fallback: fallback,
		}}
		fx.setPeer("d1", 1)
		if err := fx.e.syncPeers(context.Background()); err != nil {
			t.Fatal(err)
		}
		d := fx.e.reg.get("d1")
		fx.e.reg.mu.Lock()
		_ = fx.e.reg.allocateLocked(d)
		fx.e.reg.mu.Unlock()

		synthIP, err := fx.e.synth.assignReal("acme", "udp.example", loopback, time.Now())
		if err != nil {
			t.Fatalf("assignReal: %v", err)
		}
		src := netip.AddrPortFrom(d.ip4, 42001)
		dst := netip.AddrPortFrom(synthIP, port)
		cn := fwdInsertFlow(fx.e, packet.ProtoUDP, d.id, src, dst, loopback, "udp.example", false)
		replies := make(chan memReplyPacket, 8)
		fx.e.udp.openReply = func(_ context.Context, origDst netip.AddrPort) (udpReplySink, error) {
			return &memReplySink{origDst: origDst, ch: replies}, nil
		}
		return fx, d, synthIP, cn, replies
	}

	t.Run("via connector", func(t *testing.T) {
		fx, d, synthIP, cn, replies := setup(t, 9000, policy.ForwardingFallbackBlock)

		var mu sync.Mutex
		var gotPath, gotTarget, gotApp, gotDevice string
		uconn := http2ServerConnector(t, "c1", fwdUDPEchoHTTP2Handler(func(r *http.Request) {
			mu.Lock()
			gotPath = r.URL.Path
			gotTarget = r.Header.Get(api.BrokerHeaderTarget)
			gotApp = r.Header.Get(api.BrokerHeaderApp)
			gotDevice = r.Header.Get(api.BrokerHeaderDevice)
			mu.Unlock()
		}))
		fx.e.udp.pick = func(tenant, group string) []udpConnector {
			if tenant == "acme" && group == "default" {
				return []udpConnector{uconn}
			}
			return nil
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		src := netip.AddrPortFrom(d.ip4, 42001)
		dst := netip.AddrPortFrom(synthIP, 9000)

		fx.e.udp.handleDatagram(ctx, src, dst, []byte("hello-udp"))
		fx.e.udp.handleDatagram(ctx, src, dst, []byte("second"))

		for _, want := range []string{"hello-udp", "second"} {
			select {
			case pkt := <-replies:
				if pkt.origDst != dst || pkt.client != src || string(pkt.payload) != want {
					t.Fatalf("reply = %+v, want origDst=%v client=%v payload=%q", pkt, dst, src, want)
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("timeout waiting for reply %q", want)
			}
		}

		mu.Lock()
		path, target, app, dev := gotPath, gotTarget, gotApp, gotDevice
		mu.Unlock()
		if path != "/v1/forward-udp" || target != "udp.example:9000" || app != "fwd-udp" || dev != "d1" {
			t.Fatalf("connector request path=%q target=%q app=%q device=%q, want /v1/forward-udp udp.example:9000 fwd-udp d1", path, target, app, dev)
		}
		rec := cn.record(time.Now())
		if rec.Egress != "connector:c1" || rec.ForwardRule != "fwd-udp" {
			t.Fatalf("tracked flow egress=%q rule=%q, want connector:c1 / fwd-udp", rec.Egress, rec.ForwardRule)
		}

		cancel()
		fx.e.udp.close()
		if recs := fwdFlowRecords(fx.e); len(recs) != 0 {
			t.Fatalf("UDP broker added flow records of its own: %+v", recs)
		}
	})

	t.Run("no connector fallback block", func(t *testing.T) {
		fx, d, synthIP, cn, _ := setup(t, 9000, policy.ForwardingFallbackBlock)
		fx.e.udp.pick = func(string, string) []udpConnector { return nil }

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		src := netip.AddrPortFrom(d.ip4, 42001)
		dst := netip.AddrPortFrom(synthIP, 9000)

		fx.e.udp.handleDatagram(ctx, src, dst, []byte("blocked"))
		fx.e.udp.handleDatagram(ctx, src, dst, []byte("blocked-again"))

		if !cn.blocked.Load() {
			t.Fatal("tracked flow was not blocked")
		}
		rec := cn.record(time.Now())
		if rec.Decision.Action != policy.ActionBlock || rec.Decision.RuleID != "forward-unavailable:fwd-udp" || rec.ForwardRule != "fwd-udp" || rec.Egress != "" {
			t.Fatalf("tracked flow after fallback block = %+v", rec)
		}

		cancel()
		fx.e.udp.close()
		recs := fwdFlowRecords(fx.e)
		if len(recs) != 1 {
			t.Fatalf("recorded %d flows, want 1 (exitFailed only, none from UDP broker): %+v", len(recs), recs)
		}
		if recs[0].Decision.Layer != LayerEdge || recs[0].Decision.RuleID != "forward-unavailable:fwd-udp" {
			t.Fatalf("unexpected flow record: %+v", recs[0])
		}
	})

	t.Run("no connector fallback edge", func(t *testing.T) {
		echoPort := fwdUDPEcho(t)
		fx, d, synthIP, cn, replies := setup(t, echoPort, policy.ForwardingFallbackEdge)
		fx.e.udp.pick = func(string, string) []udpConnector { return nil }

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		src := netip.AddrPortFrom(d.ip4, 42001)
		dst := netip.AddrPortFrom(synthIP, echoPort)

		fx.e.udp.handleDatagram(ctx, src, dst, []byte("direct-udp"))
		select {
		case pkt := <-replies:
			if pkt.origDst != dst || pkt.client != src || string(pkt.payload) != "direct-udp" {
				t.Fatalf("reply = %+v, want origDst=%v client=%v payload=direct-udp", pkt, dst, src)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timeout waiting for directUDP echo reply")
		}

		rec := cn.record(time.Now())
		if rec.Egress != "edge" || rec.ForwardRule != "fwd-udp" {
			t.Fatalf("tracked flow egress=%q rule=%q, want edge / fwd-udp", rec.Egress, rec.ForwardRule)
		}

		cancel()
		fx.e.udp.close()
		if recs := fwdFlowRecords(fx.e); len(recs) != 0 {
			t.Fatalf("UDP broker added flow records of its own: %+v", recs)
		}
	})
}

func TestForwardInspected(t *testing.T) {
	fwdRule := []policy.ForwardingRule{{
		ID:       "fwd-web",
		Priority: 1,
		Match:    policy.Match{Domains: []string{"example.com"}},
		Via:      policy.ForwardingTarget{Kind: policy.ForwardingConnector, ConnectorGroup: "default"},
		Fallback: policy.ForwardingFallbackBlock,
	}}

	t.Run("via connector and web rule", func(t *testing.T) {
		z := newInspectFixture(t, testWeb)
		z.forwarding = fwdRule
		z.setPeer("d1", 2)

		// Redirect direct dials away from the origin so only the connector path reaches it.
		trapPort, trapAccepts := fwdCountingEcho(t)
		z.e.insp.redirect = func(netip.AddrPort) netip.AddrPort {
			return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), trapPort)
		}

		var connHits atomic.Int64
		var mu sync.Mutex
		var gotPath, gotTarget string
		res := &fwdRecordingResolver{}
		dh := &connector.DialHandler{
			Forward: func() []api.ConnectorForward {
				return []api.ConnectorForward{{
					Domains: []string{"example.com"},
					Ports:   []policy.PortRange{{From: z.dst.Port()}},
				}}
			},
			Resolver:      res,
			AllowLoopback: true,
			Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		}
		fwdStartConnector(t, z.fixture, z.ctx, "c1", "default", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			connHits.Add(1)
			mu.Lock()
			gotPath = r.URL.Path
			gotTarget = r.Header.Get(api.BrokerHeaderTarget)
			mu.Unlock()
			dh.ServeHTTP(w, r)
		}))

		src := netip.AddrPortFrom(z.dev.ip4, 40000)
		cn := fwdInsertFlow(z.e, packet.ProtoTCP, z.dev.id, src, z.dst, z.dst.Addr(), "example.com", false)

		c := tls.Client(z.dial(), &tls.Config{ServerName: "example.com", RootCAs: z.root, MinVersion: tls.VersionTLS12})
		defer c.Close()

		if code, body := get(t, c, "GET", "example.com", "/ok"); code != http.StatusOK || body != "path=/ok tenant=acme" {
			t.Fatalf("GET /ok = %d %q, want 200 %q", code, body, "path=/ok tenant=acme")
		}
		if z.hits.Load() != 1 {
			t.Fatalf("origin hits = %d, want 1", z.hits.Load())
		}
		if connHits.Load() != 1 {
			t.Fatalf("connector hits = %d, want 1", connHits.Load())
		}
		if trapAccepts.Load() != 0 {
			t.Fatalf("direct path trap accepts = %d, want 0", trapAccepts.Load())
		}
		wantTarget := net.JoinHostPort("example.com", strconv.Itoa(int(z.dst.Port())))
		mu.Lock()
		path, target := gotPath, gotTarget
		mu.Unlock()
		if path != "/v1/forward" || target != wantTarget {
			t.Fatalf("connector request path=%q target=%q, want /v1/forward %q", path, target, wantTarget)
		}
		if !slices.Equal(res.seen(), []string{"example.com"}) {
			t.Fatalf("connector resolved %v, want [example.com]", res.seen())
		}
		rec := cn.record(time.Now())
		if rec.Egress != "connector:c1" || rec.ForwardRule != "fwd-web" {
			t.Fatalf("tracked flow egress=%q rule=%q, want connector:c1 / fwd-web", rec.Egress, rec.ForwardRule)
		}

		// Web rules still block matching URLs before contacting the origin.
		if code, _ := get(t, c, "GET", "example.com", "/admin/users"); code != http.StatusForbidden {
			t.Fatalf("GET /admin/users = %d, want 403", code)
		}
		if !z.hasRecord("url:no-admin") {
			t.Fatal("missing url:no-admin flow record")
		}
		if z.hits.Load() != 1 {
			t.Fatalf("origin hits after blocked URL = %d, want 1", z.hits.Load())
		}
	})

	t.Run("no connector fallback block", func(t *testing.T) {
		z := newInspectFixture(t, testWeb)
		z.forwarding = fwdRule
		z.setPeer("d1", 2)
		if err := z.e.syncPeers(context.Background()); err != nil {
			t.Fatal(err)
		}

		c := tls.Client(z.dial(), &tls.Config{ServerName: "example.com", RootCAs: z.root, MinVersion: tls.VersionTLS12})
		defer c.Close()

		code, body := get(t, c, "GET", "example.com", "/ok")
		if code != http.StatusBadGateway {
			t.Fatalf("GET /ok = %d %q, want 502", code, body)
		}
		if !strings.Contains(body, "Access blocked") || !strings.Contains(body, "example.com") || strings.Contains(body, "path=") {
			t.Fatalf("unexpected 502 body: %q", body)
		}
		if !z.hasRecord("forward-unavailable:fwd-web") {
			t.Fatal("missing forward-unavailable:fwd-web flow record")
		}
		if z.hits.Load() != 0 {
			t.Fatalf("origin hits = %d, want 0", z.hits.Load())
		}
	})

	t.Run("isolation session does not use connector", func(t *testing.T) {
		tests := []struct {
			name          string
			withConnector bool
		}{
			{name: "live connector present", withConnector: true},
			{name: "no connector with fallback block", withConnector: false},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				z := newInspectFixture(t, testWeb)
				z.forwarding = fwdRule
				z.setPeer("d1", 2)

				var connHits atomic.Int64
				if tc.withConnector {
					dh := &connector.DialHandler{
						Forward: func() []api.ConnectorForward {
							return []api.ConnectorForward{{
								Domains: []string{"example.com"},
								Ports:   []policy.PortRange{{From: z.dst.Port()}},
							}}
						},
						Resolver:      stubResolver{},
						AllowLoopback: true,
						Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
					}
					fwdStartConnector(t, z.fixture, z.ctx, "c1", "default", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						connHits.Add(1)
						dh.ServeHTTP(w, r)
					}))
				} else if err := z.e.syncPeers(context.Background()); err != nil {
					t.Fatal(err)
				}

				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				raw, err := net.Dial("tcp", ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				s, err := ln.Accept()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = raw.Close() })
				_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
				go z.e.webConnFrom(z.ctx, s, netip.AddrPortFrom(z.dev.ip4, 40001), z.dst, originIsolation, "example.com")

				c := tls.Client(raw, &tls.Config{ServerName: "example.com", RootCAs: z.root, MinVersion: tls.VersionTLS12})
				defer c.Close()

				if code, body := get(t, c, "GET", "example.com", "/iso"); code != http.StatusOK || body != "path=/iso tenant=acme" {
					t.Fatalf("GET /iso = %d %q, want 200 %q", code, body, "path=/iso tenant=acme")
				}
				if z.hits.Load() != 1 {
					t.Fatalf("origin hits = %d, want 1", z.hits.Load())
				}
				if connHits.Load() != 0 {
					t.Fatalf("connector hits = %d, want 0", connHits.Load())
				}
				if z.hasRecord("forward-unavailable:fwd-web") {
					t.Fatal("unexpected forward-unavailable record for isolation session")
				}
			})
		}
	})
}
