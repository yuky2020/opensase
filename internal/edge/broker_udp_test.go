package edge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/connector"
	"github.com/yuky2020/opensase/internal/udpframe"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/policy"
)

type memReplyPacket struct {
	origDst netip.AddrPort
	client  netip.AddrPort
	payload []byte
}

type memReplySink struct {
	origDst netip.AddrPort
	ch      chan memReplyPacket
	closed  atomic.Bool
}

func (s *memReplySink) send(dst netip.AddrPort, payload []byte) error {
	if s.closed.Load() {
		return net.ErrClosed
	}
	s.ch <- memReplyPacket{origDst: s.origDst, client: dst, payload: append([]byte(nil), payload...)}
	return nil
}

func (s *memReplySink) close() error {
	s.closed.Store(true)
	return nil
}

type fakeUDPConnector struct {
	connID string
	rt     func(*http.Request) (*http.Response, error)
}

func (c fakeUDPConnector) id() string { return c.connID }
func (c fakeUDPConnector) roundTrip(r *http.Request) (*http.Response, error) {
	return c.rt(r)
}

func http2ServerConnector(t *testing.T, id string, h http.Handler) udpConnector {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := srv.Client()
	return fakeUDPConnector{
		connID: id,
		rt: func(r *http.Request) (*http.Response, error) {
			req := r.Clone(r.Context())
			req.URL.Scheme = u.Scheme
			req.URL.Host = u.Host
			return client.Transport.RoundTrip(req)
		},
	}
}

func udpEchoHTTP2Handler(onOpen func(r *http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/dial-udp" {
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

func metricsText(t *testing.T, e *Edge) string {
	t.Helper()
	var buf bytes.Buffer
	if _, err := e.obs.reg.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestRedirectZTNAUDP(t *testing.T) {
	type natCall struct {
		bin  string
		args []string
	}
	tests := []struct {
		name       string
		udpListen  string
		ipv6       bool
		fileExists bool
		failAll    bool
		wantCalls  []natCall
	}{
		{
			name:      "ipv4 only installs tproxy and policy routing",
			udpListen: DefaultZTNAUDPListen,
			ipv6:      false,
			wantCalls: []natCall{
				{"iptables", []string{"-w", "5", "-t", "nat", "-C", "PREROUTING", "-i", "wg0", "-d", SyntheticPrefix.String(), "-p", "tcp", "-j", "REDIRECT", "--to-ports", "15001"}},
				{"iptables", []string{"-w", "5", "-t", "nat", "-A", "PREROUTING", "-i", "wg0", "-d", SyntheticPrefix.String(), "-p", "tcp", "-j", "REDIRECT", "--to-ports", "15001"}},
				{"iptables", []string{"-w", "5", "-t", "mangle", "-C", "PREROUTING", "-i", "wg0", "-d", SyntheticPrefix.String(), "-p", "udp", "-j", "TPROXY", "--on-port", "15002", "--on-ip", "0.0.0.0", "--tproxy-mark", "0x1/0x1"}},
				{"iptables", []string{"-w", "5", "-t", "mangle", "-A", "PREROUTING", "-i", "wg0", "-d", SyntheticPrefix.String(), "-p", "udp", "-j", "TPROXY", "--on-port", "15002", "--on-ip", "0.0.0.0", "--tproxy-mark", "0x1/0x1"}},
				{"ip", []string{"rule", "add", "fwmark", "0x1/0x1", "lookup", "100"}},
				{"ip", []string{"route", "replace", "local", "100.96.0.0/12", "dev", "lo", "table", "100"}},
				{"ip", []string{"route", "replace", "100.64.0.0/10", "dev", "wg0", "table", "100"}},
			},
		},
		{
			name:      "dual stack installs ipv4 and ipv6 tproxy and policy routing",
			udpListen: DefaultZTNAUDPListen,
			ipv6:      true,
			wantCalls: []natCall{
				{"iptables", []string{"-w", "5", "-t", "nat", "-C", "PREROUTING", "-i", "wg0", "-d", SyntheticPrefix.String(), "-p", "tcp", "-j", "REDIRECT", "--to-ports", "15001"}},
				{"iptables", []string{"-w", "5", "-t", "nat", "-A", "PREROUTING", "-i", "wg0", "-d", SyntheticPrefix.String(), "-p", "tcp", "-j", "REDIRECT", "--to-ports", "15001"}},
				{"ip6tables", []string{"-w", "5", "-t", "nat", "-C", "PREROUTING", "-i", "wg0", "-d", SyntheticPrefix6.String(), "-p", "tcp", "-j", "REDIRECT", "--to-ports", "15001"}},
				{"ip6tables", []string{"-w", "5", "-t", "nat", "-A", "PREROUTING", "-i", "wg0", "-d", SyntheticPrefix6.String(), "-p", "tcp", "-j", "REDIRECT", "--to-ports", "15001"}},
				{"iptables", []string{"-w", "5", "-t", "mangle", "-C", "PREROUTING", "-i", "wg0", "-d", SyntheticPrefix.String(), "-p", "udp", "-j", "TPROXY", "--on-port", "15002", "--on-ip", "0.0.0.0", "--tproxy-mark", "0x1/0x1"}},
				{"iptables", []string{"-w", "5", "-t", "mangle", "-A", "PREROUTING", "-i", "wg0", "-d", SyntheticPrefix.String(), "-p", "udp", "-j", "TPROXY", "--on-port", "15002", "--on-ip", "0.0.0.0", "--tproxy-mark", "0x1/0x1"}},
				{"ip6tables", []string{"-w", "5", "-t", "mangle", "-C", "PREROUTING", "-i", "wg0", "-d", SyntheticPrefix6.String(), "-p", "udp", "-j", "TPROXY", "--on-port", "15002", "--on-ip", "::", "--tproxy-mark", "0x1/0x1"}},
				{"ip6tables", []string{"-w", "5", "-t", "mangle", "-A", "PREROUTING", "-i", "wg0", "-d", SyntheticPrefix6.String(), "-p", "udp", "-j", "TPROXY", "--on-port", "15002", "--on-ip", "::", "--tproxy-mark", "0x1/0x1"}},
				{"ip", []string{"rule", "add", "fwmark", "0x1/0x1", "lookup", "100"}},
				{"ip", []string{"route", "replace", "local", "100.96.0.0/12", "dev", "lo", "table", "100"}},
				{"ip", []string{"route", "replace", "100.64.0.0/10", "dev", "wg0", "table", "100"}},
				{"ip", []string{"-6", "rule", "add", "fwmark", "0x1/0x1", "lookup", "100"}},
				{"ip", []string{"-6", "route", "replace", "local", "fd7a:5a5e:5::/96", "dev", "lo", "table", "100"}},
				{"ip", []string{"-6", "route", "replace", "fd7a:5a5e::/64", "dev", "wg0", "table", "100"}},
			},
		},
		{
			name:      "empty disables udp tproxy",
			udpListen: "",
			ipv6:      false,
			wantCalls: []natCall{
				{"iptables", []string{"-w", "5", "-t", "nat", "-C", "PREROUTING", "-i", "wg0", "-d", SyntheticPrefix.String(), "-p", "tcp", "-j", "REDIRECT", "--to-ports", "15001"}},
				{"iptables", []string{"-w", "5", "-t", "nat", "-A", "PREROUTING", "-i", "wg0", "-d", SyntheticPrefix.String(), "-p", "tcp", "-j", "REDIRECT", "--to-ports", "15001"}},
			},
		},
		{
			name:      "off disables udp tproxy",
			udpListen: listenOff,
			ipv6:      false,
			wantCalls: []natCall{
				{"iptables", []string{"-w", "5", "-t", "nat", "-C", "PREROUTING", "-i", "wg0", "-d", SyntheticPrefix.String(), "-p", "tcp", "-j", "REDIRECT", "--to-ports", "15001"}},
				{"iptables", []string{"-w", "5", "-t", "nat", "-A", "PREROUTING", "-i", "wg0", "-d", SyntheticPrefix.String(), "-p", "tcp", "-j", "REDIRECT", "--to-ports", "15001"}},
			},
		},
		{
			name:       "ignores file exists on policy routing without warning",
			udpListen:  DefaultZTNAUDPListen,
			fileExists: true,
		},
		{
			name:      "tolerates missing NET_ADMIN and warns once for policy routing",
			udpListen: DefaultZTNAUDPListen,
			ipv6:      true,
			failAll:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logBuf syncBuffer
			fx := newFixtureCfg(t, func(c *Config) {
				c.ZTNAUDPListen = tc.udpListen
				c.Logger = slog.New(slog.NewJSONHandler(&logBuf, nil))
			})
			fx.e.ipv6 = tc.ipv6
			var calls []natCall
			fx.e.natCmd = func(_ context.Context, bin string, args ...string) error {
				calls = append(calls, natCall{bin: bin, args: append([]string(nil), args...)})
				if tc.failAll {
					return errors.New("operation not permitted")
				}
				if tc.fileExists && bin == "ip" {
					return errors.New("RTNETLINK answers: File exists")
				}
				if len(args) >= 5 && args[4] == "-C" {
					return errors.New("rule missing")
				}
				return nil
			}
			if err := fx.e.redirectZTNA(context.Background(), "wg0"); err != nil {
				t.Fatalf("redirectZTNA: %v", err)
			}
			if tc.wantCalls != nil {
				if len(calls) != len(tc.wantCalls) {
					t.Fatalf("got %d calls, want %d:\ngot:  %v\nwant: %v", len(calls), len(tc.wantCalls), calls, tc.wantCalls)
				}
				for i := range tc.wantCalls {
					if calls[i].bin != tc.wantCalls[i].bin || !slices.Equal(calls[i].args, tc.wantCalls[i].args) {
						t.Errorf("call[%d] = (%s, %v), want (%s, %v)", i, calls[i].bin, calls[i].args, tc.wantCalls[i].bin, tc.wantCalls[i].args)
					}
				}
			}
			if tc.fileExists && strings.Contains(logBuf.String(), "policy routing not installed") {
				t.Fatalf("unexpected policy routing warning on File exists: %s", logBuf.String())
			}
			if tc.failAll {
				if got := strings.Count(logBuf.String(), "policy routing not installed"); got != 1 {
					t.Fatalf("expected 1 policy routing warning, got %d in %s", got, logBuf.String())
				}
			}
		})
	}
}

func TestUDPBrokerRoundTripAndFlowKey(t *testing.T) {
	fx := newFixtureCfg(t, func(c *Config) { c.ZTNAUDPListen = DefaultZTNAUDPListen })
	fx.apps = []policy.PrivateApp{
		{
			ID:             "intranet",
			Name:           "Intranet",
			Domains:        []string{"intranet.acme.internal"},
			UDPPorts:       []policy.PortRange{{From: 7}, {From: 53}},
			ConnectorGroup: "default",
		},
	}
	fx.setPeer("d1", 1)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	d := fx.e.reg.get("d1")
	fx.e.reg.mu.Lock()
	_ = fx.e.reg.allocateLocked(d)
	fx.e.reg.mu.Unlock()
	synthIP, _ := fx.e.synth.assign("acme", "intranet.acme.internal", time.Now())

	var opens atomic.Int32
	var gotHeaders sync.Mutex
	var targets, appIDs, devices []string
	conn := http2ServerConnector(t, "c1", udpEchoHTTP2Handler(func(r *http.Request) {
		opens.Add(1)
		gotHeaders.Lock()
		targets = append(targets, r.Header.Get(api.BrokerHeaderTarget))
		appIDs = append(appIDs, r.Header.Get(api.BrokerHeaderApp))
		devices = append(devices, r.Header.Get(api.BrokerHeaderDevice))
		gotHeaders.Unlock()
	}))

	replies := make(chan memReplyPacket, 16)
	ub := fx.e.udp
	ub.pick = func(tenant, group string) []udpConnector {
		if tenant == "acme" && group == "default" {
			return []udpConnector{conn}
		}
		return nil
	}
	ub.openReply = func(_ context.Context, origDst netip.AddrPort) (udpReplySink, error) {
		return &memReplySink{origDst: origDst, ch: replies}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	src1 := netip.AddrPortFrom(d.ip4, 41001)
	src2 := netip.AddrPortFrom(d.ip4, 41002)
	dst := netip.AddrPortFrom(synthIP, 7)

	ub.handleDatagram(ctx, src1, dst, []byte("hello"))
	ub.handleDatagram(ctx, src1, dst, []byte("world!"))
	ub.handleDatagram(ctx, src1, dst, nil) // zero-length datagram
	ub.handleDatagram(ctx, src2, dst, []byte("flow-2"))

	gotByClient := map[netip.AddrPort][][]byte{}
	for range 4 {
		select {
		case pkt := <-replies:
			if pkt.origDst != dst {
				t.Fatalf("reply origDst = %v, want %v", pkt.origDst, dst)
			}
			gotByClient[pkt.client] = append(gotByClient[pkt.client], pkt.payload)
		case <-time.After(3 * time.Second):
			t.Fatal("timeout waiting for udp echo reply")
		}
	}
	if len(gotByClient[src1]) != 3 || string(gotByClient[src1][0]) != "hello" || string(gotByClient[src1][1]) != "world!" || len(gotByClient[src1][2]) != 0 {
		t.Fatalf("flow 1 replies = %q", gotByClient[src1])
	}
	if len(gotByClient[src2]) != 1 || string(gotByClient[src2][0]) != "flow-2" {
		t.Fatalf("flow 2 replies = %q", gotByClient[src2])
	}
	if got := opens.Load(); got != 2 {
		t.Fatalf("stream opens = %d, want 2 (one per flow key)", got)
	}

	// Graceful shutdown drains flows and records them.
	cancel()
	ub.close()

	fx.e.flows.mu.Lock()
	var recs []api.FlowRecord
	for _, r := range fx.e.flows.recs {
		if r.Flow.Protocol == "udp" && r.Decision.Layer == LayerZTNA {
			recs = append(recs, r)
		}
	}
	fx.e.flows.mu.Unlock()
	if len(recs) != 2 {
		t.Fatalf("recorded %d udp flows, want 2: %+v", len(recs), recs)
	}
	var totalOut, totalIn uint64
	for _, r := range recs {
		if r.DeviceID != "d1" || r.Flow.Domain != "intranet.acme.internal" || r.Decision.RuleID != "ztna:intranet" || r.Decision.Action != policy.ActionAllow {
			t.Fatalf("unexpected udp flow record: %+v", r)
		}
		totalOut += r.BytesOut
		totalIn += r.BytesIn
	}
	if totalOut != 17 || totalIn != 17 {
		t.Fatalf("bytes out/in = %d/%d, want 17/17", totalOut, totalIn)
	}

	gotHeaders.Lock()
	if !slices.Equal(targets, []string{"intranet.acme.internal:7", "intranet.acme.internal:7"}) ||
		!slices.Equal(appIDs, []string{"intranet", "intranet"}) ||
		!slices.Equal(devices, []string{"d1", "d1"}) {
		t.Fatalf("headers targets=%v apps=%v devices=%v", targets, appIDs, devices)
	}
	gotHeaders.Unlock()

	if m := metricsText(t, fx.e); !strings.Contains(m, `opensase_edge_ztna_udp_flows_total{result="allowed"} 2`) {
		t.Fatalf("metrics missing allowed udp flow counter:\n%s", m)
	}
}

func TestUDPBrokerFallbackSecondConnector(t *testing.T) {
	fx := newFixtureCfg(t, func(c *Config) { c.ZTNAUDPListen = DefaultZTNAUDPListen })
	fx.apps = []policy.PrivateApp{
		{ID: "intranet", Domains: []string{"intranet.acme.internal"}, UDPPorts: []policy.PortRange{{From: 7}}, ConnectorGroup: "default"},
	}
	fx.setPeer("d1", 1)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	d := fx.e.reg.get("d1")
	fx.e.reg.mu.Lock()
	_ = fx.e.reg.allocateLocked(d)
	fx.e.reg.mu.Unlock()
	synthIP, _ := fx.e.synth.assign("acme", "intranet.acme.internal", time.Now())

	var firstTried atomic.Bool
	broken := fakeUDPConnector{
		connID: "c-broken",
		rt: func(*http.Request) (*http.Response, error) {
			firstTried.Store(true)
			return nil, errors.New("connection reset")
		},
	}
	good := http2ServerConnector(t, "c-good", udpEchoHTTP2Handler(nil))
	replies := make(chan memReplyPacket, 4)

	ub := fx.e.udp
	ub.pick = func(string, string) []udpConnector { return []udpConnector{broken, good} }
	ub.openReply = func(_ context.Context, origDst netip.AddrPort) (udpReplySink, error) {
		return &memReplySink{origDst: origDst, ch: replies}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ub.handleDatagram(ctx, netip.AddrPortFrom(d.ip4, 42000), netip.AddrPortFrom(synthIP, 7), []byte("fallback"))
	select {
	case pkt := <-replies:
		if string(pkt.payload) != "fallback" {
			t.Fatalf("reply = %q, want fallback", pkt.payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for fallback reply")
	}
	if !firstTried.Load() {
		t.Fatal("first connector was not attempted")
	}
	cancel()
	ub.close()
}

func TestUDPBrokerDenyPathsAndRateLimit(t *testing.T) {
	fx := newFixtureCfg(t, func(c *Config) { c.ZTNAUDPListen = DefaultZTNAUDPListen })
	fx.apps = []policy.PrivateApp{
		{ID: "intranet", Domains: []string{"intranet.acme.internal"}, UDPPorts: []policy.PortRange{{From: 7}, {From: 5060}}, ConnectorGroup: "default"},
		{ID: "web", Domains: []string{"web.acme.internal"}, Ports: []policy.PortRange{{From: 80}}, ConnectorGroup: "default"},
	}
	fx.setPeer("d1", 1)
	// Add a tenant rule blocking UDP port 5060.
	fx.cp.mu.Lock()
	env := fx.cp.peers.Devices[0].Snapshot
	snap, err := policy.Verify(&env, map[string]ed25519.PublicKey{fx.kid: fx.sk.Public().(ed25519.PublicKey)})
	if err != nil {
		fx.cp.mu.Unlock()
		t.Fatal(err)
	}
	snap.Version++
	snap.Firewall.Rules = append(snap.Firewall.Rules, policy.Rule{
		ID:       "no-udp-5060",
		Source:   policy.SourceTenant,
		Priority: 5,
		Action:   policy.ActionBlock,
		Match:    policy.Match{Protocols: []string{"udp"}, Ports: []policy.PortRange{{From: 5060}}},
	})
	signed, err := policy.Sign(snap, fx.kid, fx.sk)
	if err != nil {
		fx.cp.mu.Unlock()
		t.Fatal(err)
	}
	fx.cp.peers.Devices[0].Snapshot = *signed
	fx.cp.mu.Unlock()

	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	d := fx.e.reg.get("d1")
	fx.e.reg.mu.Lock()
	_ = fx.e.reg.allocateLocked(d)
	fx.e.reg.mu.Unlock()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	ub := fx.e.udp
	ub.nowFn = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	intraIP, _ := fx.e.synth.assign("acme", "intranet.acme.internal", now)
	webIP, _ := fx.e.synth.assign("acme", "web.acme.internal", now)
	otherIP, _ := fx.e.synth.assign("globex", "intranet.globex.internal", now)
	staleIP, _ := fx.e.synth.assign("acme", "gone.acme.internal", now)

	statusConn := func(code int) udpConnector {
		return fakeUDPConnector{
			connID: "c-" + strconv.Itoa(code),
			rt: func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader("refused"))}, nil
			},
		}
	}

	tests := []struct {
		name     string
		src      netip.AddrPort
		dst      netip.AddrPort
		conns    []udpConnector
		wantRule string
		wantRec  bool
	}{
		{"unknown device", netip.AddrPortFrom(netip.MustParseAddr("100.64.9.9"), 40000), netip.AddrPortFrom(intraIP, 7), nil, "", false},
		{"non-synthetic dst", netip.AddrPortFrom(d.ip4, 40001), netip.AddrPortFrom(netip.MustParseAddr("198.51.100.1"), 7), nil, "", false},
		{"unassigned synth", netip.AddrPortFrom(d.ip4, 40002), netip.AddrPortFrom(netip.MustParseAddr("100.96.88.88"), 7), nil, "ztna:unknown-address", true},
		{"other tenant synth", netip.AddrPortFrom(d.ip4, 40003), netip.AddrPortFrom(otherIP, 7), nil, "ztna:unknown-address", true},
		{"not entitled name", netip.AddrPortFrom(d.ip4, 40004), netip.AddrPortFrom(staleIP, 7), nil, "ztna:not-entitled", true},
		{"tcp-only app", netip.AddrPortFrom(d.ip4, 40005), netip.AddrPortFrom(webIP, 80), nil, "ztna:web:port", true},
		{"wrong udp port", netip.AddrPortFrom(d.ip4, 40006), netip.AddrPortFrom(intraIP, 99), nil, "ztna:intranet:port", true},
		{"tenant rule block", netip.AddrPortFrom(d.ip4, 40007), netip.AddrPortFrom(intraIP, 5060), nil, "no-udp-5060", true},
		{"no connector", netip.AddrPortFrom(d.ip4, 40008), netip.AddrPortFrom(intraIP, 7), nil, "ztna:intranet:no-connector", true},
		{"connector 403", netip.AddrPortFrom(d.ip4, 40009), netip.AddrPortFrom(intraIP, 7), []udpConnector{statusConn(403)}, "ztna:intranet:connector-403", true},
		{"connector 502", netip.AddrPortFrom(d.ip4, 40010), netip.AddrPortFrom(intraIP, 7), []udpConnector{statusConn(502)}, "ztna:intranet:connector-502", true},
	}

	ctx := context.Background()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fx.e.flows.mu.Lock()
			before := len(fx.e.flows.recs)
			fx.e.flows.mu.Unlock()

			ub.pick = func(string, string) []udpConnector { return tc.conns }
			ub.handleDatagram(ctx, tc.src, tc.dst, []byte("x"))
			ub.wg.Wait()

			fx.e.flows.mu.Lock()
			added := append([]api.FlowRecord(nil), fx.e.flows.recs[before:]...)
			fx.e.flows.mu.Unlock()
			if !tc.wantRec {
				if len(added) != 0 {
					t.Fatalf("unexpected flow records: %+v", added)
				}
				return
			}
			if len(added) != 1 || added[0].Decision.RuleID != tc.wantRule || added[0].Flow.Protocol != "udp" || added[0].Decision.Action != policy.ActionBlock {
				t.Fatalf("records = %+v, want 1 block record with rule %q", added, tc.wantRule)
			}
		})
	}

	// Rate limit: repeated denials on the same flow key within 10s produce only 1 flow record.
	rateSrc := netip.AddrPortFrom(d.ip4, 45000)
	rateDst := netip.AddrPortFrom(intraIP, 99)
	fx.e.flows.mu.Lock()
	before := len(fx.e.flows.recs)
	fx.e.flows.mu.Unlock()
	for range 5 {
		ub.handleDatagram(ctx, rateSrc, rateDst, []byte("spam"))
	}
	fx.e.flows.mu.Lock()
	got1 := len(fx.e.flows.recs) - before
	fx.e.flows.mu.Unlock()
	if got1 != 1 {
		t.Fatalf("rate-limited deny records = %d, want 1", got1)
	}
	nowMu.Lock()
	now = now.Add(11 * time.Second)
	nowMu.Unlock()
	ub.handleDatagram(ctx, rateSrc, rateDst, []byte("after-window"))
	fx.e.flows.mu.Lock()
	got2 := len(fx.e.flows.recs) - before
	fx.e.flows.mu.Unlock()
	if got2 != 2 {
		t.Fatalf("after 10s window deny records = %d, want 2", got2)
	}
}

func TestUDPBrokerLimitsAndQueueCap(t *testing.T) {
	fx := newFixtureCfg(t, func(c *Config) { c.ZTNAUDPListen = DefaultZTNAUDPListen })
	fx.apps = []policy.PrivateApp{
		{ID: "intranet", Domains: []string{"intranet.acme.internal"}, UDPPorts: []policy.PortRange{{From: 7}}, ConnectorGroup: "default"},
	}
	fx.setPeer("d1", 1)
	fx.setPeer("d2", 1)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	d1, d2 := fx.e.reg.get("d1"), fx.e.reg.get("d2")
	fx.e.reg.mu.Lock()
	_ = fx.e.reg.allocateLocked(d1)
	_ = fx.e.reg.allocateLocked(d2)
	fx.e.reg.mu.Unlock()
	synthIP, _ := fx.e.synth.assign("acme", "intranet.acme.internal", time.Now())

	ub := fx.e.udp
	if ub.maxPerDevice != 256 || ub.queueCap != 16 {
		t.Fatalf("defaults maxPerDevice=%d queueCap=%d, want 256/16", ub.maxPerDevice, ub.queueCap)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Oversized datagram is dropped immediately.
	ub.handleDatagram(ctx, netip.AddrPortFrom(d1.ip4, 46000), netip.AddrPortFrom(synthIP, 7), make([]byte, api.BrokerMaxDatagram+1))
	if m := metricsText(t, fx.e); !strings.Contains(m, `opensase_edge_ztna_udp_dropped_total{reason="oversized"} 1`) {
		t.Fatalf("missing oversized drop metric:\n%s", m)
	}

	// 2. Queue cap while opening: at most 16 queued, extras dropped with queue_full.
	release := make(chan struct{})
	baseConn := http2ServerConnector(t, "c1", udpEchoHTTP2Handler(nil))
	gatedConn := fakeUDPConnector{
		connID: "c-gated",
		rt: func(r *http.Request) (*http.Response, error) {
			select {
			case <-release:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
			return baseConn.roundTrip(r)
		},
	}
	replies := make(chan memReplyPacket, 32)
	ub.pick = func(string, string) []udpConnector { return []udpConnector{gatedConn} }
	ub.openReply = func(_ context.Context, origDst netip.AddrPort) (udpReplySink, error) {
		return &memReplySink{origDst: origDst, ch: replies}, nil
	}

	srcQ := netip.AddrPortFrom(d1.ip4, 46001)
	dst := netip.AddrPortFrom(synthIP, 7)
	for i := range 20 {
		ub.handleDatagram(ctx, srcQ, dst, []byte("pkt-"+strconv.Itoa(i)))
	}
	close(release)
	for i := range 16 {
		select {
		case pkt := <-replies:
			want := "pkt-" + strconv.Itoa(i)
			if string(pkt.payload) != want {
				t.Fatalf("queued reply[%d] = %q, want %q", i, pkt.payload, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timeout waiting for queued reply %d", i)
		}
	}
	if m := metricsText(t, fx.e); !strings.Contains(m, `opensase_edge_ztna_udp_dropped_total{reason="queue_full"} 4`) {
		t.Fatalf("missing queue_full drop metric:\n%s", m)
	}

	// 3. Per-device concurrent flow limit: set maxPerDevice = 3 (1 flow already open on d1).
	ub.maxPerDevice = 3
	ub.pick = func(string, string) []udpConnector { return []udpConnector{baseConn} }
	ub.handleDatagram(ctx, netip.AddrPortFrom(d1.ip4, 46002), dst, []byte("f2"))
	ub.handleDatagram(ctx, netip.AddrPortFrom(d1.ip4, 46003), dst, []byte("f3"))
	for range 2 {
		select {
		case <-replies:
		case <-time.After(3 * time.Second):
			t.Fatal("timeout waiting for f2/f3")
		}
	}
	// 4th flow on d1 must be rejected with ztna:udp-limit.
	ub.handleDatagram(ctx, netip.AddrPortFrom(d1.ip4, 46004), dst, []byte("over-limit"))
	waitFor(t, func() bool {
		fx.e.flows.mu.Lock()
		defer fx.e.flows.mu.Unlock()
		for _, r := range fx.e.flows.recs {
			if r.DeviceID == "d1" && r.Decision.RuleID == "ztna:udp-limit" && r.Flow.Protocol == "udp" {
				return true
			}
		}
		return false
	})
	if m := metricsText(t, fx.e); !strings.Contains(m, `opensase_edge_ztna_udp_dropped_total{reason="limit"} 1`) {
		t.Fatalf("missing limit drop metric:\n%s", m)
	}

	// Another device (d2) is unaffected by d1's limit.
	ub.handleDatagram(ctx, netip.AddrPortFrom(d2.ip4, 46005), dst, []byte("d2-ok"))
	select {
	case pkt := <-replies:
		if string(pkt.payload) != "d2-ok" {
			t.Fatalf("d2 reply = %q, want d2-ok", pkt.payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for d2 reply")
	}

	cancel()
	ub.close()
}

func TestUDPBrokerIdleExpiry(t *testing.T) {
	fx := newFixtureCfg(t, func(c *Config) { c.ZTNAUDPListen = DefaultZTNAUDPListen })
	fx.apps = []policy.PrivateApp{
		{ID: "intranet", Domains: []string{"intranet.acme.internal"}, UDPPorts: []policy.PortRange{{From: 7}, {From: 53}}, ConnectorGroup: "default"},
	}
	fx.setPeer("d1", 1)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	d := fx.e.reg.get("d1")
	fx.e.reg.mu.Lock()
	_ = fx.e.reg.allocateLocked(d)
	fx.e.reg.mu.Unlock()
	synthIP, _ := fx.e.synth.assign("acme", "intranet.acme.internal", time.Now())

	conn := http2ServerConnector(t, "c1", udpEchoHTTP2Handler(nil))
	replies := make(chan memReplyPacket, 8)
	ub := fx.e.udp
	ub.idle = 200 * time.Millisecond
	ub.dnsIdle = 60 * time.Millisecond
	ub.janitorTick = 15 * time.Millisecond
	ub.pick = func(string, string) []udpConnector { return []udpConnector{conn} }
	ub.openReply = func(_ context.Context, origDst netip.AddrPort) (udpReplySink, error) {
		return &memReplySink{origDst: origDst, ch: replies}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ub.runJanitor(ctx)

	ub.handleDatagram(ctx, netip.AddrPortFrom(d.ip4, 47001), netip.AddrPortFrom(synthIP, 53), []byte("dns"))
	ub.handleDatagram(ctx, netip.AddrPortFrom(d.ip4, 47002), netip.AddrPortFrom(synthIP, 7), []byte("app"))
	for range 2 {
		select {
		case <-replies:
		case <-time.After(3 * time.Second):
			t.Fatal("timeout waiting for echo replies")
		}
	}

	// Port 53 flow must expire first.
	waitFor(t, func() bool {
		fx.e.flows.mu.Lock()
		defer fx.e.flows.mu.Unlock()
		for _, r := range fx.e.flows.recs {
			if r.Flow.Protocol == "udp" && r.Flow.DstPort == 53 {
				return true
			}
		}
		return false
	})
	// Port 7 flow expires after its longer idle timeout; table becomes empty.
	waitFor(t, func() bool {
		ub.mu.Lock()
		defer ub.mu.Unlock()
		return len(ub.flows) == 0 && len(ub.byDevice) == 0
	})
	fx.e.flows.mu.Lock()
	var saw53, saw7 bool
	for _, r := range fx.e.flows.recs {
		if r.Flow.Protocol == "udp" && r.Decision.RuleID == "ztna:intranet" {
			if r.Flow.DstPort == 53 {
				saw53 = true
			}
			if r.Flow.DstPort == 7 {
				saw7 = true
			}
		}
	}
	fx.e.flows.mu.Unlock()
	if !saw53 || !saw7 {
		t.Fatalf("missing expired flow records: saw53=%v saw7=%v", saw53, saw7)
	}
}

func TestUDPBrokerFilterExemption(t *testing.T) {
	fx := newFixtureCfg(t, func(c *Config) { c.ZTNAUDPListen = DefaultZTNAUDPListen })
	fx.apps = []policy.PrivateApp{
		{ID: "intranet", Domains: []string{"intranet.acme.internal"}, Ports: []policy.PortRange{{From: 80}}, UDPPorts: []policy.PortRange{{From: 7}}, ConnectorGroup: "default"},
		{ID: "web", Domains: []string{"web.acme.internal"}, Ports: []policy.PortRange{{From: 80}}, ConnectorGroup: "default"},
	}
	fx.setPeer("d1", 1)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	d := fx.e.reg.get("d1")
	fx.e.reg.mu.Lock()
	_ = fx.e.reg.allocateLocked(d)
	fx.e.reg.mu.Unlock()
	me := d.ip4.String()
	now := time.Now()
	intraIP, _ := fx.e.synth.assign("acme", "intranet.acme.internal", now)
	webIP, _ := fx.e.synth.assign("acme", "web.acme.internal", now)

	ft := newFakeTUN()
	f := newFilter(ft, fx.e)
	defer f.Close()
	rd := startReader(f)

	write := func(pkt []byte) bool {
		before := ft.nWrites()
		if _, err := f.Write([][]byte{pkt}, 0); err != nil {
			t.Fatal(err)
		}
		return ft.nWrites() > before
	}

	if !write(ipv4(me, intraIP.String(), packet.ProtoUDP, udpDgram(48001, 7))) {
		t.Fatal("udp to udp-enabled private app dropped by filter")
	}
	// Reply sourced from the synthetic address passes back to the device.
	ft.in <- ipv4(intraIP.String(), me, packet.ProtoUDP, udpDgram(7, 48001))
	if _, ok := readOne(t, rd); !ok {
		t.Fatal("udp reply from synthetic address dropped by filter")
	}
	// TCP-only private app stays blocked with ztna:tcp-only.
	if write(ipv4(me, webIP.String(), packet.ProtoUDP, udpDgram(48002, 80))) {
		t.Fatal("udp to tcp-only private app passed filter")
	}
	if _, ok := readOne(t, rd); !ok {
		t.Fatal("no icmp unreachable for udp to tcp-only app")
	}
	// Unassigned synthetic address stays blocked with ztna:unknown-address.
	if write(ipv4(me, "100.96.77.77", packet.ProtoUDP, udpDgram(48003, 7))) {
		t.Fatal("udp to unassigned synthetic address passed filter")
	}
	if _, ok := readOne(t, rd); !ok {
		t.Fatal("no icmp unreachable for udp to unknown synthetic address")
	}
}

func TestUDPBrokerWithRealConnector(t *testing.T) {
	// Local UDP echo backend.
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
	echoPort := uint16(pc.LocalAddr().(*net.UDPAddr).Port)

	fx := newFixtureCfg(t, func(c *Config) { c.ZTNAUDPListen = DefaultZTNAUDPListen })
	apps := []policy.PrivateApp{
		{ID: "intranet", Domains: []string{"intranet.acme.internal"}, UDPPorts: []policy.PortRange{{From: echoPort}}, ConnectorGroup: "default"},
	}
	fx.apps = apps
	fx.setPeer("d1", 1)
	fx.cp.mu.Lock()
	fx.cp.peers.Connectors = []api.EdgeConnector{{ConnectorID: "c1", TenantID: "acme", Group: "default"}}
	fx.cp.mu.Unlock()
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	d := fx.e.reg.get("d1")
	fx.e.reg.mu.Lock()
	_ = fx.e.reg.allocateLocked(d)
	fx.e.reg.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go fx.e.serveConnectors(ctx, ln)

	cert := fx.connectorCert("acme", "c1")
	pool := x509.NewCertPool()
	pool.AddCert(fx.auth.Root.Cert)
	link := &connector.Link{
		Edge: api.EdgeInfo{ID: "edge-1", BrokerAddr: ln.Addr().String()},
		TLS:  connector.EdgeTLSConfig(pool, func() *tls.Certificate { return &cert }, "edge-1", "localhost"),
		Handler: &connector.DialHandler{
			Apps:          func() []policy.PrivateApp { return apps },
			Resolver:      stubResolver{},
			AllowLoopback: true,
			Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	go link.Run(ctx)
	waitFor(t, func() bool { return slices.Equal(fx.e.hub.liveIDs(), []string{"c1"}) })

	replies := make(chan memReplyPacket, 4)
	fx.e.udp.openReply = func(_ context.Context, origDst netip.AddrPort) (udpReplySink, error) {
		return &memReplySink{origDst: origDst, ch: replies}, nil
	}
	synthIP, _ := fx.e.synth.assign("acme", "intranet.acme.internal", time.Now())

	src := netip.AddrPortFrom(d.ip4, 49000)
	dst := netip.AddrPortFrom(synthIP, echoPort)
	fx.e.udp.handleDatagram(ctx, src, dst, []byte("hello over real connector"))
	select {
	case pkt := <-replies:
		if string(pkt.payload) != "hello over real connector" || pkt.origDst != dst || pkt.client != src {
			t.Fatalf("unexpected reply: %+v", pkt)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for real connector udp echo")
	}

	cancel()
	fx.e.udp.close()
	waitFor(t, func() bool {
		fx.e.flows.mu.Lock()
		defer fx.e.flows.mu.Unlock()
		for _, r := range fx.e.flows.recs {
			if r.Flow.Protocol == "udp" && r.Decision.RuleID == "ztna:intranet" && r.BytesOut == 25 && r.BytesIn == 25 {
				return true
			}
		}
		return false
	})
}
