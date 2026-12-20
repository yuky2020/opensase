package edge

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/yuky2020/opensase/internal/udpframe"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pqsession"
)

// fakeNode is an isolation node's HTTP/2 client side, attached to a hub.
type fakeNode struct {
	t    *testing.T
	cc   *http2.ClientConn //nolint:staticcheck // SA1019: wraps a test pipe
	nc   net.Conn
	cmds chan api.IsolationCommand
}

func newFakeNodeOnConn(t *testing.T, nc net.Conn) (*fakeNode, error) {
	t.Helper()
	cc, err := (&http2.Transport{}).NewClientConn(nc) //nolint:staticcheck // SA1019: see fakeNode.cc
	if err != nil {
		return nil, err
	}
	n := &fakeNode{t: t, cc: cc, nc: nc, cmds: make(chan api.IsolationCommand, 16)}
	t.Cleanup(func() { _ = cc.Close(); _ = nc.Close() })
	return n, nil
}

// attachNode serves a node link on a pipe and posts the attach hello.
func attachNode(t *testing.T, h *isolationHub, id string, hello api.IsolationHello) *fakeNode {
	t.Helper()
	srv, cli := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go h.serveNode(ctx, srv, id, "1", time.Now().Add(time.Hour))
	n, err := newFakeNodeOnConn(t, cli)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.attach(hello); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return h.attached(id) })
	return n
}

func (n *fakeNode) attach(hello api.IsolationHello) error {
	b, _ := json.Marshal(hello)
	req, _ := http.NewRequest(http.MethodPost, "https://edge/v1/isolation/attach", bytes.NewReader(b))
	resp, err := n.cc.RoundTrip(req)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return errors.New(resp.Status)
	}
	go func() {
		defer resp.Body.Close()
		dec := json.NewDecoder(resp.Body)
		for {
			var c api.IsolationCommand
			if dec.Decode(&c) != nil {
				return
			}
			n.cmds <- c
		}
	}()
	return nil
}

func (n *fakeNode) post(path string, body any) int {
	n.t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, "https://edge"+path, bytes.NewReader(b))
	resp, err := n.cc.RoundTrip(req)
	if err != nil {
		n.t.Fatalf("POST %s: %v", path, err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (n *fakeNode) cmd() api.IsolationCommand {
	n.t.Helper()
	select {
	case c := <-n.cmds:
		return c
	case <-time.After(5 * time.Second):
		n.t.Fatal("no command from the Edge")
		return api.IsolationCommand{}
	}
}

// answerNext answers the next start command with sdp.
func (n *fakeNode) answerNext(sdp string) api.IsolationCommand {
	c := n.cmd()
	if c.Op != "start" {
		n.t.Fatalf("command %+v", c)
	}
	if code := n.post("/v1/isolation/sessions/"+c.SessionID+"/answer", api.IsolationAnswer{SDP: sdp}); code != http.StatusNoContent {
		n.t.Fatalf("answer: %d", code)
	}
	return c
}

type endLog struct {
	mu   sync.Mutex
	ends map[string]string // session -> reason
}

func (l *endLog) get(id string) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.ends[id]
	return r, ok
}

func newTestHub(t *testing.T, nodes ...string) (*isolationHub, *endLog) {
	t.Helper()
	base := 42000 + uint16(time.Now().UnixNano()%300)*10
	h := newIsolationHub(slog.New(slog.NewTextHandler(io.Discard, nil)), newMediaRelay(netip.MustParseAddr("127.0.0.1"), base, base+9))
	var allowed []api.EdgeIsolationNode
	for _, id := range nodes {
		allowed = append(allowed, api.EdgeIsolationNode{NodeID: id, Name: id, CertSerial: "1"})
	}
	h.setAllowed(allowed, time.Minute)
	l := &endLog{ends: map[string]string{}}
	h.onEnd = func(s *isoSession, reason string) {
		l.mu.Lock()
		l.ends[s.id] = reason
		l.mu.Unlock()
	}
	t.Cleanup(h.closeAll)
	return h, l
}

var devA = netip.MustParseAddr("127.0.0.2")

func startCmd(tenant, device string) api.IsolationCommand {
	return api.IsolationCommand{Tenant: tenant, DeviceID: device, URL: "https://example.com/", Offer: "offer", Width: 800, Height: 600}
}

// startAsync runs start in a goroutine.
func startAsync(h *isolationHub, cmd api.IsolationCommand) chan [3]any {
	ch := make(chan [3]any, 1)
	go func() {
		id, ans, err := h.start(context.Background(), cmd, devA, "isolate:url:iso", "example.com")
		ch <- [3]any{id, ans, err}
	}()
	return ch
}

func wait3(t *testing.T, ch chan [3]any) (string, string, error) {
	t.Helper()
	select {
	case r := <-ch:
		err, _ := r[2].(error)
		return r[0].(string), r[1].(string), err
	case <-time.After(10 * time.Second):
		t.Fatal("start did not return")
		return "", "", nil
	}
}

func TestIsolationHubDispatch(t *testing.T) {
	h, ends := newTestHub(t, "n1", "n2")
	n1 := attachNode(t, h, "n1", api.IsolationHello{Slots: 4, Free: 2, Version: "1.1.0"})
	n2 := attachNode(t, h, "n2", api.IsolationHello{Slots: 4, Free: 1})

	// The least loaded node (most free slots) gets the session.
	ch := startAsync(h, startCmd("acme", "d1"))
	c := n1.answerNext("answer-1")
	id, ans, err := wait3(t, ch)
	if err != nil || ans != "answer-1" || id != c.SessionID {
		t.Fatalf("start: %q %q %v", id, ans, err)
	}
	if !strings.HasPrefix(c.Candidate, "127.0.0.1:") || c.Tenant != "acme" || c.DeviceID != "d1" || c.Offer != "offer" || c.Width != 800 {
		t.Fatalf("command %+v", c)
	}
	port := h.relay.sessionPort(id)
	if port == 0 || !h.relay.permits(port, devA) {
		t.Fatal("relay port not open for the device")
	}

	// The media stream carries the device's datagrams to the node.
	pr, pw := io.Pipe()
	req, _ := http.NewRequest(http.MethodPost, "https://edge/v1/isolation/sessions/"+id+"/media", pr)
	resp, err := n1.cc.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("media: %v %v", resp, err)
	}
	dev := relayPeer(t, "127.0.0.2")
	relayAddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port))
	buf := make([]byte, 2048)
	got := make(chan string, 1)
	go func() {
		n, err := udpframe.ReadDatagram(resp.Body, buf)
		if err == nil {
			got <- string(buf[:n])
		}
	}()
	// Retry: the media stream attaches asynchronously.
	deadline := time.After(5 * time.Second)
	for done := false; !done; {
		_, _ = dev.WriteToUDP([]byte("stun"), relayAddr)
		select {
		case s := <-got:
			if s != "stun" {
				t.Fatalf("node got %q", s)
			}
			done = true
		case <-time.After(50 * time.Millisecond):
		case <-deadline:
			t.Fatal("datagram never reached the node")
		}
	}
	if err := udpframe.WriteDatagram(pw, []byte("video")); err != nil {
		t.Fatal(err)
	}
	_ = dev.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := dev.Read(buf); err != nil || string(buf[:n]) != "video" {
		t.Fatalf("device got %q %v", buf[:n], err)
	}

	// Unknown session paths are 404; another node cannot answer for n1's session.
	if code := n2.post("/v1/isolation/sessions/"+id+"/answer", api.IsolationAnswer{SDP: "x"}); code != http.StatusNotFound {
		t.Fatalf("foreign answer: %d", code)
	}
	if code := n1.post("/v1/isolation/sessions/ghost/ended", api.IsolationEnded{Reason: "idle"}); code != http.StatusNotFound {
		t.Fatalf("unknown ended: %d", code)
	}

	// Reports carry the node state and this Edge's sessions per tenant.
	reps := h.reports()
	if len(reps) != 2 {
		t.Fatalf("reports %+v", reps)
	}
	for _, r := range reps {
		if r.NodeID == "n1" && (r.Slots != 4 || r.Version != "1.1.0" || r.PerTenant["acme"] != 1) {
			t.Fatalf("n1 report %+v", r)
		}
	}

	// The node ends the session: slots and ports are freed.
	if code := n1.post("/v1/isolation/sessions/"+id+"/ended", api.IsolationEnded{Reason: "idle"}); code != http.StatusNoContent {
		t.Fatalf("ended: %d", code)
	}
	if r, ok := ends.get(id); !ok || r != "idle" {
		t.Fatalf("end reason %q %v", r, ok)
	}
	if h.relay.count() != 0 || h.sessionCount() != 0 {
		t.Fatal("session not freed")
	}
	_ = pw.Close()
	_ = n2
}

func TestIsolationHubNoCapacity(t *testing.T) {
	h, _ := newTestHub(t, "n1")
	if _, _, err := h.start(context.Background(), startCmd("acme", "d1"), devA, "r", "example.com"); !errors.Is(err, errNoCapacity) {
		t.Fatalf("no node: %v", err)
	}
	n1 := attachNode(t, h, "n1", api.IsolationHello{Slots: 1, Free: 1})
	ch := startAsync(h, startCmd("acme", "d1"))
	n1.answerNext("a")
	if _, _, err := wait3(t, ch); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.start(context.Background(), startCmd("acme", "d1"), devA, "r", "example.com"); !errors.Is(err, errNoCapacity) {
		t.Fatalf("full: %v", err)
	}
}

func TestIsolationHubFairness(t *testing.T) {
	for _, bRefused := range []bool{true, false} {
		h, _ := newTestHub(t, "n1")
		now := time.Now()
		h.now = func() time.Time { return now }
		n1 := attachNode(t, h, "n1", api.IsolationHello{Slots: 2, Free: 2})
		ch := startAsync(h, startCmd("a", "d1"))
		n1.answerNext("x")
		if _, _, err := wait3(t, ch); err != nil {
			t.Fatal(err)
		}
		if bRefused {
			// The node is momentarily full: tenant b is refused.
			if code := n1.post("/v1/isolation/capacity", api.IsolationHello{Slots: 2, Free: 0}); code != http.StatusNoContent {
				t.Fatalf("capacity %d", code)
			}
			if _, _, err := h.start(context.Background(), startCmd("b", "d2"), devA, "r", "example.com"); !errors.Is(err, errNoCapacity) {
				t.Fatalf("b: %v", err)
			}
			n1.post("/v1/isolation/capacity", api.IsolationHello{Slots: 2, Free: 1})
			if _, _, err := h.start(context.Background(), startCmd("a", "d1"), devA, "r", "example.com"); !errors.Is(err, errNoCapacity) {
				t.Fatalf("a's second session with b waiting: %v", err)
			}
			// 60 s later b's refusal no longer counts.
			now = now.Add(61 * time.Second)
		}
		ch = startAsync(h, startCmd("a", "d1"))
		n1.answerNext("y")
		if _, _, err := wait3(t, ch); err != nil {
			t.Fatalf("bRefused=%v: a's second session: %v", bRefused, err)
		}
	}
}

func TestIsolationHubAnswerTimeout(t *testing.T) {
	h, ends := newTestHub(t, "n1")
	h.answerTimeout = 200 * time.Millisecond
	n1 := attachNode(t, h, "n1", api.IsolationHello{Slots: 1, Free: 1})
	ch := startAsync(h, startCmd("acme", "d1"))
	c := n1.cmd()
	id, _, err := wait3(t, ch)
	if !errors.Is(err, errAnswerTimeout) {
		t.Fatalf("err %v", err)
	}
	stop := n1.cmd()
	if stop.Op != "stop" || stop.SessionID != c.SessionID || stop.Reason != "answer-timeout" {
		t.Fatalf("stop %+v", stop)
	}
	if r, _ := ends.get(c.SessionID); r != "answer-timeout" || h.relay.count() != 0 || h.sessionCount() != 0 {
		t.Fatalf("not cleaned up: %q", r)
	}
	// A late answer is 404.
	if code := n1.post("/v1/isolation/sessions/"+c.SessionID+"/answer", api.IsolationAnswer{SDP: "late"}); code != http.StatusNotFound {
		t.Fatalf("late answer %d", code)
	}
	_ = id
}

func TestIsolationHubNodeLost(t *testing.T) {
	h, ends := newTestHub(t, "n1")
	n1 := attachNode(t, h, "n1", api.IsolationHello{Slots: 2, Free: 2})
	ch := startAsync(h, startCmd("acme", "d1"))
	n1.answerNext("a")
	id, _, err := wait3(t, ch)
	if err != nil {
		t.Fatal(err)
	}
	_ = n1.nc.Close()
	waitFor(t, func() bool { r, _ := ends.get(id); return r == "node-lost" })
	if h.relay.count() != 0 || h.sessionCount() != 0 || len(h.reports()) != 0 {
		t.Fatal("node state kept after the link dropped")
	}
	if _, _, err := h.start(context.Background(), startCmd("acme", "d1"), devA, "r", "example.com"); !errors.Is(err, errNoCapacity) {
		t.Fatalf("after node lost: %v", err)
	}
}

func TestIsolationHubRevokeAndReap(t *testing.T) {
	h, ends := newTestHub(t, "n1")
	n1 := attachNode(t, h, "n1", api.IsolationHello{Slots: 2, Free: 2})
	ch := startAsync(h, startCmd("acme", "d1"))
	n1.answerNext("a")
	id, _, _ := wait3(t, ch)
	ch = startAsync(h, startCmd("acme", "d2"))
	n1.answerNext("b")
	id2, _, _ := wait3(t, ch)

	// d1 is no longer connected to the Edge: its session ends, d2's stays.
	h.reap(func(dev string) bool { return dev == "d2" })
	if r, _ := ends.get(id); r != "device-disconnected" {
		t.Fatalf("reap: %q", r)
	}
	if s := n1.cmd(); s.Op != "stop" || s.SessionID != id || s.Reason != "device-disconnected" {
		t.Fatalf("stop %+v", s)
	}
	if _, ok := ends.get(id2); ok {
		t.Fatal("live device's session ended")
	}
	// The node leaves the peer feed: link closed, sessions end.
	h.setAllowed(nil, time.Minute)
	waitFor(t, func() bool { r, _ := ends.get(id2); return r == "node-lost" })
}

// nodeCert issues an isolation node certificate from the fixture's root.
func (fx *fixture) nodeCert(id string) tls.Certificate {
	fx.t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	chain, _, err := fx.auth.Root.SignIsolationNodeCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), id, time.Hour)
	if err != nil {
		fx.t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	c, err := tls.X509KeyPair(chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
	if err != nil {
		fx.t.Fatal(err)
	}
	return c
}

// TestIsolationHubAdmission dials the Edge broker listener as an isolation node.
func TestIsolationHubAdmission(t *testing.T) {
	fx := newFixtureCfg(t, func(c *Config) { c.InspectListen = "127.0.0.1:0" })
	good := fx.nodeCert("n1")
	stale := fx.nodeCert("n1") // same node, another (superseded) serial
	other := fx.nodeCert("n2")
	fx.cp.mu.Lock()
	fx.cp.peers.IsolationNodes = []api.EdgeIsolationNode{{NodeID: "n1", Name: "n1", CertSerial: good.Leaf.SerialNumber.String()}}
	fx.cp.mu.Unlock()
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.e.minSync = 0 // on-demand syncs return at once: the feed above is final
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go fx.e.serveConnectors(ctx, ln)
	pool := x509.NewCertPool()
	pool.AddCert(fx.auth.Root.Cert)

	try := func(cert tls.Certificate, alpn string) error {
		cfg := pqsession.Harden(&tls.Config{
			Certificates: []tls.Certificate{cert}, RootCAs: pool, ServerName: "localhost", NextProtos: []string{alpn},
		})
		tc, err := tls.Dial("tcp", ln.Addr().String(), cfg)
		if err != nil {
			return err
		}
		n, err := newFakeNodeOnConn(t, tc)
		if err != nil {
			return err
		}
		return n.attach(api.IsolationHello{Slots: 1, Free: 1})
	}
	connector := fx.connectorCert("acme", "c1")
	for name, tc := range map[string]struct {
		cert tls.Certificate
		alpn string
	}{
		"not in the feed":             {other, api.IsolationALPN},
		"superseded serial":           {stale, api.IsolationALPN},
		"broker ALPN":                 {good, api.BrokerALPN},
		"connector on isolation ALPN": {connector, api.IsolationALPN},
	} {
		if err := try(tc.cert, tc.alpn); err == nil {
			t.Errorf("%s: admitted", name)
		}
	}
	if err := try(good, api.IsolationALPN); err != nil {
		t.Fatalf("allowed node refused: %v", err)
	}
	waitFor(t, func() bool { return fx.e.iso.attached("n1") })
}

// TestIsolationViewerSession drives the viewer endpoints through the inspection proxy.
func TestIsolationViewerSession(t *testing.T) {
	z := newInspectFixtureH2(t, isolateWeb, false)
	base := 43000 + uint16(time.Now().UnixNano()%300)*10
	z.e.iso.relay = newMediaRelay(netip.MustParseAddr("127.0.0.1"), base, base+9)
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{ServerName: "example.com", RootCAs: z.root, MinVersion: tls.VersionTLS12},
		DialContext:     func(context.Context, string, string) (net.Conn, error) { return z.dial(), nil },
	}
	t.Cleanup(tr.CloseIdleConnections)
	do := func(method, path string, hdr map[string]string, body string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, "https://example.com"+path, strings.NewReader(body))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	ticket := func() string {
		t.Helper()
		_, body := do("GET", "/news", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}, "")
		m := metaTicket.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("no ticket in %q", body)
		}
		return m[1]
	}
	session := func(tk string) (int, string) {
		b, _ := json.Marshal(map[string]any{"ticket": tk, "offer": "v=0", "width": 1280, "height": 720})
		return do("POST", "/.opensase/isolate/session", map[string]string{"Content-Type": "application/json"}, string(b))
	}
	flowRule := func(rule string) bool {
		z.e.flows.mu.Lock()
		defer z.e.flows.mu.Unlock()
		for _, r := range z.e.flows.recs {
			if r.Decision.RuleID == rule {
				return true
			}
		}
		return false
	}

	// No node: 503 and a flow record.
	if code, _ := session(ticket()); code != http.StatusServiceUnavailable {
		t.Fatalf("no capacity: %d", code)
	}
	if !flowRule("isolate:no-capacity") {
		t.Fatal("no isolate:no-capacity flow record")
	}
	// A bad or reused ticket: 403.
	tk := ticket()
	if code, _ := session(tk + "x"); code != http.StatusForbidden {
		t.Fatalf("bad ticket: %d", code)
	}

	z.e.iso.setAllowed([]api.EdgeIsolationNode{{NodeID: "n1", CertSerial: "1"}}, time.Minute)
	n1 := attachNode(t, z.e.iso, "n1", api.IsolationHello{Slots: 2, Free: 2})
	got := make(chan api.IsolationCommand, 1)
	go func() { got <- n1.answerNext("v=0 answer") }()
	code, body := session(tk)
	if code != http.StatusOK {
		t.Fatalf("session: %d %q", code, body)
	}
	var out struct{ Session, Answer string }
	if err := json.Unmarshal([]byte(body), &out); err != nil || out.Answer != "v=0 answer" || out.Session == "" {
		t.Fatalf("reply %q %v", body, err)
	}
	c := <-got
	if c.URL != "https://example.com/news" || c.DeviceID != "d1" || c.Tenant != "acme" || c.Width != 1280 || c.Height != 720 {
		t.Fatalf("command %+v", c)
	}
	// The start carries the tenant's inspection root, the one the device trusts (#143).
	blk, _ := pem.Decode([]byte(c.InspectionRoot))
	if blk == nil {
		t.Fatalf("no inspection root in the start command: %q", c.InspectionRoot)
	}
	rootCert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || !rootCert.IsCA {
		t.Fatalf("inspection root: %v", err)
	}
	if _, err := rootCert.Verify(x509.VerifyOptions{Roots: z.root}); err != nil {
		t.Fatalf("inspection root is not the tenant's: %v", err)
	}
	if code, _ := session(tk); code != http.StatusForbidden {
		t.Fatalf("ticket reused: %d", code)
	}

	// The viewer closes: the node is told and the session is recorded with its rule.
	if code, _ := do("POST", "/.opensase/isolate/end", nil, `{"session":"`+out.Session+`"}`); code != http.StatusNoContent {
		t.Fatalf("end: %d", code)
	}
	if s := n1.cmd(); s.Op != "stop" || s.SessionID != out.Session || s.Reason != "viewer-closed" {
		t.Fatalf("stop %+v", s)
	}
	if !flowRule("isolate:url:iso") || z.e.iso.sessionCount() != 0 {
		t.Fatal("session not ended and recorded")
	}
	if n := z.hits.Load(); n != 0 {
		t.Fatalf("%d requests reached the isolated site", n)
	}
}

// TestScopePeersKeepsIsolationNodes: a single-tenant (Private) Edge keeps the isolation nodes
// the Control Plane assigned to it; they belong to the deployment, not to a tenant.
func TestScopePeersKeepsIsolationNodes(t *testing.T) {
	e := &Edge{cfg: Config{TenantID: "acme"}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	in := api.EdgePeers{IsolationNodes: []api.EdgeIsolationNode{{NodeID: "n1", CertSerial: "7"}}}
	if out := e.scopePeers(in); len(out.IsolationNodes) != 1 || out.IsolationNodes[0].NodeID != "n1" {
		t.Fatalf("scoped feed %+v", out.IsolationNodes)
	}
}

// T31: a device has at most one session waiting for its answer and two open.
func TestIsolationHubDeviceLimit(t *testing.T) {
	h, _ := newTestHub(t, "n1")
	n1 := attachNode(t, h, "n1", api.IsolationHello{Slots: 8, Free: 8})
	start := func(device string) error {
		_, _, err := h.start(context.Background(), startCmd("acme", device), devA, "r", "example.com")
		return err
	}

	// d1's first session is waiting for its answer: a second one is refused.
	ch := startAsync(h, startCmd("acme", "d1"))
	first := n1.cmd()
	if err := start("d1"); !errors.Is(err, errDeviceLimit) {
		t.Fatalf("second while pending: %v", err)
	}
	if code := n1.post("/v1/isolation/sessions/"+first.SessionID+"/answer", api.IsolationAnswer{SDP: "a"}); code != http.StatusNoContent {
		t.Fatalf("answer %d", code)
	}
	if _, _, err := wait3(t, ch); err != nil {
		t.Fatal(err)
	}

	// Answered: a second session is allowed, a third is not.
	ch = startAsync(h, startCmd("acme", "d1"))
	n1.answerNext("b")
	if _, _, err := wait3(t, ch); err != nil {
		t.Fatal(err)
	}
	if err := start("d1"); !errors.Is(err, errDeviceLimit) {
		t.Fatalf("third: %v", err)
	}

	// Another device, or the same device ID in another tenant, is not limited by d1.
	for _, cmd := range []api.IsolationCommand{startCmd("acme", "d2"), startCmd("globex", "d1")} {
		ch = startAsync(h, cmd)
		n1.answerNext("c")
		if _, _, err := wait3(t, ch); err != nil {
			t.Fatalf("%s/%s: %v", cmd.Tenant, cmd.DeviceID, err)
		}
	}

	// Once one of d1's sessions ends, d1 may start another.
	h.end(first.SessionID, "viewer-closed", false)
	ch = startAsync(h, startCmd("acme", "d1"))
	n1.answerNext("d")
	if _, _, err := wait3(t, ch); err != nil {
		t.Fatalf("after end: %v", err)
	}
}
