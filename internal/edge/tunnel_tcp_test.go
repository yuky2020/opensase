package edge

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	wgconn "golang.zx2c4.com/wireguard/conn"

	"github.com/yuky2020/opensase/internal/wgtls"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/pqsession"
)

// fakeUDPBind is a UDP bind with no sockets: receive blocks until Close, Send records.
type fakeUDPBind struct {
	mu     sync.Mutex
	sent   [][]byte
	closed chan struct{}
}

func (f *fakeUDPBind) Open(uint16) ([]wgconn.ReceiveFunc, uint16, error) {
	f.mu.Lock()
	ch := make(chan struct{})
	f.closed = ch
	f.mu.Unlock()
	return []wgconn.ReceiveFunc{func([][]byte, []int, []wgconn.Endpoint) (int, error) {
		<-ch
		return 0, net.ErrClosed
	}}, 51820, nil
}

func (f *fakeUDPBind) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed != nil {
		close(f.closed)
		f.closed = nil
	}
	return nil
}

func (f *fakeUDPBind) Send(bufs [][]byte, _ wgconn.Endpoint) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, b := range bufs {
		f.sent = append(f.sent, bytes.Clone(b))
	}
	return nil
}

func (f *fakeUDPBind) SetMark(uint32) error { return nil }
func (f *fakeUDPBind) ParseEndpoint(s string) (wgconn.Endpoint, error) {
	return wgconn.NewStdNetBind().ParseEndpoint(s)
}
func (f *fakeUDPBind) BatchSize() int { return 1 }

// recvOne calls the bind's TCP receive function (the last one) once.
func recvOne(t *testing.T, fn wgconn.ReceiveFunc) ([]byte, wgconn.Endpoint, error) {
	t.Helper()
	type res struct {
		p   []byte
		ep  wgconn.Endpoint
		err error
	}
	ch := make(chan res, 1)
	go func() {
		bufs, sizes, eps := [][]byte{make([]byte, wgtls.MaxFrame)}, make([]int, 1), make([]wgconn.Endpoint, 1)
		n, err := fn(bufs, sizes, eps)
		if err != nil || n == 0 {
			ch <- res{err: err}
			return
		}
		ch <- res{p: bufs[0][:sizes[0]], ep: eps[0]}
	}()
	select {
	case r := <-ch:
		return r.p, r.ep, r.err
	case <-time.After(5 * time.Second):
		t.Fatal("no packet from the TCP receive function")
		return nil, nil, nil
	}
}

func TestEdgeBindSendRouting(t *testing.T) {
	udp := &fakeUDPBind{}
	b := newEdgeBind(udp)
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	a, c := net.Pipe()
	ep := wgtls.NewEndpoint(a)
	defer ep.Close()
	go func() { _ = b.Send([][]byte{{1, 2, 3}}, ep) }()
	buf := make([]byte, 16)
	if n, err := wgtls.ReadFrame(c, buf); err != nil || !bytes.Equal(buf[:n], []byte{1, 2, 3}) {
		t.Fatalf("TCP send: %v %x", err, buf[:n])
	}
	uep, _ := b.ParseEndpoint("192.0.2.1:51820")
	if err := b.Send([][]byte{{9}}, uep); err != nil {
		t.Fatal(err)
	}
	if len(udp.sent) != 1 || udp.sent[0][0] != 9 {
		t.Fatalf("UDP send: %v", udp.sent)
	}
}

func TestEdgeBindCloseAndReopen(t *testing.T) {
	b := newEdgeBind(&fakeUDPBind{})
	fns, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	a, c := net.Pipe()
	defer c.Close()
	ep := wgtls.NewEndpoint(a)
	defer ep.Close()
	if !b.deliver(ep, []byte{7}) {
		t.Fatal("deliver on open bind failed")
	}
	if p, got, err := recvOne(t, fns[len(fns)-1]); err != nil || p[0] != 7 || got != wgconn.Endpoint(ep) {
		t.Fatalf("receive: %v %v", p, err)
	}
	_ = b.Close()
	if _, _, err := recvOne(t, fns[len(fns)-1]); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("receive after close: %v, want net.ErrClosed", err)
	}
	if b.deliver(ep, []byte{8}) {
		t.Fatal("deliver on closed bind succeeded")
	}
	fns, _, err = b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if !b.deliver(ep, []byte{9}) {
		t.Fatal("deliver after reopen failed")
	}
	if p, _, err := recvOne(t, fns[len(fns)-1]); err != nil || p[0] != 9 {
		t.Fatalf("receive after reopen: %v %v", p, err)
	}
}

func TestParsePeerEndpointsSkipsTCP(t *testing.T) {
	a, c := net.Pipe()
	defer c.Close()
	ep := wgtls.NewEndpoint(a)
	defer ep.Close()
	pub := bytes.Repeat([]byte{0xab}, 32)
	uapi := "public_key=" + hexString(pub) + "\nendpoint=" + ep.DstToString() + "\n"
	if got := parsePeerEndpoints([]byte(uapi)); len(got) != 0 {
		t.Fatalf("TCP endpoint reported as UDP: %v", got)
	}
}

func hexString(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, x := range b {
		out = append(out, digits[x>>4], digits[x&15])
	}
	return string(out)
}

// tunnelFixture runs the real session server (newSessionServer) on a loopback port.
type tunnelFixture struct {
	*fixture
	addr string
	fns  []wgconn.ReceiveFunc
}

func newTunnelFixture(t *testing.T) *tunnelFixture {
	t.Helper()
	fx := newFixture(t)
	fx.e.wgBind = newEdgeBind(&fakeUDPBind{})
	fns, _, err := fx.e.wgBind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fx.e.wgBind.Close() })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := fx.e.newSessionServer("")
	srv.ErrorLog = nil
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return &tunnelFixture{fixture: fx, addr: ln.Addr().String(), fns: fns}
}

func (tf *tunnelFixture) tlsConfig(cert *tls.Certificate, alpn ...string) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(tf.auth.Root.Cert)
	cfg := pqsession.Harden(&tls.Config{RootCAs: pool, ServerName: "localhost", NextProtos: alpn,
		VerifyConnection: pki.ExpectServer(pki.ServerEdge, "edge-1")})
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return cfg
}

// session sets up a session for device id and returns its certificate.
func (tf *tunnelFixture) session(t *testing.T, id string) tls.Certificate {
	t.Helper()
	tf.setPeer(id, 1)
	if err := tf.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	cert := tf.deviceCert("acme", id)
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	body, _ := json.Marshal(api.SessionRequest{WGPublicKey: base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())})
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: tf.tlsConfig(&cert)}, Timeout: 10 * time.Second}
	resp, err := c.Post("https://"+tf.addr+"/v1/session", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("session: %d", resp.StatusCode)
	}
	return cert
}

func (tf *tunnelFixture) dialTunnel(t *testing.T, cert *tls.Certificate) (*tls.Conn, error) {
	t.Helper()
	c, err := tls.Dial("tcp", tf.addr, tf.tlsConfig(cert, api.WGOverTLSALPN))
	if err != nil {
		return nil, err
	}
	if c.ConnectionState().NegotiatedProtocol != api.WGOverTLSALPN {
		c.Close()
		t.Fatalf("ALPN %q", c.ConnectionState().NegotiatedProtocol)
	}
	t.Cleanup(func() { c.Close() })
	return c, nil
}

// closedByServer reports whether the server closes c within a few seconds.
func closedByServer(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	return err != nil && (!errors.As(err, &ne) || !ne.Timeout())
}

func TestSessionServerKeepsH2(t *testing.T) {
	tf := newTunnelFixture(t)
	cert := tf.session(t, "d1")
	tr := &http.Transport{TLSClientConfig: tf.tlsConfig(&cert, "h2"), ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get("https://" + tf.addr + "/v1/session/none")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("session API served over %s, want HTTP/2", resp.Proto)
	}
}

func TestTunnelCarriesPacketsBothWays(t *testing.T) {
	tf := newTunnelFixture(t)
	cert := tf.session(t, "d1")
	c, err := tf.dialTunnel(t, &cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := wgtls.WriteFrames(c, [][]byte{{1, 2, 3}}); err != nil {
		t.Fatal(err)
	}
	p, ep, err := recvOne(t, tf.fns[len(tf.fns)-1])
	if err != nil || !bytes.Equal(p, []byte{1, 2, 3}) {
		t.Fatalf("edge received %x, %v", p, err)
	}
	if _, err := netip.ParseAddrPort(ep.DstToString()); err == nil {
		t.Fatalf("endpoint %q looks like UDP", ep.DstToString())
	}
	if err := tf.e.wgBind.Send([][]byte{{4, 5}}, ep); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := wgtls.ReadFrame(c, buf); err != nil || !bytes.Equal(buf[:n], []byte{4, 5}) {
		t.Fatalf("client received %x, %v", buf[:n], err)
	}
}

func TestTunnelRefused(t *testing.T) {
	tf := newTunnelFixture(t)
	_ = tf.session(t, "d1")
	tests := []struct {
		name string
		cert func() *tls.Certificate
	}{
		{"device without session", func() *tls.Certificate {
			tf.setPeer("d2", 1)
			if err := tf.e.syncPeers(context.Background()); err != nil {
				t.Fatal(err)
			}
			c := tf.deviceCert("acme", "d2")
			return &c
		}},
		{"unknown device", func() *tls.Certificate { c := tf.deviceCert("acme", "ghost"); return &c }},
		{"superseded certificate", func() *tls.Certificate {
			old := tf.deviceCert("acme", "d1")
			_ = tf.deviceCert("acme", "d1") // renewal: a newer one is current
			tf.e.minSync = 0
			_ = tf.e.syncPeers(context.Background())
			return &old
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := tf.dialTunnel(t, tt.cert())
			if err != nil {
				return // refused during the handshake: fine
			}
			_ = wgtls.WriteFrames(c, [][]byte{{1}})
			if !closedByServer(c) {
				t.Fatal("tunnel connection accepted")
			}
		})
	}
	t.Run("no client certificate", func(t *testing.T) {
		c, err := tls.Dial("tcp", tf.addr, tf.tlsConfig(nil, api.WGOverTLSALPN))
		if err == nil {
			defer c.Close()
			if !closedByServer(c) {
				t.Fatal("tunnel without a device certificate accepted")
			}
		}
	})
}

func TestTunnelPerDeviceLimitEvictsOldest(t *testing.T) {
	tf := newTunnelFixture(t)
	cert := tf.session(t, "d1")
	var conns []*tls.Conn
	for i := range maxTunnelsPerDevice + 1 {
		c, err := tf.dialTunnel(t, &cert)
		if err != nil {
			t.Fatal(err)
		}
		// One frame each, so the server has registered the connection before the next.
		if err := wgtls.WriteFrames(c, [][]byte{{byte(i + 1)}}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := recvOne(t, tf.fns[len(tf.fns)-1]); err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	if !closedByServer(conns[0]) {
		t.Fatal("oldest connection still open")
	}
	if n := tf.e.tunnels.count("d1"); n != maxTunnelsPerDevice {
		t.Fatalf("%d connections tracked, want %d", n, maxTunnelsPerDevice)
	}
	if err := wgtls.WriteFrames(conns[len(conns)-1], [][]byte{{42}}); err != nil {
		t.Fatal(err)
	}
	if p, _, err := recvOne(t, tf.fns[len(tf.fns)-1]); err != nil || p[0] != 42 {
		t.Fatalf("newest connection: %v %v", p, err)
	}
}

func TestTunnelClosedOnShutdown(t *testing.T) {
	tf := newTunnelFixture(t)
	cert := tf.session(t, "d1")
	c, err := tf.dialTunnel(t, &cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := wgtls.WriteFrames(c, [][]byte{{1}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := recvOne(t, tf.fns[len(tf.fns)-1]); err != nil {
		t.Fatal(err)
	}
	tf.e.tunnels.closeAll()
	if !closedByServer(c) {
		t.Fatal("connection open after closeAll")
	}
	_, _ = io.Copy(io.Discard, c)
}
