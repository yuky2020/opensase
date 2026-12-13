package mobile

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/yuky2020/opensase/internal/wgtls"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/pqsession"
)

// tunnelHits records TCP tunnel connections to the fake Edges: Edge ID and the type of the
// first WireGuard message received.
type tunnelHits struct {
	mu   sync.Mutex
	hits []tunnelHit
}

type tunnelHit struct {
	edge     string
	device   string
	firstMsg byte
}

func (h *tunnelHits) add(x tunnelHit) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hits = append(h.hits, x)
}

func (h *tunnelHits) from(edge string) []tunnelHit {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []tunnelHit
	for _, x := range h.hits {
		if x.edge == edge {
			out = append(out, x)
		}
	}
	return out
}

// startTunnelEdge is startTLS for a fake Edge that also accepts TCP tunnel connections
// (ALPN api.WGOverTLSALPN) and records them in hits.
func startTunnelEdge(t *testing.T, fc *fakeCloud, id string, hits *tunnelHits) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(fc.edgeMux(id))
	srv.TLS = pqsession.Harden(&tls.Config{
		Certificates: []tls.Certificate{fc.pki.serverCert(t, pki.EdgeURI(id))},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    fc.pki.pool(),
		NextProtos:   []string{"http/1.1", api.WGOverTLSALPN},
	})
	srv.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){
		api.WGOverTLSALPN: func(_ *http.Server, c *tls.Conn, _ http.Handler) {
			defer c.Close()
			cs := c.ConnectionState()
			if len(cs.PeerCertificates) == 0 {
				return
			}
			buf := make([]byte, wgtls.MaxFrame)
			n, err := wgtls.ReadFrame(c, buf)
			if err != nil || n == 0 {
				return
			}
			hits.add(tunnelHit{edge: id, device: cs.PeerCertificates[0].Subject.CommonName, firstMsg: buf[0]})
			_, _ = io.Copy(io.Discard, c)
		},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func statusOf(e *Engine) statusJSON {
	var st statusJSON
	_ = json.Unmarshal([]byte(e.Status()), &st)
	return st
}

// waitLong is waitUntil with a longer deadline: WireGuard retransmits a handshake every 5 s,
// so a transport switch shows up at the Edge only on the next retransmission.
func waitLong(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestTransportFallsBackToTCP: UDP gets no answer (the fake Edge has no WireGuard), so after
// udpFirstWait the engine moves to TCP and the WireGuard handshake reaches the Edge's session
// port over a PQ TLS connection with ALPN opensase-wg/1.
func TestTransportFallsBackToTCP(t *testing.T) {
	fc := newFakeCloud(t)
	hits := &tunnelHits{}
	fc.edge = startTunnelEdge(t, fc, "edge-1", hits)
	e, _ := newTestEngine(t, fc)
	if err := e.Enroll(fc.cp.URL, "pk-good", "pixel"); err != nil {
		t.Fatal(err)
	}
	if err := e.StartDevice(tuntest.NewChannelTUN().TUN(), "wifi"); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	if st := statusOf(e); st.Transport != "udp" {
		t.Fatalf("starts on %q, want udp", st.Transport)
	}
	waitLong(t, "switch to TCP", func() bool { return statusOf(e).Transport == "tcp" })
	waitLong(t, "handshake over the TCP tunnel", func() bool { return len(hits.from("edge-1")) > 0 })
	if h := hits.from("edge-1")[0]; h.firstMsg != 1 {
		t.Fatalf("first message type %d, want a handshake initiation (1)", h.firstMsg)
	}
}

// TestTransportForcedFollowsFailover: with "always TCP" the tunnel never uses UDP, and when
// the session moves to edge-2 the TCP tunnel goes to edge-2 (Review Focus 4).
func TestTransportForcedFollowsFailover(t *testing.T) {
	fc := newFakeCloud(t)
	hits := &tunnelHits{}
	fc.edge = startTunnelEdge(t, fc, "edge-1", hits)
	fc.edge2 = startTunnelEdge(t, fc, "edge-2", hits)
	e, _ := newTestEngine(t, fc)
	e.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	e.probeInterval, e.probeIdle, e.probeTimeout = 50*time.Millisecond, 50*time.Millisecond, 3*time.Second
	e.livenessInterval, e.failbackAfter = 50*time.Millisecond, time.Hour
	if err := e.SetTransport("tcp"); err != nil {
		t.Fatal(err)
	}
	if err := e.Enroll(fc.cp.URL, "pk-good", "pixel"); err != nil {
		t.Fatal(err)
	}
	if err := e.StartDevice(tuntest.NewChannelTUN().TUN(), "wifi"); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	if st := statusOf(e); st.Transport != "tcp" {
		t.Fatalf("forced: transport %q", st.Transport)
	}
	waitLong(t, "TCP tunnel to edge-1", func() bool { return len(hits.from("edge-1")) > 0 })
	if rx := e.running.Load().tb.UDPRx(); rx != 0 {
		t.Fatalf("%d UDP packets in forced TCP mode", rx)
	}

	fc.mu.Lock()
	fc.down["edge-1"] = true
	fc.mu.Unlock()
	waitLong(t, "failover to edge-2", func() bool { return statusOf(e).Edge == "edge-2" })
	waitLong(t, "TCP tunnel to edge-2", func() bool { return len(hits.from("edge-2")) > 0 })
	if st := statusOf(e); st.Transport != "tcp" {
		t.Fatalf("after failover: transport %q", st.Transport)
	}
}

func TestSetTransport(t *testing.T) {
	dir := t.TempDir()
	e, err := NewEngine(dir, &recPlatform{})
	if err != nil {
		t.Fatal(err)
	}
	if e.Transport() != TransportAuto {
		t.Fatalf("default %q", e.Transport())
	}
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"tcp", TransportTCP, false},
		{" TCP ", TransportTCP, false},
		{"auto", TransportAuto, false},
		{"udp", TransportAuto, true},
		{"", TransportAuto, true},
	}
	for _, tt := range tests {
		err := e.SetTransport(tt.in)
		if (err != nil) != tt.wantErr || e.Transport() != tt.want {
			t.Fatalf("SetTransport(%q): err %v, transport %q", tt.in, err, e.Transport())
		}
	}
	if err := e.SetTransport("tcp"); err != nil {
		t.Fatal(err)
	}
	// Persisted, private.
	e2, err := NewEngine(dir, &recPlatform{})
	if err != nil || e2.Transport() != TransportTCP {
		t.Fatalf("reloaded %q, %v", e2.Transport(), err)
	}
	if fi, err := os.Stat(e.statePath(transportFile)); err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("transport file mode %v, %v", fi.Mode(), err)
	}
}
