package mobile

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/yuky2020/opensase/internal/wgtls"
)

// fakeUDP is a UDP bind without sockets: it records sends and delivers injected packets.
type fakeUDP struct {
	mu     sync.Mutex
	sent   [][]byte
	in     chan []byte
	closed chan struct{}
}

func (f *fakeUDP) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	in, closed := make(chan []byte, 16), make(chan struct{})
	f.in, f.closed = in, closed
	return []conn.ReceiveFunc{func(p [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case b := <-in:
			sizes[0] = copy(p[0], b)
			eps[0], _ = conn.NewStdNetBind().ParseEndpoint("192.0.2.1:51820")
			return 1, nil
		case <-closed:
			return 0, net.ErrClosed
		}
	}}, 40000, nil
}

func (f *fakeUDP) inject(b []byte) {
	f.mu.Lock()
	in := f.in
	f.mu.Unlock()
	in <- b
}

func (f *fakeUDP) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed != nil {
		close(f.closed)
		f.closed = nil
	}
	return nil
}

func (f *fakeUDP) Send(bufs [][]byte, _ conn.Endpoint) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, b := range bufs {
		f.sent = append(f.sent, bytes.Clone(b))
	}
	return nil
}

func (f *fakeUDP) sentCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

func (f *fakeUDP) SetMark(uint32) error { return nil }
func (f *fakeUDP) ParseEndpoint(s string) (conn.Endpoint, error) {
	return conn.NewStdNetBind().ParseEndpoint(s)
}
func (f *fakeUDP) BatchSize() int { return 1 }

// pipeDialer hands out the client side of net.Pipe connections; the test reads the server
// sides from conns.
type pipeDialer struct {
	dials atomic.Int32
	conns chan net.Conn
	fail  atomic.Bool
}

func newPipeDialer() *pipeDialer { return &pipeDialer{conns: make(chan net.Conn, 8)} }

func (d *pipeDialer) dial(context.Context) (net.Conn, error) {
	d.dials.Add(1)
	if d.fail.Load() {
		return nil, errors.New("dial refused")
	}
	a, b := net.Pipe()
	d.conns <- b
	return a, nil
}

func (d *pipeDialer) next(t *testing.T) net.Conn {
	t.Helper()
	select {
	case c := <-d.conns:
		t.Cleanup(func() { c.Close() })
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("no TCP dial")
		return nil
	}
}

func newTestTransportBind(t *testing.T) (*transportBind, *fakeUDP, *pipeDialer, []conn.ReceiveFunc) {
	t.Helper()
	udp, d := &fakeUDP{}, newPipeDialer()
	b := newTransportBind(udp, d.dial, slog.New(slog.NewTextHandler(io.Discard, nil)))
	b.minRedial = 10 * time.Millisecond
	fns, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	if _, err := b.ParseEndpoint("192.0.2.1:51820"); err != nil {
		t.Fatal(err)
	}
	return b, udp, d, fns
}

func recvFrom(t *testing.T, fn conn.ReceiveFunc) ([]byte, conn.Endpoint) {
	t.Helper()
	type res struct {
		p  []byte
		ep conn.Endpoint
	}
	ch := make(chan res, 1)
	go func() {
		bufs, sizes, eps := [][]byte{make([]byte, wgtls.MaxFrame)}, make([]int, 1), make([]conn.Endpoint, 1)
		if n, err := fn(bufs, sizes, eps); err == nil && n == 1 {
			ch <- res{bufs[0][:sizes[0]], eps[0]}
		}
	}()
	select {
	case r := <-ch:
		return r.p, r.ep
	case <-time.After(5 * time.Second):
		t.Fatal("nothing received")
		return nil, nil
	}
}

func readFrame(t *testing.T, c net.Conn) []byte {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, wgtls.MaxFrame)
	n, err := wgtls.ReadFrame(c, buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func TestTransportBindUDPNeverDials(t *testing.T) {
	b, udp, d, _ := newTestTransportBind(t)
	ep, _ := b.ParseEndpoint("192.0.2.1:51820")
	if err := b.Send([][]byte{{1}}, ep); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if d.dials.Load() != 0 || udp.sentCount() != 1 {
		t.Fatalf("dials %d, udp sends %d", d.dials.Load(), udp.sentCount())
	}
}

func TestTransportBindTCPSendAndReceive(t *testing.T) {
	b, udp, d, fns := newTestTransportBind(t)
	b.SetMode(modeTCP)
	srv := d.next(t)
	ep, _ := b.ParseEndpoint("192.0.2.1:51820")
	waitLink(t, b)
	errc := sendAsync(b, []byte{1, 2}, ep)
	if got := readFrame(t, srv); !bytes.Equal(got, []byte{1, 2}) {
		t.Fatalf("server got %x", got)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if udp.sentCount() != 0 {
		t.Fatal("TCP mode sent over UDP")
	}
	go func() { _ = wgtls.WriteFrames(srv, [][]byte{{3}}) }()
	p, from := recvFrom(t, fns[len(fns)-1])
	if p[0] != 3 {
		t.Fatalf("received %x", p)
	}
	// The packet must look like it came from the Edge's UDP endpoint, so WireGuard never
	// switches the peer to a TCP endpoint the UDP mode cannot send to.
	if from.DstToString() != "192.0.2.1:51820" {
		t.Fatalf("endpoint %q", from.DstToString())
	}
}

func TestTransportBindDualSendsBothAndCountsUDP(t *testing.T) {
	b, udp, d, fns := newTestTransportBind(t)
	b.SetMode(modeDual)
	srv := d.next(t)
	waitLink(t, b)
	ep, _ := b.ParseEndpoint("192.0.2.1:51820")
	initiation := append([]byte{1, 0, 0, 0}, make([]byte, 144)...)
	data := append([]byte{4, 0, 0, 0}, make([]byte, 1000)...)
	for _, p := range [][]byte{initiation, data} {
		errc := sendAsync(b, p, ep)
		if got := readFrame(t, srv); !bytes.Equal(got, p) {
			t.Fatalf("tcp got %x...", got[:4])
		}
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
	}
	// Only the handshake goes over UDP too; data stays on TCP.
	if n := udp.sentCount(); n != 1 {
		t.Fatalf("udp sends %d, want 1", n)
	}
	before := b.UDPRx()
	udp.inject([]byte{6})
	if p, _ := recvFrom(t, fns[0]); p[0] != 6 {
		t.Fatalf("udp received %x", p)
	}
	if b.UDPRx() != before+1 {
		t.Fatalf("UDPRx %d, want %d", b.UDPRx(), before+1)
	}
}

func TestTransportBindRedialsAfterDrop(t *testing.T) {
	b, _, d, _ := newTestTransportBind(t)
	b.SetMode(modeTCP)
	first := d.next(t)
	waitLink(t, b)
	first.Close()
	second := d.next(t)
	waitLink(t, b)
	ep, _ := b.ParseEndpoint("192.0.2.1:51820")
	errc := sendAsync(b, []byte{9}, ep)
	if got := readFrame(t, second); got[0] != 9 {
		t.Fatalf("got %x", got)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}

func TestTransportBindResetLinkRedials(t *testing.T) {
	b, _, d, _ := newTestTransportBind(t)
	b.SetMode(modeTCP)
	first := d.next(t)
	waitLink(t, b)
	b.ResetLink()
	if !closedPeer(first) {
		t.Fatal("old link still open after ResetLink")
	}
	_ = d.next(t)
	if n := d.dials.Load(); n != 2 {
		t.Fatalf("%d dials, want 2", n)
	}
}

func TestTransportBindUDPModeClosesLink(t *testing.T) {
	b, _, d, _ := newTestTransportBind(t)
	b.SetMode(modeTCP)
	srv := d.next(t)
	waitLink(t, b)
	b.SetMode(modeUDP)
	if !closedPeer(srv) {
		t.Fatal("link open in UDP mode")
	}
	time.Sleep(50 * time.Millisecond)
	if n := d.dials.Load(); n != 1 {
		t.Fatalf("%d dials in UDP mode", n)
	}
}

func TestTransportBindCloseAndReopen(t *testing.T) {
	b, _, d, fns := newTestTransportBind(t)
	b.SetMode(modeTCP)
	srv := d.next(t)
	waitLink(t, b)
	_ = b.Close()
	if !closedPeer(srv) {
		t.Fatal("link open after Close")
	}
	bufs, sizes, eps := [][]byte{make([]byte, 16)}, make([]int, 1), make([]conn.Endpoint, 1)
	if _, err := fns[len(fns)-1](bufs, sizes, eps); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("receive after Close: %v", err)
	}
	fns, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	srv2 := d.next(t) // TCP mode survives a reopen (wireguard-go BindUpdate)
	waitLink(t, b)
	go func() { _ = wgtls.WriteFrames(srv2, [][]byte{{4}}) }()
	if p, _ := recvFrom(t, fns[len(fns)-1]); p[0] != 4 {
		t.Fatalf("got %x", p)
	}
}

func waitLink(t *testing.T, b *transportBind) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !b.linkUp() {
		if time.Now().After(deadline) {
			t.Fatal("TCP link not up")
		}
		time.Sleep(time.Millisecond)
	}
}

func closedPeer(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	return err != nil && (!errors.As(err, &ne) || !ne.Timeout())
}

func sendAsync(b *transportBind, p []byte, ep conn.Endpoint) <-chan error {
	errc := make(chan error, 1)
	go func() { errc <- b.Send([][]byte{p}, ep) }()
	return errc
}

func TestProbePacket(t *testing.T) {
	tests := []struct {
		name string
		p    []byte
		want bool
	}{
		{"initiation", append([]byte{1, 0, 0, 0}, make([]byte, 144)...), true},
		{"response", append([]byte{2, 0, 0, 0}, make([]byte, 88)...), true},
		{"keepalive", append([]byte{4, 0, 0, 0}, make([]byte, 28)...), true},
		{"data", append([]byte{4, 0, 0, 0}, make([]byte, 100)...), false},
		{"cookie reply", append([]byte{3, 0, 0, 0}, make([]byte, 60)...), false},
		{"bad reserved bytes", append([]byte{1, 1, 0, 0}, make([]byte, 144)...), false},
		{"short", []byte{1}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := probePacket(tt.p); got != tt.want {
				t.Fatalf("probePacket = %v, want %v", got, tt.want)
			}
		})
	}
}
