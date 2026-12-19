package edge

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/udpframe"
)

func TestParseIsolationPorts(t *testing.T) {
	for _, tc := range []struct {
		in     string
		lo, hi uint16
		ok     bool
	}{
		{"40000-40999", 40000, 40999, true},
		{"41000-41000", 41000, 41000, true},
		{"", 0, 0, false},
		{"40999-40000", 0, 0, false},
		{"0-10", 0, 0, false},
		{"40000", 0, 0, false},
		{"a-b", 0, 0, false},
		{"40000-70000", 0, 0, false},
	} {
		lo, hi, err := parsePortRange(tc.in)
		if (err == nil) != tc.ok || lo != tc.lo || hi != tc.hi {
			t.Errorf("%q: %d %d %v", tc.in, lo, hi, err)
		}
	}
	if lo, hi, _ := parsePortRange(defaultIsolationPorts); int(hi-lo)+1 != 1000 {
		t.Fatalf("default range %d-%d is not 1000 ports", lo, hi)
	}
}

// relayPeer is a UDP socket standing for a device (or an intruder) on addr.
func relayPeer(t *testing.T, addr string) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(addr+":0")))
	if err != nil {
		t.Skipf("cannot bind %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestMediaRelay(t *testing.T) {
	base := 41000 + uint16(time.Now().UnixNano()%400)*2
	r := newMediaRelay(netip.MustParseAddr("127.0.0.1"), base, base+1)
	dev := relayPeer(t, "127.0.0.2")
	intruder := relayPeer(t, "127.0.0.1")
	devAddr := dev.LocalAddr().(*net.UDPAddr).AddrPort().Addr()

	port, err := r.open("s1", devAddr)
	if err != nil {
		t.Fatal(err)
	}
	if port != base {
		t.Fatalf("port %d want %d", port, base)
	}
	if !r.permits(port, devAddr) || r.permits(port, netip.MustParseAddr("127.0.0.3")) || r.permits(base+1, devAddr) {
		t.Fatal("permits")
	}
	relayAddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port))
	node, edgeSide := net.Pipe()
	done, err := r.attach("s1", edgeSide)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.attach("ghost", edgeSide); err == nil {
		t.Fatal("attach to an unknown session")
	}

	// Intruder first: dropped and counted; then the device: framed to the node.
	before := r.dropped.Load()
	if _, err := intruder.WriteToUDP([]byte("evil"), relayAddr); err != nil {
		t.Fatal(err)
	}
	if _, err := dev.WriteToUDP([]byte("stun"), relayAddr); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = node.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := udpframe.ReadDatagram(node, buf)
	if err != nil || string(buf[:n]) != "stun" {
		t.Fatalf("node got %q %v", buf[:n], err)
	}
	waitFor(t, func() bool { return r.dropped.Load() == before+1 })

	// Node to device: to the device's last source port.
	if err := udpframe.WriteDatagram(node, []byte("video")); err != nil {
		t.Fatal(err)
	}
	_ = dev.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := dev.ReadFromUDPAddrPort(buf)
	if err != nil || string(buf[:n]) != "video" || from.Port() != port {
		t.Fatalf("device got %q from %v: %v", buf[:n], from, err)
	}

	// The pool holds 2 ports: a third session is refused.
	if _, err := r.open("s2", devAddr); err != nil {
		t.Fatal(err)
	}
	if _, err := r.open("s3", devAddr); !errors.Is(err, errRelayFull) {
		t.Fatalf("third session: %v", err)
	}
	if _, err := r.open("s1", devAddr); err == nil {
		t.Fatal("duplicate session ID")
	}

	// close frees the port and ends the node stream.
	r.close("s1")
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("attach not done after close")
	}
	if r.permits(port, devAddr) {
		t.Fatal("closed port still permitted")
	}
	if p, err := r.open("s4", devAddr); err != nil || p != port {
		t.Fatalf("reuse: %d %v", p, err)
	}
	r.close("s2")
	r.close("s4")
	r.close("ghost") // no-op
	if n := r.count(); n != 0 {
		t.Fatalf("%d sessions left", n)
	}
}
