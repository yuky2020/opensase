package siteexit

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/packet"
)

var (
	devIP  = netip.MustParseAddr("100.64.0.5")
	devIP6 = netip.MustParseAddr("fd7a:5a5e::5")
	gwIP   = netip.MustParseAddr("100.64.0.9")
)

func TestWrap(t *testing.T) {
	v4 := append([]byte{0x45}, make([]byte, 19)...)
	v6 := append([]byte{0x60}, make([]byte, 39)...)
	for name, inner := range map[string][]byte{"ipv4": v4, "ipv6": v6} {
		t.Run(name, func(t *testing.T) {
			b, err := Wrap(ToSite, devIP, gwIP, inner)
			if err != nil {
				t.Fatal(err)
			}
			if len(b) != len(inner)+Overhead || headerChecksum(b[:20]) != 0 {
				t.Fatalf("length %d, checksum over header %#x", len(b), headerChecksum(b[:20]))
			}
			var p packet.Packet
			if err := packet.Parse(b, &p); err != nil || !Is(&p) || p.Src != devIP || p.Dst != gwIP {
				t.Fatalf("outer packet %+v, %v", p, err)
			}
			dir, src, dst, got, ok := Unwrap(append(b, 0, 0, 0)) // WireGuard may pad
			if !ok || dir != ToSite || src != devIP || dst != gwIP || !bytes.Equal(got, inner) {
				t.Fatalf("Unwrap = %v %v %v %x %v", dir, src, dst, got, ok)
			}
			for off, v := range map[int]byte{0: 0x46, 6: 0x20, 9: 6, 20: 1, 22: 1, 24: 9, 28: 0x01, 29: 0x80, 30: 0x99, 34: 7} {
				bad := bytes.Clone(b)
				bad[off] = v
				if _, _, _, _, ok := Unwrap(bad); ok {
					t.Errorf("byte %d = %#x accepted", off, v)
				}
			}
		})
	}
	if _, err := Wrap(ToSite, devIP6, gwIP, v4); err == nil {
		t.Error("IPv6 outer address accepted")
	}
	if _, err := Wrap(ToSite, devIP, gwIP, make([]byte, 65535)); err == nil {
		t.Error("oversized packet accepted")
	}
}

func FuzzUnwrap(f *testing.F) {
	b, _ := Wrap(FromSite, gwIP, devIP, append([]byte{0x45}, make([]byte, 19)...))
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		dir, src, dst, inner, ok := Unwrap(b)
		if !ok {
			return
		}
		again, err := Wrap(dir, src, dst, inner)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, in2, ok := Unwrap(again); !ok || !bytes.Equal(in2, inner) {
			t.Fatal("does not round trip")
		}
	})
}

// link joins an Edge stack and a gateway as the tunnel does. Connections of the gateway to any
// address go to srv.
type link struct {
	edge    *Net
	gw      *Gateway
	enabled atomic.Bool
	sent    atomic.Int64
	dialed  atomic.Int64
}

func newLink(t *testing.T, tcpSrv, udpSrv string) *link {
	t.Helper()
	l := &link{}
	l.enabled.Store(true)
	ready := make(chan struct{})
	var err error
	l.gw, err = NewGateway(GatewayConfig{
		MTU:     1280,
		Enabled: l.enabled.Load,
		Allowed: func(a netip.Addr) bool { return a != netip.MustParseAddr("192.168.1.1") },
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			l.dialed.Add(1)
			addr := tcpSrv
			if network == "udp" {
				addr = udpSrv
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
		Send: func(pkt []byte) {
			<-ready
			l.sent.Add(1)
			dir, src, dst, inner, ok := Unwrap(pkt)
			if !ok || dir != FromSite || src != gwIP || dst != devIP {
				t.Errorf("reply wrapped as %v %v -> %v (%v)", dir, src, dst, ok)
				return
			}
			if len(inner) > 1280 {
				t.Errorf("reply of %d bytes exceeds the MTU", len(inner))
			}
			l.edge.Inject(inner)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	l.edge, err = NewNet(1280, func(pkt []byte) {
		out, err := Wrap(ToSite, devIP, gwIP, pkt)
		if err != nil {
			t.Error(err)
			return
		}
		if !l.gw.Receive(out) {
			t.Error("gateway did not take a wrapped packet")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	close(ready)
	t.Cleanup(func() { l.gw.Close(); l.edge.Close() })
	return l
}

func echoServers(t *testing.T) (tcpAddr, udpAddr string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close(); _ = pc.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	go func() {
		b := make([]byte, 2000)
		for {
			n, a, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(b[:n], a)
		}
	}()
	return ln.Addr().String(), pc.LocalAddr().String()
}

func ap(a netip.Addr, port uint16) netip.AddrPort { return netip.AddrPortFrom(a, port) }

func TestGateway(t *testing.T) {
	tcpSrv, udpSrv := echoServers(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	for name, a := range map[string][2]netip.Addr{
		"ipv4": {devIP, netip.MustParseAddr("192.0.2.10")},
		"ipv6": {devIP6, netip.MustParseAddr("2606:4700::1")},
	} {
		t.Run("tcp "+name, func(t *testing.T) {
			l := newLink(t, tcpSrv, udpSrv)
			c, err := l.edge.Dial(ctx, "tcp", ap(a[0], 40000), ap(a[1], 443))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			want := make([]byte, 3<<20)
			_, _ = rand.Read(want)
			go func() {
				_, _ = c.Write(want)
				_ = c.(interface{ CloseWrite() error }).CloseWrite()
			}()
			_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
			got, err := io.ReadAll(c) // ends only if the half-close crossed the exit both ways
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("echo: %d of %d bytes, %v", len(got), len(want), err)
			}
		})
		t.Run("udp "+name, func(t *testing.T) {
			l := newLink(t, tcpSrv, udpSrv)
			c, err := l.edge.Dial(ctx, "udp", ap(a[0], 40000), ap(a[1], 443))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			for _, msg := range []string{"one", "three"} {
				if _, err := c.Write([]byte(msg)); err != nil {
					t.Fatal(err)
				}
				b := make([]byte, 100)
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				if n, err := c.Read(b); err != nil || string(b[:n]) != msg {
					t.Fatalf("echo %q, %v; want %q", b[:n], err, msg)
				}
			}
		})
	}

	t.Run("refused address", func(t *testing.T) {
		l := newLink(t, tcpSrv, udpSrv)
		start := time.Now()
		if _, err := l.edge.Dial(ctx, "tcp", ap(devIP, 40000), ap(netip.MustParseAddr("192.168.1.1"), 443)); err == nil {
			t.Fatal("connected to an address of the site")
		}
		if l.dialed.Load() != 0 || time.Since(start) > 5*time.Second {
			t.Errorf("dialed %d, after %v", l.dialed.Load(), time.Since(start))
		}
	})
	t.Run("closed port", func(t *testing.T) {
		l := newLink(t, "127.0.0.1:1", udpSrv)
		if _, err := l.edge.Dial(ctx, "tcp", ap(devIP, 40000), ap(netip.MustParseAddr("192.0.2.10"), 443)); err == nil {
			t.Fatal("connected although the destination refuses")
		}
	})
	t.Run("setting off", func(t *testing.T) {
		l := newLink(t, tcpSrv, udpSrv)
		l.enabled.Store(false)
		short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		defer cancel()
		if _, err := l.edge.Dial(short, "tcp", ap(devIP, 40000), ap(netip.MustParseAddr("192.0.2.10"), 443)); err == nil {
			t.Fatal("connected although the site does not allow it")
		}
		if l.dialed.Load() != 0 || l.sent.Load() != 0 {
			t.Errorf("dialed %d, sent %d packets", l.dialed.Load(), l.sent.Load())
		}
	})
	t.Run("other packets", func(t *testing.T) {
		l := newLink(t, tcpSrv, udpSrv)
		inner := append([]byte{0x45}, make([]byte, 19)...)
		back, _ := Wrap(FromSite, devIP, gwIP, inner)
		if !l.gw.Receive(back) {
			t.Error("a packet of the wrong direction went on to the kernel")
		}
		plain := bytes.Clone(back)
		plain[23]++ // another UDP port
		if l.gw.Receive(plain) {
			t.Error("took a packet that is not for the gateway")
		}
		if l.dialed.Load() != 0 {
			t.Error("dialed")
		}
	})
}
