package mobile

import (
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/yuky2020/opensase/pkg/firewall"
)

const (
	meshTUNName   = "opensase-mesh"
	meshQueueSize = 1024
)

// meshRouter tells the data path which tunnel addresses have a live direct link.
type meshRouter interface {
	linkUp(dst netip.Addr) bool
}

// edgeTUN is the tun.Device of the Edge WireGuard device. It wraps the FilteringTUN: packets
// the firewall let out (Read) go to the mesh device when their destination has a live direct
// link, and to the Edge otherwise. Everything else is delegated.
type edgeTUN struct {
	fw     *firewall.FilteringTUN
	router meshRouter
	mesh   *meshTUN
}

// meshTUN is the tun.Device of the mesh WireGuard device. Read returns packets queued by
// edgeTUN (and rejection packets); Write runs every decrypted packet through
// fw.DirectInbound and delivers it with fw.WriteDirect.
type meshTUN struct {
	fw     *firewall.FilteringTUN
	mtu    int
	q      chan []byte
	events chan tun.Event
	closed chan struct{}
	once   sync.Once
	drops  atomic.Uint64
}

var (
	_ tun.Device = (*edgeTUN)(nil)
	_ tun.Device = (*meshTUN)(nil)
)

func newMeshTUN(fw *firewall.FilteringTUN, mtu int) *meshTUN {
	events := make(chan tun.Event, 1)
	events <- tun.EventUp
	return &meshTUN{
		fw:     fw,
		mtu:    mtu,
		q:      make(chan []byte, meshQueueSize),
		events: events,
		closed: make(chan struct{}),
	}
}

func (e *edgeTUN) File() *os.File { return e.fw.File() }

func (e *edgeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if e.router == nil || e.mesh == nil {
		return e.fw.Read(bufs, sizes, offset)
	}
	for {
		n, err := e.fw.Read(bufs, sizes, offset)
		out := 0
		for i := range n {
			pkt := bufs[i][offset : offset+sizes[i]] //nolint:gosec // G602: tun.Device.Read returns n <= len(bufs), len(sizes)
			if dst, ok := packetDst(pkt); ok && e.router.linkUp(dst) {
				e.mesh.enqueue(pkt)
				continue
			}
			if out != i {
				sizes[out] = copy(bufs[out][offset:], pkt) //nolint:gosec // G602: out < i < n <= len(bufs), len(sizes)
			}
			out++
		}
		if out > 0 || err != nil || n == 0 {
			return out, err
		}
	}
}

func (e *edgeTUN) Write(bufs [][]byte, offset int) (int, error) { return e.fw.Write(bufs, offset) }

func (e *edgeTUN) MTU() (int, error) { return e.fw.MTU() }

func (e *edgeTUN) Name() (string, error) { return e.fw.Name() }

func (e *edgeTUN) Events() <-chan tun.Event { return e.fw.Events() }

func (e *edgeTUN) BatchSize() int { return e.fw.BatchSize() }

func (e *edgeTUN) Close() error { return e.fw.Close() }

func (m *meshTUN) File() *os.File { return nil }

func (m *meshTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-m.closed:
		return 0, os.ErrClosed
	default:
	}
	if len(bufs) == 0 {
		return 0, nil
	}
	var pkt []byte
	select {
	case <-m.closed:
		return 0, os.ErrClosed
	case pkt = <-m.q:
	}
	n := 0
	for {
		sizes[n] = copy(bufs[n][offset:], pkt) //nolint:gosec // G602: tun.Device.Read caller provides len(sizes) >= len(bufs)
		n++
		if n == len(bufs) {
			return n, nil
		}
		select {
		case <-m.closed:
			return n, nil
		default:
		}
		select {
		case pkt = <-m.q:
		default:
			return n, nil
		}
	}
}

func (m *meshTUN) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-m.closed:
		return 0, os.ErrClosed
	default:
	}
	if m.fw == nil {
		return len(bufs), nil
	}
	for i, b := range bufs {
		if offset < 0 || offset > len(b) {
			continue
		}
		pkt := b[offset:]
		pass, reject := m.fw.DirectInbound(pkt)
		if pass {
			if err := m.fw.WriteDirect(pkt); err != nil {
				return i, err
			}
			continue
		}
		if len(reject) > 0 {
			m.enqueue(reject)
		}
	}
	return len(bufs), nil
}

func (m *meshTUN) MTU() (int, error) { return m.mtu, nil }

func (m *meshTUN) Name() (string, error) { return meshTUNName, nil }

func (m *meshTUN) Events() <-chan tun.Event { return m.events }

func (m *meshTUN) BatchSize() int { return 1 }

func (m *meshTUN) Close() error {
	m.once.Do(func() {
		close(m.closed)
		close(m.events)
	})
	return nil
}

// dropped returns the number of packets dropped because the mesh send queue was full.
func (m *meshTUN) dropped() uint64 { return m.drops.Load() }

// enqueue copies pkt onto the bounded mesh send queue without blocking. When the queue is
// full, the packet is dropped and counted.
func (m *meshTUN) enqueue(pkt []byte) {
	if len(pkt) == 0 {
		return
	}
	select {
	case <-m.closed:
		return
	default:
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case <-m.closed:
	case m.q <- cp:
	default:
		m.drops.Add(1)
	}
}

// packetDst extracts the destination IP address from an IPv4 or IPv6 header.
func packetDst(pkt []byte) (netip.Addr, bool) {
	if len(pkt) < 1 {
		return netip.Addr{}, false
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 || int(pkt[0]&0x0f)*4 < 20 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom4([4]byte(pkt[16:20])), true
	case 6:
		if len(pkt) < 40 {
			return netip.Addr{}, false
		}
		dst := netip.AddrFrom16([16]byte(pkt[24:40]))
		if dst.Is4In6() {
			return netip.Addr{}, false
		}
		return dst, true
	default:
		return netip.Addr{}, false
	}
}
