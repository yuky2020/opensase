package mobile

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/yuky2020/opensase/pkg/firewall"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/policy"
)

// fakeBatchTUN is an in-memory, batch-capable tun.Device for tunmux tests.
type fakeBatchTUN struct {
	in      chan []byte
	mu      sync.Mutex
	written [][]byte
	closed  chan struct{}
	once    sync.Once
	events  chan tun.Event
	mtu     int
	batch   int
}

func newFakeBatchTUN(queueCap int) *fakeBatchTUN {
	events := make(chan tun.Event, 1)
	events <- tun.EventUp
	return &fakeBatchTUN{
		in:     make(chan []byte, queueCap),
		closed: make(chan struct{}),
		events: events,
		mtu:    1280,
		batch:  8,
	}
}

func (f *fakeBatchTUN) File() *os.File { return nil }

func (f *fakeBatchTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-f.closed:
		return 0, os.ErrClosed
	default:
	}
	select {
	case <-f.closed:
		return 0, os.ErrClosed
	case p := <-f.in:
		n := 0
		for {
			sizes[n] = copy(bufs[n][offset:], p)
			n++
			if n == len(bufs) {
				return n, nil
			}
			select {
			case p = <-f.in:
			default:
				return n, nil
			}
		}
	}
}

func (f *fakeBatchTUN) Write(bufs [][]byte, offset int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, b := range bufs {
		f.written = append(f.written, append([]byte(nil), b[offset:]...))
	}
	return len(bufs), nil
}

func (f *fakeBatchTUN) take() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.written
	f.written = nil
	return out
}

func (f *fakeBatchTUN) MTU() (int, error) { return f.mtu, nil }

func (f *fakeBatchTUN) Name() (string, error) { return "fake0", nil }

func (f *fakeBatchTUN) Events() <-chan tun.Event { return f.events }

func (f *fakeBatchTUN) BatchSize() int { return f.batch }

func (f *fakeBatchTUN) Close() error {
	f.once.Do(func() {
		close(f.closed)
		close(f.events)
	})
	return nil
}

// fakeMeshRouter is a thread-safe test meshRouter.
type fakeMeshRouter struct {
	mu sync.RWMutex
	up map[netip.Addr]bool
}

func newFakeMeshRouter(addrs ...netip.Addr) *fakeMeshRouter {
	m := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		m[a] = true
	}
	return &fakeMeshRouter{up: m}
}

func (r *fakeMeshRouter) linkUp(dst netip.Addr) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.up[dst]
}

func (r *fakeMeshRouter) set(dst netip.Addr, up bool) {
	r.mu.Lock()
	r.up[dst] = up
	r.mu.Unlock()
}

type tunMuxEnv struct {
	localV4   netip.Addr
	localV6   netip.Addr
	peerA4    netip.Addr
	peerA6    netip.Addr
	peerB4    netip.Addr
	peerB6    netip.Addr
	otherTun4 netip.Addr
	internet4 netip.Addr
	internet6 netip.Addr

	inner  *fakeBatchTUN
	fw     *firewall.FilteringTUN
	router *fakeMeshRouter
	mesh   *meshTUN
	edge   *edgeTUN
}

func newTunMuxEnv(t *testing.T, directLinks bool, linkUp ...netip.Addr) *tunMuxEnv {
	t.Helper()
	e := &tunMuxEnv{
		localV4:   netip.MustParseAddr("100.64.0.7"),
		localV6:   netip.MustParseAddr("fd7a:5a5e::7"),
		peerA4:    netip.MustParseAddr("100.64.0.9"),
		peerA6:    netip.MustParseAddr("fd7a:5a5e::9"),
		peerB4:    netip.MustParseAddr("100.64.0.10"),
		peerB6:    netip.MustParseAddr("fd7a:5a5e::10"),
		otherTun4: netip.MustParseAddr("100.64.0.11"),
		internet4: netip.MustParseAddr("203.0.113.10"),
		internet6: netip.MustParseAddr("2001:db8:1::10"),
		inner:     newFakeBatchTUN(meshQueueSize + 64),
		router:    newFakeMeshRouter(linkUp...),
	}
	snap := &policy.Snapshot{
		SchemaVersion: policy.CurrentSchemaVersion,
		Version:       1,
		TenantID:      "t1",
		DeviceID:      "dev-self",
		IssuedAt:      time.Unix(1_700_000_000, 0),
		ExpiresAt:     time.Unix(1_800_000_000, 0),
		Firewall: policy.FirewallPolicy{
			DefaultAction: policy.ActionAllow,
			Rules: []policy.Rule{
				{
					ID:       "block-9999",
					Source:   policy.SourceTenant,
					Priority: 1,
					Action:   policy.ActionBlock,
					Match: policy.Match{
						Protocols: []string{"tcp"},
						Ports:     []policy.PortRange{{From: 9999}},
					},
				},
			},
		},
		DNS:             policy.DNSPolicy{BlockResponse: "nxdomain"},
		MeshDirectLinks: directLinks,
		MeshInbound: []policy.MeshGrant{
			{
				RuleID:    "ssh",
				FromUsers: []string{"user-a"},
				Protocol:  "tcp",
				Ports:     []policy.PortRange{{From: 22}},
			},
		},
	}
	compiled, err := policy.Compile(snap)
	if err != nil {
		t.Fatalf("policy.Compile: %v", err)
	}
	fw, err := firewall.New(firewall.Config{
		Inner:      e.inner,
		DeviceID:   "dev-self",
		GCInterval: -1,
	})
	if err != nil {
		t.Fatalf("firewall.New: %v", err)
	}
	fw.SetPolicy(compiled, snap.Firewall.DefaultAction)
	fw.SetMeshPeers(e.localV4, e.localV6, []firewall.MeshPeerInfo{
		{DeviceID: "dev-a", UserID: "user-a", TunnelIPv4: e.peerA4, TunnelIPv6: e.peerA6},
		{DeviceID: "dev-b", UserID: "user-b", TunnelIPv4: e.peerB4, TunnelIPv6: e.peerB6},
	})
	e.fw = fw
	e.mesh = newMeshTUN(fw, 1280)
	e.edge = &edgeTUN{fw: fw, router: e.router, mesh: e.mesh}
	t.Cleanup(func() {
		_ = e.mesh.Close()
		_ = e.edge.Close()
	})
	return e
}

func tunmuxTCP4(src netip.Addr, sport uint16, dst netip.Addr, dport uint16, flags uint8, payload []byte) []byte {
	l4 := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	binary.BigEndian.PutUint32(l4[4:8], 1000)
	if flags&packet.FlagACK != 0 {
		binary.BigEndian.PutUint32(l4[8:12], 5000)
	}
	l4[12] = 5 << 4
	l4[13] = flags
	binary.BigEndian.PutUint16(l4[14:16], 65535)
	copy(l4[20:], payload)

	pkt := make([]byte, 20+len(l4))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = packet.ProtoTCP
	s, d := src.As4(), dst.As4()
	copy(pkt[12:16], s[:])
	copy(pkt[16:20], d[:])
	copy(pkt[20:], l4)
	return pkt
}

func tunmuxTCP6(src netip.Addr, sport uint16, dst netip.Addr, dport uint16, flags uint8, payload []byte) []byte {
	l4 := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	binary.BigEndian.PutUint32(l4[4:8], 1000)
	if flags&packet.FlagACK != 0 {
		binary.BigEndian.PutUint32(l4[8:12], 5000)
	}
	l4[12] = 5 << 4
	l4[13] = flags
	binary.BigEndian.PutUint16(l4[14:16], 65535)
	copy(l4[20:], payload)

	pkt := make([]byte, 40+len(l4))
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(l4)))
	pkt[6] = packet.ProtoTCP
	pkt[7] = 64
	s, d := src.As16(), dst.As16()
	copy(pkt[8:24], s[:])
	copy(pkt[24:40], d[:])
	copy(pkt[40:], l4)
	return pkt
}

func tunmuxUDP4(src netip.Addr, sport uint16, dst netip.Addr, dport uint16, payload []byte) []byte {
	l4 := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	binary.BigEndian.PutUint16(l4[4:6], uint16(len(l4)))
	copy(l4[8:], payload)

	pkt := make([]byte, 20+len(l4))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = packet.ProtoUDP
	s, d := src.As4(), dst.As4()
	copy(pkt[12:16], s[:])
	copy(pkt[16:20], d[:])
	copy(pkt[20:], l4)
	return pkt
}

func tunmuxWithOffset(offset int, pkt []byte) []byte {
	buf := make([]byte, offset+len(pkt))
	for i := range offset {
		buf[i] = 0xaa
	}
	copy(buf[offset:], pkt)
	return buf
}

func tunmuxAllocBufs(count, offset, payloadCap int) ([][]byte, []int) {
	bufs := make([][]byte, count)
	for i := range bufs {
		b := make([]byte, offset+payloadCap)
		for j := range offset {
			b[j] = 0xbb
		}
		bufs[i] = b
	}
	return bufs, make([]int, count)
}

func tunmuxReadBatch(t *testing.T, dev tun.Device, batchCap, offset int) [][]byte {
	t.Helper()
	type readRes struct {
		pkts [][]byte
		err  error
	}
	ch := make(chan readRes, 1)
	go func() {
		bufs, sizes := tunmuxAllocBufs(batchCap, offset, 1500)
		n, err := dev.Read(bufs, sizes, offset)
		if err != nil {
			ch <- readRes{err: err}
			return
		}
		pkts := make([][]byte, n)
		for i := range n {
			for j := range offset {
				if bufs[i][j] != 0xbb {
					ch <- readRes{err: errors.New("Read overwrote pre-offset headroom")}
					return
				}
			}
			pkts[i] = append([]byte(nil), bufs[i][offset:offset+sizes[i]]...)
		}
		ch <- readRes{pkts: pkts}
	}()
	select {
	case res := <-ch:
		if res.err != nil {
			t.Fatalf("Read: %v", res.err)
		}
		return res.pkts
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for Read")
		return nil
	}
}

func tunmuxAssertNoMeshPacket(t *testing.T, m *meshTUN) {
	t.Helper()
	select {
	case pkt := <-m.q:
		t.Fatalf("unexpected packet in mesh queue (%d bytes)", len(pkt))
	default:
	}
}

func TestPacketDst(t *testing.T) {
	v4Addr := netip.MustParseAddr("100.64.0.9")
	v6Addr := netip.MustParseAddr("fd7a:5a5e::9")
	mapped4 := netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 100, 64, 0, 9})

	v4WithOpts := make([]byte, 24)
	v4WithOpts[0] = 0x46 // version 4, IHL = 24
	s4 := v4Addr.As4()
	copy(v4WithOpts[16:20], s4[:])

	v4BadIHL := make([]byte, 20)
	v4BadIHL[0] = 0x43 // version 4, IHL = 12 (< 20)
	copy(v4BadIHL[16:20], s4[:])

	v6Trunc := make([]byte, 39)
	v6Trunc[0] = 0x60

	v6Mapped := make([]byte, 40)
	v6Mapped[0] = 0x60
	m16 := mapped4.As16()
	copy(v6Mapped[24:40], m16[:])

	tests := []struct {
		name   string
		pkt    []byte
		want   netip.Addr
		wantOK bool
	}{
		{
			name:   "valid IPv4",
			pkt:    tunmuxTCP4(netip.MustParseAddr("100.64.0.7"), 40000, v4Addr, 22, packet.FlagSYN, nil),
			want:   v4Addr,
			wantOK: true,
		},
		{
			name:   "valid IPv4 with options",
			pkt:    v4WithOpts,
			want:   v4Addr,
			wantOK: true,
		},
		{
			name:   "valid IPv6",
			pkt:    tunmuxTCP6(netip.MustParseAddr("fd7a:5a5e::7"), 40000, v6Addr, 22, packet.FlagSYN, nil),
			want:   v6Addr,
			wantOK: true,
		},
		{
			name:   "empty",
			pkt:    nil,
			wantOK: false,
		},
		{
			name:   "truncated IPv4",
			pkt:    []byte{0x45, 0, 0, 20},
			wantOK: false,
		},
		{
			name:   "IPv4 bad IHL",
			pkt:    v4BadIHL,
			wantOK: false,
		},
		{
			name:   "truncated IPv6",
			pkt:    v6Trunc,
			wantOK: false,
		},
		{
			name:   "IPv6 4-in-6 mapped ignored",
			pkt:    v6Mapped,
			wantOK: false,
		},
		{
			name:   "unknown IP version",
			pkt:    []byte{0x50, 0, 0, 0},
			wantOK: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := packetDst(tt.pkt)
			if ok != tt.wantOK || (ok && got != tt.want) {
				t.Fatalf("packetDst = (%v, %v), want (%v, %v)", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestEdgeTUNRead(t *testing.T) {
	tests := []struct {
		name      string
		offset    int
		nilRouter bool
		nilMesh   bool
		setup     func(e *tunMuxEnv) (send [][]byte, wantEdge [][]byte, wantMesh [][]byte, wantInjected int)
	}{
		{
			name:   "peer with linkUp true diverted to mesh IPv4",
			offset: 16,
			setup: func(e *tunMuxEnv) ([][]byte, [][]byte, [][]byte, int) {
				e.router.set(e.peerA4, true)
				peerPkt := tunmuxTCP4(e.localV4, 40000, e.peerA4, 22, packet.FlagSYN, nil)
				inetPkt := tunmuxTCP4(e.localV4, 40001, e.internet4, 443, packet.FlagSYN, nil)
				return [][]byte{peerPkt, inetPkt}, [][]byte{inetPkt}, [][]byte{peerPkt}, 0
			},
		},
		{
			name:   "peer with linkUp true diverted to mesh IPv6",
			offset: 32,
			setup: func(e *tunMuxEnv) ([][]byte, [][]byte, [][]byte, int) {
				e.router.set(e.peerA6, true)
				peerPkt := tunmuxTCP6(e.localV6, 40000, e.peerA6, 22, packet.FlagSYN, nil)
				inetPkt := tunmuxTCP6(e.localV6, 40001, e.internet6, 443, packet.FlagSYN, nil)
				return [][]byte{peerPkt, inetPkt}, [][]byte{inetPkt}, [][]byte{peerPkt}, 0
			},
		},
		{
			name:   "peer with linkUp false goes to edge IPv4",
			offset: 16,
			setup: func(e *tunMuxEnv) ([][]byte, [][]byte, [][]byte, int) {
				peerPkt := tunmuxTCP4(e.localV4, 40002, e.peerA4, 22, packet.FlagSYN, nil)
				return [][]byte{peerPkt}, [][]byte{peerPkt}, nil, 0
			},
		},
		{
			name:   "peer with linkUp false goes to edge IPv6",
			offset: 16,
			setup: func(e *tunMuxEnv) ([][]byte, [][]byte, [][]byte, int) {
				peerPkt := tunmuxTCP6(e.localV6, 40002, e.peerA6, 22, packet.FlagSYN, nil)
				return [][]byte{peerPkt}, [][]byte{peerPkt}, nil, 0
			},
		},
		{
			name:   "internet addresses always go to edge",
			offset: 16,
			setup: func(e *tunMuxEnv) ([][]byte, [][]byte, [][]byte, int) {
				e.router.set(e.peerA4, true)
				e.router.set(e.peerA6, true)
				v4 := tunmuxTCP4(e.localV4, 40003, e.internet4, 443, packet.FlagSYN, nil)
				v6 := tunmuxTCP6(e.localV6, 40004, e.internet6, 443, packet.FlagSYN, nil)
				return [][]byte{v4, v6}, [][]byte{v4, v6}, nil, 0
			},
		},
		{
			name:   "mixed batch split and compacted in order",
			offset: 24,
			setup: func(e *tunMuxEnv) ([][]byte, [][]byte, [][]byte, int) {
				e.router.set(e.peerA4, true)
				e.router.set(e.peerA6, true)
				p1 := tunmuxTCP4(e.localV4, 40010, e.peerA4, 22, packet.FlagSYN, []byte("m1"))
				p2 := tunmuxTCP4(e.localV4, 40011, e.internet4, 443, packet.FlagSYN, []byte("e1"))
				p3 := tunmuxTCP6(e.localV6, 40012, e.peerA6, 22, packet.FlagSYN, []byte("m2"))
				p4 := tunmuxTCP4(e.localV4, 40013, e.peerB4, 22, packet.FlagSYN, []byte("e2"))
				p5 := tunmuxTCP6(e.localV6, 40014, e.internet6, 443, packet.FlagSYN, []byte("e3"))
				return [][]byte{p1, p2, p3, p4, p5}, [][]byte{p2, p4, p5}, [][]byte{p1, p3}, 0
			},
		},
		{
			name:   "sender firewall blocks packet before diversion",
			offset: 16,
			setup: func(e *tunMuxEnv) ([][]byte, [][]byte, [][]byte, int) {
				e.router.set(e.peerA4, true)
				blocked := tunmuxTCP4(e.localV4, 40020, e.peerA4, 9999, packet.FlagSYN, nil)
				allowed := tunmuxTCP4(e.localV4, 40021, e.internet4, 443, packet.FlagSYN, nil)
				return [][]byte{blocked, allowed}, [][]byte{allowed}, nil, 1
			},
		},
		{
			name:      "nil router sends peer packets to edge",
			offset:    16,
			nilRouter: true,
			setup: func(e *tunMuxEnv) ([][]byte, [][]byte, [][]byte, int) {
				peerPkt := tunmuxTCP4(e.localV4, 40030, e.peerA4, 22, packet.FlagSYN, nil)
				return [][]byte{peerPkt}, [][]byte{peerPkt}, nil, 0
			},
		},
		{
			name:    "nil mesh sends peer packets to edge",
			offset:  16,
			nilMesh: true,
			setup: func(e *tunMuxEnv) ([][]byte, [][]byte, [][]byte, int) {
				e.router.set(e.peerA4, true)
				peerPkt := tunmuxTCP4(e.localV4, 40031, e.peerA4, 22, packet.FlagSYN, nil)
				return [][]byte{peerPkt}, [][]byte{peerPkt}, nil, 0
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTunMuxEnv(t, true)
			if tt.nilRouter {
				e.edge.router = nil
			}
			if tt.nilMesh {
				e.edge.mesh = nil
			}
			send, wantEdge, wantMesh, wantInjected := tt.setup(e)
			for _, pkt := range send {
				e.inner.in <- pkt
			}

			gotEdge := tunmuxReadBatch(t, e.edge, 8, tt.offset)
			if len(gotEdge) != len(wantEdge) {
				t.Fatalf("edge Read returned %d packets, want %d", len(gotEdge), len(wantEdge))
			}
			for i := range wantEdge {
				if !bytes.Equal(gotEdge[i], wantEdge[i]) {
					t.Fatalf("edge packet[%d] mismatch:\ngot  %x\nwant %x", i, gotEdge[i], wantEdge[i])
				}
			}

			if len(wantMesh) == 0 {
				tunmuxAssertNoMeshPacket(t, e.mesh)
			} else {
				gotMesh := tunmuxReadBatch(t, e.mesh, len(wantMesh)+2, tt.offset)
				if len(gotMesh) != len(wantMesh) {
					t.Fatalf("mesh Read returned %d packets, want %d", len(gotMesh), len(wantMesh))
				}
				for i := range wantMesh {
					if !bytes.Equal(gotMesh[i], wantMesh[i]) {
						t.Fatalf("mesh packet[%d] mismatch:\ngot  %x\nwant %x", i, gotMesh[i], wantMesh[i])
					}
				}
				tunmuxAssertNoMeshPacket(t, e.mesh)
			}

			inj := e.inner.take()
			if len(inj) != wantInjected {
				t.Fatalf("inner received %d injected packets, want %d", len(inj), wantInjected)
			}
		})
	}
}

func TestEdgeTUNAllDivertedBatchDoesNotReturnZero(t *testing.T) {
	t.Run("reads again across batches until a non-diverted packet arrives", func(t *testing.T) {
		e := newTunMuxEnv(t, true)
		e.router.set(e.peerA4, true)
		e.router.set(e.peerA6, true)

		div1 := tunmuxTCP4(e.localV4, 41000, e.peerA4, 22, packet.FlagSYN, []byte("d1"))
		div2 := tunmuxTCP6(e.localV6, 41001, e.peerA6, 22, packet.FlagSYN, []byte("d2"))
		inet := tunmuxTCP4(e.localV4, 41002, e.internet4, 443, packet.FlagSYN, []byte("edge"))

		// Queue two diverted packets followed by one Edge packet, and read with batch size 2:
		// the first fw.Read returns only [div1, div2], both diverted.
		e.inner.in <- div1
		e.inner.in <- div2
		e.inner.in <- inet

		gotEdge := tunmuxReadBatch(t, e.edge, 2, 16)
		if len(gotEdge) != 1 || !bytes.Equal(gotEdge[0], inet) {
			t.Fatalf("edge Read = %d packets, want 1 internet packet", len(gotEdge))
		}
		gotMesh := tunmuxReadBatch(t, e.mesh, 4, 16)
		if len(gotMesh) != 2 || !bytes.Equal(gotMesh[0], div1) || !bytes.Equal(gotMesh[1], div2) {
			t.Fatalf("mesh Read = %d packets, want [div1, div2]", len(gotMesh))
		}
	})

	t.Run("blocks after diverting a full batch rather than returning 0", func(t *testing.T) {
		e := newTunMuxEnv(t, true)
		e.router.set(e.peerA4, true)
		e.router.set(e.peerA6, true)

		div1 := tunmuxTCP4(e.localV4, 41100, e.peerA4, 22, packet.FlagSYN, nil)
		div2 := tunmuxTCP6(e.localV6, 41101, e.peerA6, 22, packet.FlagSYN, nil)
		inet := tunmuxTCP4(e.localV4, 41102, e.internet4, 443, packet.FlagSYN, nil)

		type readResult struct {
			n   int
			pkt []byte
			err error
		}
		resCh := make(chan readResult, 1)
		go func() {
			bufs, sizes := tunmuxAllocBufs(2, 16, 1500)
			n, err := e.edge.Read(bufs, sizes, 16)
			var first []byte
			if n > 0 {
				first = append([]byte(nil), bufs[0][16:16+sizes[0]]...)
			}
			resCh <- readResult{n: n, pkt: first, err: err}
		}()

		e.inner.in <- div1
		e.inner.in <- div2

		// Drain both diverted packets from meshTUN to confirm edgeTUN.Read processed the batch.
		var diverted [][]byte
		for len(diverted) < 2 {
			diverted = append(diverted, tunmuxReadBatch(t, e.mesh, 2, 16)...)
		}
		if !bytes.Equal(diverted[0], div1) || !bytes.Equal(diverted[1], div2) {
			t.Fatal("diverted packets mismatch")
		}

		// edgeTUN.Read must still be blocked waiting for an Edge packet, never returning (0, nil).
		select {
		case res := <-resCh:
			t.Fatalf("edgeTUN.Read returned prematurely after all-diverted batch: n=%d err=%v", res.n, res.err)
		case <-time.After(20 * time.Millisecond):
		}

		e.inner.in <- inet
		select {
		case res := <-resCh:
			if res.err != nil || res.n != 1 || !bytes.Equal(res.pkt, inet) {
				t.Fatalf("edgeTUN.Read = (%d, %v), want (1, nil) with internet packet", res.n, res.err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timeout waiting for edgeTUN.Read after internet packet")
		}
	})
}

func TestEdgeTUNDelegates(t *testing.T) {
	e := newTunMuxEnv(t, true)
	if e.edge.File() != nil {
		t.Fatalf("File = %v, want nil", e.edge.File())
	}
	if mtu, err := e.edge.MTU(); err != nil || mtu != 1280 {
		t.Fatalf("MTU = (%d, %v), want (1280, nil)", mtu, err)
	}
	if name, err := e.edge.Name(); err != nil || name != "fake0" {
		t.Fatalf("Name = (%q, %v), want (fake0, nil)", name, err)
	}
	if bs := e.edge.BatchSize(); bs != 8 {
		t.Fatalf("BatchSize = %d, want 8", bs)
	}
	select {
	case ev, ok := <-e.edge.Events():
		if !ok || ev != tun.EventUp {
			t.Fatalf("Events = (%v, %v), want (EventUp, true)", ev, ok)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout reading edgeTUN.Events")
	}

	// Open an outbound flow so edgeTUN.Write delivers its reply through FilteringTUN.
	syn := tunmuxTCP4(e.localV4, 42000, e.internet4, 443, packet.FlagSYN, nil)
	e.inner.in <- syn
	_ = tunmuxReadBatch(t, e.edge, 2, 16)

	reply := tunmuxTCP4(e.internet4, 443, e.localV4, 42000, packet.FlagSYN|packet.FlagACK, []byte("ok"))
	n, err := e.edge.Write([][]byte{tunmuxWithOffset(16, reply)}, 16)
	if err != nil || n != 1 {
		t.Fatalf("edge.Write = (%d, %v), want (1, nil)", n, err)
	}
	got := e.inner.take()
	if len(got) != 1 || !bytes.Equal(got[0], reply) {
		t.Fatalf("inner received %d packets, want reply unchanged", len(got))
	}

	if err := e.edge.Close(); err != nil {
		t.Fatalf("edge.Close: %v", err)
	}
	bufs, sizes := tunmuxAllocBufs(1, 16, 1500)
	if _, err := e.edge.Read(bufs, sizes, 16); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("edge.Read after Close = %v, want os.ErrClosed", err)
	}
}

func TestMeshQueueFullDoesNotBlock(t *testing.T) {
	e := newTunMuxEnv(t, true)
	e.router.set(e.peerA4, true)

	const overflow = 25
	totalDiverted := meshQueueSize + overflow
	sent := make([][]byte, totalDiverted)
	for i := range totalDiverted {
		pkt := tunmuxTCP4(e.localV4, uint16(20000+i), e.peerA4, 22, packet.FlagSYN, nil)
		sent[i] = pkt
		e.inner.in <- pkt
	}
	inet := tunmuxTCP4(e.localV4, 19999, e.internet4, 443, packet.FlagSYN, []byte("tail"))
	e.inner.in <- inet

	// Nobody is reading meshTUN; edgeTUN.Read must drop overflow packets without blocking
	// and return the trailing internet packet.
	gotEdge := tunmuxReadBatch(t, e.edge, 8, 16)
	if len(gotEdge) != 1 || !bytes.Equal(gotEdge[0], inet) {
		t.Fatalf("edge Read returned %d packets, want 1 trailing internet packet", len(gotEdge))
	}
	if got := e.mesh.dropped(); got != overflow {
		t.Fatalf("mesh.dropped() = %d, want %d", got, overflow)
	}

	// Drain the bounded queue and verify the first meshQueueSize packets survived in order.
	var gotMesh [][]byte
	for len(gotMesh) < meshQueueSize {
		gotMesh = append(gotMesh, tunmuxReadBatch(t, e.mesh, 32, 16)...)
	}
	if len(gotMesh) != meshQueueSize {
		t.Fatalf("drained %d packets from meshTUN, want %d", len(gotMesh), meshQueueSize)
	}
	for i := range meshQueueSize {
		if !bytes.Equal(gotMesh[i], sent[i]) {
			t.Fatalf("queued packet[%d] mismatch", i)
		}
	}
	tunmuxAssertNoMeshPacket(t, e.mesh)
}

func TestMeshTUNWrite(t *testing.T) {
	const off = 16

	tests := []struct {
		name        string
		directLinks bool
		build       func(e *tunMuxEnv) (batch [][]byte, wantInner [][]byte)
		checkReject func(t *testing.T, e *tunMuxEnv, reject []byte)
	}{
		{
			name:        "allowed inbound TCP SYN IPv4 reaches inner device",
			directLinks: true,
			build: func(e *tunMuxEnv) ([][]byte, [][]byte) {
				pkt := tunmuxTCP4(e.peerA4, 50000, e.localV4, 22, packet.FlagSYN, nil)
				return [][]byte{pkt}, [][]byte{pkt}
			},
		},
		{
			name:        "allowed inbound TCP SYN IPv6 reaches inner device",
			directLinks: true,
			build: func(e *tunMuxEnv) ([][]byte, [][]byte) {
				pkt := tunmuxTCP6(e.peerA6, 50000, e.localV6, 22, packet.FlagSYN, nil)
				return [][]byte{pkt}, [][]byte{pkt}
			},
		},
		{
			name:        "denied TCP SYN IPv4 not delivered and RST comes out of meshTUN.Read",
			directLinks: true,
			build: func(e *tunMuxEnv) ([][]byte, [][]byte) {
				pkt := tunmuxTCP4(e.peerA4, 50001, e.localV4, 80, packet.FlagSYN, nil)
				return [][]byte{pkt}, nil
			},
			checkReject: func(t *testing.T, e *tunMuxEnv, reject []byte) {
				var p packet.Packet
				if err := packet.Parse(reject, &p); err != nil {
					t.Fatalf("parse reject: %v", err)
				}
				if p.Version != 4 || p.Protocol != packet.ProtoTCP || !p.RST() {
					t.Fatalf("reject = v%d proto=%d flags=%#x, want IPv4 TCP RST", p.Version, p.Protocol, p.TCPFlags)
				}
				if p.Src != e.localV4 || p.Dst != e.peerA4 || p.SrcPort != 80 || p.DstPort != 50001 {
					t.Fatalf("reject %v:%d -> %v:%d, want %v:80 -> %v:50001", p.Src, p.SrcPort, p.Dst, p.DstPort, e.localV4, e.peerA4)
				}
			},
		},
		{
			name:        "denied TCP SYN IPv6 not delivered and RST comes out of meshTUN.Read",
			directLinks: true,
			build: func(e *tunMuxEnv) ([][]byte, [][]byte) {
				pkt := tunmuxTCP6(e.peerA6, 50002, e.localV6, 80, packet.FlagSYN, nil)
				return [][]byte{pkt}, nil
			},
			checkReject: func(t *testing.T, e *tunMuxEnv, reject []byte) {
				var p packet.Packet
				if err := packet.Parse(reject, &p); err != nil {
					t.Fatalf("parse reject: %v", err)
				}
				if p.Version != 6 || p.Protocol != packet.ProtoTCP || !p.RST() {
					t.Fatalf("reject = v%d proto=%d flags=%#x, want IPv6 TCP RST", p.Version, p.Protocol, p.TCPFlags)
				}
				if p.Src != e.localV6 || p.Dst != e.peerA6 || p.SrcPort != 80 || p.DstPort != 50002 {
					t.Fatalf("reject %v:%d -> %v:%d, want %v:80 -> %v:50002", p.Src, p.SrcPort, p.Dst, p.DstPort, e.localV6, e.peerA6)
				}
			},
		},
		{
			name:        "denied peer by user not delivered and RST comes out of meshTUN.Read",
			directLinks: true,
			build: func(e *tunMuxEnv) ([][]byte, [][]byte) {
				pkt := tunmuxTCP4(e.peerB4, 50003, e.localV4, 22, packet.FlagSYN, nil)
				return [][]byte{pkt}, nil
			},
			checkReject: func(t *testing.T, e *tunMuxEnv, reject []byte) {
				var p packet.Packet
				if err := packet.Parse(reject, &p); err != nil {
					t.Fatalf("parse reject: %v", err)
				}
				if p.Version != 4 || p.Protocol != packet.ProtoTCP || !p.RST() || p.Dst != e.peerB4 || p.DstPort != 50003 {
					t.Fatalf("unexpected reject: %+v", p)
				}
			},
		},
		{
			name:        "denied UDP IPv4 not delivered and ICMP unreachable comes out of meshTUN.Read",
			directLinks: true,
			build: func(e *tunMuxEnv) ([][]byte, [][]byte) {
				pkt := tunmuxUDP4(e.peerA4, 51000, e.localV4, 5353, []byte("hi"))
				return [][]byte{pkt}, nil
			},
			checkReject: func(t *testing.T, e *tunMuxEnv, reject []byte) {
				var p packet.Packet
				if err := packet.Parse(reject, &p); err != nil {
					t.Fatalf("parse reject: %v", err)
				}
				if p.Version != 4 || p.Protocol != packet.ProtoICMP || p.ICMPType != 3 || p.ICMPCode != 13 {
					t.Fatalf("reject = v%d proto=%d type=%d code=%d, want ICMPv4 3/13", p.Version, p.Protocol, p.ICMPType, p.ICMPCode)
				}
				if p.Src != e.localV4 || p.Dst != e.peerA4 {
					t.Fatalf("reject %v -> %v, want %v -> %v", p.Src, p.Dst, e.localV4, e.peerA4)
				}
			},
		},
		{
			name:        "packet from non-peer tunnel address dropped silently",
			directLinks: true,
			build: func(e *tunMuxEnv) ([][]byte, [][]byte) {
				pkt := tunmuxTCP4(e.otherTun4, 50004, e.localV4, 22, packet.FlagSYN, nil)
				return [][]byte{pkt}, nil
			},
		},
		{
			name:        "packet from internet address dropped silently",
			directLinks: true,
			build: func(e *tunMuxEnv) ([][]byte, [][]byte) {
				pkt := tunmuxTCP4(e.internet4, 50005, e.localV4, 22, packet.FlagSYN, nil)
				return [][]byte{pkt}, nil
			},
		},
		{
			name:        "packet to non-local destination dropped silently",
			directLinks: true,
			build: func(e *tunMuxEnv) ([][]byte, [][]byte) {
				pkt := tunmuxTCP4(e.peerA4, 50006, e.internet4, 22, packet.FlagSYN, nil)
				return [][]byte{pkt}, nil
			},
		},
		{
			name:        "MeshDirectLinks false drops allowed peer packet",
			directLinks: false,
			build: func(e *tunMuxEnv) ([][]byte, [][]byte) {
				pkt := tunmuxTCP4(e.peerA4, 50007, e.localV4, 22, packet.FlagSYN, nil)
				return [][]byte{pkt}, nil
			},
		},
		{
			name:        "mixed batch returns full len(bufs) and splits allowed, denied, non-peer",
			directLinks: true,
			build: func(e *tunMuxEnv) ([][]byte, [][]byte) {
				allowed := tunmuxTCP4(e.peerA4, 50100, e.localV4, 22, packet.FlagSYN, nil)
				denied := tunmuxTCP4(e.peerA4, 50101, e.localV4, 80, packet.FlagSYN, nil)
				nonPeer := tunmuxTCP4(e.otherTun4, 50102, e.localV4, 22, packet.FlagSYN, nil)
				return [][]byte{allowed, denied, nonPeer}, [][]byte{allowed}
			},
			checkReject: func(t *testing.T, e *tunMuxEnv, reject []byte) {
				var p packet.Packet
				if err := packet.Parse(reject, &p); err != nil {
					t.Fatalf("parse reject: %v", err)
				}
				if p.Protocol != packet.ProtoTCP || !p.RST() || p.SrcPort != 80 || p.DstPort != 50101 {
					t.Fatalf("unexpected reject in mixed batch: %+v", p)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTunMuxEnv(t, tt.directLinks)
			batch, wantInner := tt.build(e)
			bufs := make([][]byte, len(batch))
			for i, pkt := range batch {
				bufs[i] = tunmuxWithOffset(off, pkt)
			}

			n, err := e.mesh.Write(bufs, off)
			if err != nil || n != len(batch) {
				t.Fatalf("mesh.Write = (%d, %v), want (%d, nil)", n, err, len(batch))
			}

			gotInner := e.inner.take()
			if len(gotInner) != len(wantInner) {
				t.Fatalf("inner received %d packets, want %d", len(gotInner), len(wantInner))
			}
			for i := range wantInner {
				if !bytes.Equal(gotInner[i], wantInner[i]) {
					t.Fatalf("inner packet[%d] mismatch:\ngot  %x\nwant %x", i, gotInner[i], wantInner[i])
				}
			}

			if tt.checkReject == nil {
				tunmuxAssertNoMeshPacket(t, e.mesh)
				return
			}
			gotMesh := tunmuxReadBatch(t, e.mesh, 4, off)
			if len(gotMesh) != 1 {
				t.Fatalf("mesh Read returned %d reject packets, want 1", len(gotMesh))
			}
			tt.checkReject(t, e, gotMesh[0])
			tunmuxAssertNoMeshPacket(t, e.mesh)
		})
	}

	t.Run("denied SYN with full mesh queue drops reject without blocking", func(t *testing.T) {
		e := newTunMuxEnv(t, true)
		filler := tunmuxTCP4(e.localV4, 49000, e.peerA4, 22, packet.FlagSYN, nil)
		for range meshQueueSize {
			e.mesh.enqueue(filler)
		}
		if e.mesh.dropped() != 0 {
			t.Fatalf("dropped = %d before overflow, want 0", e.mesh.dropped())
		}

		denied := tunmuxTCP4(e.peerA4, 50200, e.localV4, 80, packet.FlagSYN, nil)
		n, err := e.mesh.Write([][]byte{tunmuxWithOffset(off, denied)}, off)
		if err != nil || n != 1 {
			t.Fatalf("mesh.Write = (%d, %v), want (1, nil)", n, err)
		}
		if got := e.inner.take(); len(got) != 0 {
			t.Fatalf("inner received %d packets for denied SYN, want 0", len(got))
		}
		if got := e.mesh.dropped(); got != 1 {
			t.Fatalf("mesh.dropped() = %d, want 1", got)
		}
	})
}

func TestMeshTUNCloseAndMetadata(t *testing.T) {
	e := newTunMuxEnv(t, true)
	m := e.mesh

	if m.File() != nil {
		t.Fatalf("File = %v, want nil", m.File())
	}
	if mtu, err := m.MTU(); err != nil || mtu != 1280 {
		t.Fatalf("MTU = (%d, %v), want (1280, nil)", mtu, err)
	}
	if name, err := m.Name(); err != nil || name != "opensase-mesh" {
		t.Fatalf("Name = (%q, %v), want (opensase-mesh, nil)", name, err)
	}
	if bs := m.BatchSize(); bs != 1 {
		t.Fatalf("BatchSize = %d, want 1", bs)
	}

	select {
	case ev, ok := <-m.Events():
		if !ok || ev != tun.EventUp {
			t.Fatalf("Events = (%v, %v), want (EventUp, true)", ev, ok)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for EventUp")
	}
	select {
	case ev, ok := <-m.Events():
		t.Fatalf("unexpected second event (%v, %v) before Close", ev, ok)
	default:
	}

	// Start a blocking Read and confirm Close unblocks it with os.ErrClosed.
	readDone := make(chan error, 1)
	go func() {
		bufs, sizes := tunmuxAllocBufs(1, 16, 1500)
		n, err := m.Read(bufs, sizes, 16)
		if n != 0 {
			readDone <- errors.New("expected 0 packets after Close")
			return
		}
		readDone <- err
	}()

	select {
	case err := <-readDone:
		t.Fatalf("meshTUN.Read returned before Close: %v", err)
	case <-time.After(20 * time.Millisecond):
	}

	if err := m.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	select {
	case err := <-readDone:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("pending Read error = %v, want os.ErrClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not unblock pending meshTUN.Read")
	}

	// Events channel is closed after Close.
	select {
	case _, ok := <-m.Events():
		if ok {
			t.Fatal("Events channel still open after Close")
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for Events to close")
	}

	// Close is idempotent.
	if err := m.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	// Subsequent Read and Write return os.ErrClosed.
	bufs, sizes := tunmuxAllocBufs(1, 16, 1500)
	if n, err := m.Read(bufs, sizes, 16); n != 0 || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Read after Close = (%d, %v), want (0, os.ErrClosed)", n, err)
	}
	pkt := tunmuxTCP4(e.peerA4, 50300, e.localV4, 22, packet.FlagSYN, nil)
	if n, err := m.Write([][]byte{tunmuxWithOffset(16, pkt)}, 16); n != 0 || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Write after Close = (%d, %v), want (0, os.ErrClosed)", n, err)
	}

	// Read after Close returns os.ErrClosed even when packets were buffered before Close.
	m2 := newMeshTUN(e.fw, 1420)
	if mtu, err := m2.MTU(); err != nil || mtu != 1420 {
		t.Fatalf("m2.MTU = (%d, %v), want (1420, nil)", mtu, err)
	}
	m2.enqueue(pkt)
	_ = m2.Close()
	if n, err := m2.Read(bufs, sizes, 16); n != 0 || !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Read after Close with buffered packet = (%d, %v), want (0, os.ErrClosed)", n, err)
	}
}

func TestTunMuxConcurrent(t *testing.T) {
	e := newTunMuxEnv(t, true)
	e.router.set(e.peerA4, true)

	// Open one Edge flow so edgeTUN.Write has an allowed flow concurrently with meshTUN.Write.
	e.inner.in <- tunmuxTCP4(e.localV4, 43000, e.internet4, 443, packet.FlagSYN, nil)
	_ = tunmuxReadBatch(t, e.edge, 2, 16)

	var readers sync.WaitGroup
	readers.Go(func() {
		bufs, sizes := tunmuxAllocBufs(4, 16, 1500)
		for {
			if _, err := e.edge.Read(bufs, sizes, 16); err != nil {
				return
			}
		}
	})
	readers.Go(func() {
		bufs, sizes := tunmuxAllocBufs(4, 16, 1500)
		for {
			if _, err := e.mesh.Read(bufs, sizes, 16); err != nil {
				return
			}
		}
	})

	var workers sync.WaitGroup
	workers.Go(func() {
		for i := range 200 {
			port := uint16(30000 + i%32)
			e.inner.in <- tunmuxTCP4(e.localV4, port, e.peerA4, 22, packet.FlagSYN, nil)
			e.inner.in <- tunmuxTCP4(e.localV4, port, e.internet4, 443, packet.FlagSYN, nil)
		}
	})
	workers.Go(func() {
		for i := range 200 {
			port := uint16(51000 + i%32)
			allowed := tunmuxWithOffset(16, tunmuxTCP4(e.peerA4, port, e.localV4, 22, packet.FlagSYN, nil))
			denied := tunmuxWithOffset(16, tunmuxTCP4(e.peerA4, port, e.localV4, 80, packet.FlagSYN, nil))
			nonPeer := tunmuxWithOffset(16, tunmuxTCP4(e.otherTun4, port, e.localV4, 22, packet.FlagSYN, nil))
			_, _ = e.mesh.Write([][]byte{allowed, denied, nonPeer}, 16)
		}
	})
	workers.Go(func() {
		reply := tunmuxWithOffset(16, tunmuxTCP4(e.internet4, 443, e.localV4, 43000, packet.FlagSYN|packet.FlagACK, nil))
		for range 200 {
			_, _ = e.edge.Write([][]byte{reply}, 16)
		}
	})
	workers.Go(func() {
		for i := range 200 {
			e.router.set(e.peerA4, i%2 == 0)
			_ = e.mesh.dropped()
		}
	})

	workers.Wait()
	_ = e.mesh.Close()
	_ = e.edge.Close()
	readers.Wait()
}
