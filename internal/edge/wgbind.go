package edge

import (
	"net"
	"sync"

	wgconn "golang.zx2c4.com/wireguard/conn"

	"github.com/yuky2020/opensase/internal/wgtls"
)

// tcpQueue is the number of packets from TCP tunnel connections buffered for WireGuard. A
// full queue blocks the connection readers, which pushes back on the clients through TCP.
const tcpQueue = 1024

// tcpPacket is one WireGuard packet received on a TCP tunnel connection (ADR-0056).
type tcpPacket struct {
	ep  *wgtls.Endpoint
	pkt []byte
}

// edgeBind is the Edge's WireGuard bind: the UDP bind plus packets from TCP tunnel
// connections. Packets go back on the connection they came from: WireGuard sets a peer's
// endpoint to the source of its latest authenticated packet, so a client that moves between
// UDP and TCP is followed without extra state.
type edgeBind struct {
	udp wgconn.Bind

	mu     sync.Mutex
	in     chan tcpPacket // nil while closed
	closed chan struct{}  // closed by Close; nil while closed
}

var _ wgconn.Bind = (*edgeBind)(nil)

func newEdgeBind(udp wgconn.Bind) *edgeBind { return &edgeBind{udp: udp} }

// Open opens the UDP bind and adds a receive function for TCP tunnel packets.
func (b *edgeBind) Open(port uint16) ([]wgconn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.udp.Open(port)
	if err != nil {
		return nil, 0, err
	}
	in, closed := make(chan tcpPacket, tcpQueue), make(chan struct{})
	b.mu.Lock()
	b.in, b.closed = in, closed
	b.mu.Unlock()
	recv := func(packets [][]byte, sizes []int, eps []wgconn.Endpoint) (int, error) {
		var p tcpPacket
		select {
		case p = <-in:
		case <-closed:
			return 0, net.ErrClosed
		}
		n := 0
		for {
			sizes[n] = copy(packets[n], p.pkt)
			eps[n] = p.ep
			n++
			if n == len(packets) {
				return n, nil
			}
			select {
			case p = <-in:
			default:
				return n, nil
			}
		}
	}
	return append(fns, recv), actual, nil
}

// deliver queues one packet from a TCP tunnel connection. It blocks while the queue is full
// and returns false if the bind is closed or the endpoint is closed.
func (b *edgeBind) deliver(ep *wgtls.Endpoint, pkt []byte) bool {
	b.mu.Lock()
	in, closed := b.in, b.closed
	b.mu.Unlock()
	if in == nil {
		return false
	}
	select {
	case in <- tcpPacket{ep: ep, pkt: pkt}:
		return true
	case <-closed:
		return false
	case <-ep.Done():
		return false
	}
}

// Close closes the UDP bind and ends the TCP receive function. TCP connections stay open:
// they belong to the session server, and a bind reopened by WireGuard picks them up again.
func (b *edgeBind) Close() error {
	b.mu.Lock()
	if b.closed != nil {
		close(b.closed)
		b.in, b.closed = nil, nil
	}
	b.mu.Unlock()
	return b.udp.Close()
}

// Send sends to a TCP endpoint on its connection and to any other endpoint over UDP.
func (b *edgeBind) Send(bufs [][]byte, ep wgconn.Endpoint) error {
	if t, ok := ep.(*wgtls.Endpoint); ok {
		return t.Send(bufs)
	}
	return b.udp.Send(bufs, ep)
}

func (b *edgeBind) SetMark(mark uint32) error { return b.udp.SetMark(mark) }

// ParseEndpoint parses UDP endpoints only: TCP endpoints come from connections, never from
// configuration.
func (b *edgeBind) ParseEndpoint(s string) (wgconn.Endpoint, error) { return b.udp.ParseEndpoint(s) }

func (b *edgeBind) BatchSize() int { return b.udp.BatchSize() }
