package mobile

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/yuky2020/opensase/internal/wgtls"
)

// transportMode is how the WireGuard bind reaches the Edge (ADR-0056).
type transportMode int32

const (
	modeUDP  transportMode = iota // UDP only (default)
	modeTCP                       // TLS stream on the Edge session port, ALPN api.WGOverTLSALPN
	modeDual                      // probing UDP while traffic flows on TCP: see probePacket
)

// probePacket reports whether a WireGuard message is sent over UDP too in dual mode:
// handshake initiations and responses (types 1 and 2) and keepalives (an empty transport
// message, 32 bytes). They are small, and the Edge answers a handshake over the path its copy
// arrived on first, so a working UDP path shows up as UDP packets received, without
// duplicating the data traffic.
func probePacket(b []byte) bool {
	if len(b) < 4 || b[1] != 0 || b[2] != 0 || b[3] != 0 {
		return false
	}
	return b[0] == 1 || b[0] == 2 || (b[0] == 4 && len(b) == 32)
}

func (m transportMode) String() string {
	if m == modeUDP {
		return "udp"
	}
	return "tcp"
}

const (
	linkQueue    = 256
	maxRedial    = 30 * time.Second
	minRedialDef = time.Second
)

// transportBind is the client's WireGuard bind: the UDP bind plus a TLS stream to the Edge
// for networks that block UDP. WireGuard's handshake, keys and post-quantum PSK do not
// change; only the way packets reach the Edge does. The peer endpoint WireGuard knows stays
// the Edge's UDP endpoint: packets from the stream are reported as coming from it, so
// switching modes never leaves WireGuard with an endpoint the other mode cannot use.
type transportBind struct {
	udp       conn.Bind
	dial      func(ctx context.Context) (net.Conn, error)
	log       *slog.Logger
	minRedial time.Duration

	mode  atomic.Int32
	udpRx atomic.Uint64 // packets received over UDP

	mu      sync.Mutex
	open    bool
	in      chan []byte
	closed  chan struct{}
	ctx     context.Context // cancelled by Close
	cancel  context.CancelFunc
	link    *wgtls.Endpoint
	dialing bool
	gen     uint64        // bumped by ResetLink, SetMode(modeUDP) and Close
	edgeEP  conn.Endpoint // last endpoint parsed: the Edge's UDP endpoint
	redial  time.Duration // current back-off
}

var _ conn.Bind = (*transportBind)(nil)

func newTransportBind(udp conn.Bind, dial func(ctx context.Context) (net.Conn, error), log *slog.Logger) *transportBind {
	return &transportBind{udp: udp, dial: dial, log: log, minRedial: minRedialDef}
}

// SetMode switches the transport. Leaving TCP closes the stream; entering TCP or dual mode
// dials it.
func (b *transportBind) SetMode(m transportMode) {
	if transportMode(b.mode.Swap(int32(m))) == m {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if m == modeUDP {
		b.dropLinkLocked()
		return
	}
	b.ensureLinkLocked()
}

// Mode returns the current transport.
func (b *transportBind) Mode() transportMode { return transportMode(b.mode.Load()) }

// UDPRx returns the number of packets received over UDP so far.
func (b *transportBind) UDPRx() uint64 { return b.udpRx.Load() }

// ResetLink closes the stream and, if still needed, dials again: the session moved to
// another Edge or was renewed with another certificate.
func (b *transportBind) ResetLink() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.dropLinkLocked()
	b.redial = 0
	if b.Mode() != modeUDP {
		b.ensureLinkLocked()
	}
}

func (b *transportBind) linkUp() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.link != nil
}

// dropLinkLocked closes the stream and invalidates dials in flight.
func (b *transportBind) dropLinkLocked() {
	b.gen++
	if b.link != nil {
		_ = b.link.Close()
		b.link = nil
	}
}

// ensureLinkLocked starts a dial if the bind is open and there is no stream or dial.
func (b *transportBind) ensureLinkLocked() {
	if !b.open || b.link != nil || b.dialing {
		return
	}
	b.dialing = true
	go b.dialLoop(b.ctx, b.gen, b.redial)
}

// dialLoop dials until it succeeds, the bind closes, or gen changes.
func (b *transportBind) dialLoop(ctx context.Context, gen uint64, wait time.Duration) {
	for {
		if wait > 0 && !sleep(ctx, wait) {
			b.finishDial(gen, nil)
			return
		}
		c, err := b.dial(ctx)
		if err == nil {
			b.finishDial(gen, c)
			return
		}
		if ctx.Err() != nil {
			b.finishDial(gen, nil)
			return
		}
		b.log.Debug("TCP tunnel dial failed", "err", err)
		wait = min(max(2*wait, b.minRedial), maxRedial)
		b.mu.Lock()
		stale := gen != b.gen || b.Mode() == modeUDP
		b.redial = wait
		b.mu.Unlock()
		if stale {
			b.finishDial(gen, nil)
			return
		}
	}
}

// finishDial installs c as the stream if the dial is still current.
func (b *transportBind) finishDial(gen uint64, c net.Conn) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.dialing = false
	if c == nil {
		if b.open && gen != b.gen && b.Mode() != modeUDP {
			b.ensureLinkLocked() // superseded by ResetLink: dial for the new generation
		}
		return
	}
	if !b.open || gen != b.gen || b.Mode() == modeUDP {
		_ = c.Close()
		b.ensureLinkLocked()
		return
	}
	ep := wgtls.NewEndpoint(c)
	b.link = ep
	b.log.Info("TCP tunnel connected", "remote", c.RemoteAddr().String())
	go b.readLoop(ep, b.in, b.closed)
}

// readLoop delivers packets from one stream until it fails, then redials if still needed.
func (b *transportBind) readLoop(ep *wgtls.Endpoint, in chan<- []byte, closed <-chan struct{}) {
	buf := make([]byte, wgtls.MaxFrame)
	got := false
	for {
		n, err := wgtls.ReadFrame(ep.Conn(), buf)
		if err != nil {
			break
		}
		if !got {
			got = true
			b.mu.Lock()
			b.redial = 0 // the Edge accepted us: next drop redials at once
			b.mu.Unlock()
		}
		select {
		case in <- slices.Clone(buf[:n]):
		case <-closed:
			_ = ep.Close()
			return
		case <-ep.Done():
			return
		}
	}
	_ = ep.Close()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.link != ep {
		return // replaced or dropped on purpose
	}
	b.link = nil
	b.log.Info("TCP tunnel lost; reconnecting")
	if b.redial == 0 {
		b.redial = b.minRedial
	}
	b.ensureLinkLocked()
}

// Open opens the UDP bind, counts its packets, and adds a receive function for the stream.
func (b *transportBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.udp.Open(port)
	if err != nil {
		return nil, 0, err
	}
	out := make([]conn.ReceiveFunc, 0, len(fns)+1)
	for _, fn := range fns {
		out = append(out, func(p [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := fn(p, sizes, eps)
			if n > 0 {
				b.udpRx.Add(uint64(n))
			}
			return n, err
		})
	}
	in, closed := make(chan []byte, linkQueue), make(chan struct{})
	b.mu.Lock()
	b.in, b.closed, b.open = in, closed, true
	b.ctx, b.cancel = context.WithCancel(context.Background())
	if b.Mode() != modeUDP {
		b.ensureLinkLocked()
	}
	b.mu.Unlock()
	out = append(out, func(p [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		var pkt []byte
		select {
		case pkt = <-in:
		case <-closed:
			return 0, net.ErrClosed
		}
		b.mu.Lock()
		from := b.edgeEP
		b.mu.Unlock()
		n := 0
		for {
			sizes[n] = copy(p[n], pkt)
			eps[n] = from
			n++
			if n == len(p) {
				return n, nil
			}
			select {
			case pkt = <-in:
			default:
				return n, nil
			}
		}
	})
	return out, actual, nil
}

// Close closes the UDP bind and the stream and ends the stream receive function.
func (b *transportBind) Close() error {
	b.mu.Lock()
	if b.open {
		b.open = false
		close(b.closed)
		b.cancel()
		b.dropLinkLocked()
	}
	b.mu.Unlock()
	return b.udp.Close()
}

var errNoLink = errors.New("mobile: TCP tunnel not connected")

// Send sends over UDP, over the stream, or both, by mode. Without a stream the packets are
// dropped (WireGuard retransmits handshakes; the stream is being dialled).
func (b *transportBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	m := b.Mode()
	var udpErr error
	switch m {
	case modeUDP:
		return b.udp.Send(bufs, ep)
	case modeDual:
		var probes [][]byte
		for _, p := range bufs {
			if probePacket(p) {
				probes = append(probes, p)
			}
		}
		if len(probes) > 0 {
			udpErr = b.udp.Send(probes, ep)
		}
	}
	b.mu.Lock()
	link := b.link
	if link == nil {
		b.ensureLinkLocked()
	}
	b.mu.Unlock()
	if link == nil {
		if m == modeDual {
			return udpErr
		}
		return nil
	}
	if err := link.Send(bufs); err != nil {
		if m == modeDual && udpErr == nil {
			return nil
		}
		return errors.Join(errNoLink, err)
	}
	return nil
}

func (b *transportBind) SetMark(mark uint32) error { return b.udp.SetMark(mark) }

// ParseEndpoint parses the Edge's UDP endpoint and remembers it as the source of stream
// packets.
func (b *transportBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ep, err := b.udp.ParseEndpoint(s)
	if err == nil {
		b.mu.Lock()
		b.edgeEP = ep
		b.mu.Unlock()
	}
	return ep, err
}

func (b *transportBind) BatchSize() int { return b.udp.BatchSize() }
