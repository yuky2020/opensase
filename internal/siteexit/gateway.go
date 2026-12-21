package siteexit

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/yuky2020/opensase/pkg/packet"
)

const (
	gwDialTimeout = 10 * time.Second
	gwTCPIdle     = 6 * time.Minute // longer than the Edge's own TCP timeout
	gwUDPIdle     = 90 * time.Second
	gwMaxDialing  = 1024
	gwMaxFlows    = 16384
	gwMaxSources  = 65536
	gwSourceIdle  = 15 * time.Minute
)

// GatewayConfig configures a Gateway.
type GatewayConfig struct {
	MTU int
	// Enabled reports whether the signed policy of this connector lets traffic out of the
	// site now. It is checked on every packet.
	Enabled func() bool
	// Allowed reports whether the gateway may connect to an address (public, and not one of
	// the site's own).
	Allowed func(netip.Addr) bool
	// Dial opens a "tcp" or "udp" connection on the site's internet line, outside the tunnel.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Send sends a wrapped packet through the tunnel to the Edge.
	Send func(pkt []byte)
	Log  *slog.Logger
}

// Gateway is the connector end of a site exit: it terminates the TCP and UDP flows that the
// Edge sends and opens each one again from the site's own internet line. It is the second
// enforcement point of the site's egress setting, after the Edge.
type Gateway struct {
	cfg    GatewayConfig
	net    *Net
	ctx    context.Context
	cancel context.CancelFunc
	flows  atomic.Int64

	mu      sync.RWMutex
	sources map[netip.Addr]*source // inner source address -> where its replies go
}

type source struct {
	outer    netip.Addr // tunnel address the Edge sent from
	local    netip.Addr // tunnel address of this connector
	lastSeen atomic.Int64
}

// NewGateway starts a gateway.
func NewGateway(cfg GatewayConfig) (*Gateway, error) {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	g := &Gateway{cfg: cfg, sources: map[netip.Addr]*source{}}
	g.ctx, g.cancel = context.WithCancel(context.Background())
	var err error
	if g.net, err = NewNet(cfg.MTU, g.reply); err != nil {
		g.cancel()
		return nil, err
	}
	tf := tcp.NewForwarder(g.net.st, 0, gwMaxDialing, g.serveTCP)
	g.net.st.SetTransportProtocolHandler(tcp.ProtocolNumber, tf.HandlePacket)
	uf := udp.NewForwarder(g.net.st, g.serveUDP)
	g.net.st.SetTransportProtocolHandler(udp.ProtocolNumber, uf.HandlePacket)
	return g, nil
}

// Close ends every flow.
func (g *Gateway) Close() {
	g.cancel()
	g.net.Close()
}

// Receive handles a packet that came from the Edge through the tunnel. It returns false for a
// packet that is not for the gateway, which then takes its normal way.
func (g *Gateway) Receive(pkt []byte) bool {
	var p packet.Packet
	if packet.Parse(pkt, &p) != nil || !Is(&p) {
		return false
	}
	dir, src, dst, inner, ok := Unwrap(pkt)
	if !ok || dir != ToSite || !g.cfg.Enabled() {
		return true // never hand it to the kernel
	}
	var in packet.Packet
	if packet.Parse(inner, &in) != nil || in.FragmentOffset > 0 ||
		(in.Protocol != packet.ProtoTCP && in.Protocol != packet.ProtoUDP) {
		return true
	}
	if !g.learn(in.Src, src, dst, time.Now()) {
		return true
	}
	g.net.Inject(append([]byte(nil), inner...))
	return true
}

// learn remembers where the replies to inner go. It returns false when the table is full.
func (g *Gateway) learn(inner, outer, local netip.Addr, now time.Time) bool {
	g.mu.RLock()
	s := g.sources[inner]
	g.mu.RUnlock()
	if s != nil && s.outer == outer && s.local == local {
		s.lastSeen.Store(now.UnixNano())
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.sources) >= gwMaxSources {
		for a, o := range g.sources {
			if now.Sub(time.Unix(0, o.lastSeen.Load())) > gwSourceIdle {
				delete(g.sources, a)
			}
		}
		if len(g.sources) >= gwMaxSources {
			return false
		}
	}
	s = &source{outer: outer, local: local}
	s.lastSeen.Store(now.UnixNano())
	g.sources[inner] = s
	return true
}

// reply wraps a packet of the userspace stack and sends it to the Edge.
func (g *Gateway) reply(pkt []byte) {
	var p packet.Packet
	if packet.Parse(pkt, &p) != nil || !g.cfg.Enabled() {
		return
	}
	g.mu.RLock()
	s := g.sources[p.Dst]
	g.mu.RUnlock()
	if s == nil {
		return
	}
	if out, err := Wrap(FromSite, s.local, s.outer, pkt); err == nil {
		g.cfg.Send(out)
	}
}

// admit counts a new flow to dst; release undoes it.
func (g *Gateway) admit(network string, dst netip.AddrPort) bool {
	if !g.cfg.Allowed(dst.Addr().Unmap()) {
		g.cfg.Log.Info("site exit refused: not a public address", "network", network, "dst", dst.String())
		return false
	}
	if g.flows.Add(1) > gwMaxFlows {
		g.flows.Add(-1)
		g.cfg.Log.Warn("site exit refused: too many flows", "limit", gwMaxFlows)
		return false
	}
	return true
}

func (g *Gateway) release() { g.flows.Add(-1) }

func (g *Gateway) serveTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	dst := addrPort(id.LocalAddress, id.LocalPort)
	if !g.admit("tcp", dst) {
		r.Complete(true)
		return
	}
	defer g.release()
	// Connect first: the device sees a refused connection as refused.
	ctx, cancel := context.WithTimeout(g.ctx, gwDialTimeout)
	up, err := g.cfg.Dial(ctx, "tcp", dst.String())
	cancel()
	if err != nil {
		g.cfg.Log.Debug("site exit: connect failed", "dst", dst.String(), "err", err)
		r.Complete(true)
		return
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		_ = up.Close()
		r.Complete(true)
		return
	}
	r.Complete(false)
	relay(g.ctx, gonet.NewTCPConn(&wq, ep), up, gwTCPIdle)
}

func (g *Gateway) serveUDP(r *udp.ForwarderRequest) {
	id := r.ID()
	dst := addrPort(id.LocalAddress, id.LocalPort)
	if !g.admit("udp", dst) {
		return
	}
	up, err := g.cfg.Dial(g.ctx, "udp", dst.String()) // an address: does not block
	if err != nil {
		g.release()
		return
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		_ = up.Close()
		g.release()
		return
	}
	go func() {
		defer g.release()
		relay(g.ctx, gonet.NewUDPConn(&wq, ep), up, gwUDPIdle)
	}()
}

// relay copies between a and b until both directions end, one fails, no data moves for idle,
// or ctx ends. It closes both. One Read is one Write, so datagrams keep their boundaries.
func relay(ctx context.Context, a, b net.Conn, idle time.Duration) {
	closeBoth := func() { _ = a.Close(); _ = b.Close() }
	defer closeBoth()
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	timer := time.AfterFunc(idle, closeBoth)
	defer timer.Stop()
	var wg sync.WaitGroup
	for _, d := range [][2]net.Conn{{a, b}, {b, a}} {
		wg.Go(func() {
			if !copyConn(d[1], d[0], func() { timer.Reset(idle) }) {
				closeBoth()
			}
		})
	}
	wg.Wait()
}

// copyConn copies src to dst. It returns true after a clean end of src, passed on to dst.
func copyConn(dst, src net.Conn, active func()) bool {
	_, datagrams := src.(net.PacketConn)
	buf := make([]byte, 64<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			active()
			if _, werr := dst.Write(buf[:n]); werr != nil && !datagrams {
				return false
			}
		}
		switch {
		case err == nil:
		case datagrams && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) && isRefused(err):
			// An ICMP error from the destination: the flow ends when it is idle.
		case errors.Is(err, io.EOF) && !datagrams:
			cw, ok := dst.(interface{ CloseWrite() error })
			return ok && cw.CloseWrite() == nil
		default:
			return false
		}
	}
}
