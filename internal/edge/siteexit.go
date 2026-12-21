package edge

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yuky2020/opensase/internal/siteexit"
	"github.com/yuky2020/opensase/pkg/packet"
)

// Exits through a site (ADR-0060, amendment "transport to a site").
//
// WireGuard picks the peer by destination address, so a packet to a public address cannot be
// routed to a site's connector. The Edge wraps it (package siteexit) in a packet from the
// device's tunnel address to the connector's, which WireGuard and the backbone carry like any
// device-to-device packet. The outer addresses are not trusted for anything but transport: a
// reply is accepted only from a connector that opens the site's exit, for a flow that this
// Edge sent to that site.
//
// Connections that the Edge itself opens (inspected web flows, steered names) go the same way,
// from a userspace stack that uses the device's tunnel address.

// errNoSite reports that no connector of the site is available.
var errNoSite = errors.New("edge: the site of the forwarding rule has no live connector")

const (
	siteRouteTTL = time.Second // how long a route decision is reused
	sitePortMin  = 32768
	sitePorts    = 65536 - sitePortMin
)

// siteRoute is the way to the connector that opens a site's exit.
type siteRoute struct {
	addr   netip.Addr // the connector's IPv4 tunnel address
	remote bool       // on another Edge, across the backbone
	up     bool
	at     time.Time
}

type siteExits struct {
	e     *Edge
	peers atomic.Pointer[func([]byte) bool] // to a WireGuard peer of this Edge
	bb    atomic.Pointer[func([]byte) bool] // to a backbone peer

	mu     sync.RWMutex
	routes map[string]siteRoute // tenant + "/" + site ID

	netMu  sync.Mutex
	net    *siteexit.Net // started by the first dial
	closed bool

	ownMu sync.RWMutex
	own   map[packet.FlowKey]ownFlow // connections of net, by outgoing flow key
}

type ownFlow struct {
	d    *device
	site string
}

func newSiteExits(e *Edge) *siteExits {
	return &siteExits{e: e, routes: map[string]siteRoute{}, own: map[packet.FlowKey]ownFlow{}}
}

func (s *siteExits) setPeers(send func([]byte) bool)    { s.peers.Store(&send) }
func (s *siteExits) setBackbone(send func([]byte) bool) { s.bb.Store(&send) }

func (s *siteExits) close() {
	s.netMu.Lock()
	defer s.netMu.Unlock()
	s.closed = true
	if s.net != nil {
		s.net.Close()
		s.net = nil
	}
}

func deliver(to *atomic.Pointer[func([]byte) bool], pkt []byte) bool {
	f := to.Load()
	return f != nil && (*f)(pkt)
}

// route returns the way to site of tenant; up is false when no connector is available.
func (s *siteExits) route(tenant, site string, now time.Time) (siteRoute, bool) {
	key := tenant + "/" + site
	s.mu.RLock()
	r, ok := s.routes[key]
	s.mu.RUnlock()
	if ok && now.Sub(r.at) < siteRouteTTL {
		return r, r.up
	}
	r = s.lookup(tenant, key)
	r.at = now
	s.mu.Lock()
	if len(s.routes) > 4096 { // sites that are gone
		clear(s.routes)
	}
	s.routes[key] = r
	s.mu.Unlock()
	return r, r.up
}

func (s *siteExits) lookup(tenant, key string) siteRoute {
	exits := s.e.reg.exits.Load()
	if exits == nil {
		return siteRoute{}
	}
	for _, d := range (*exits)[key] {
		s.e.reg.mu.Lock()
		addr, _, hasAddr := d.tunnelAddrs()
		live := d.liveLocked()
		s.e.reg.mu.Unlock()
		if !hasAddr {
			continue
		}
		if live {
			return siteRoute{addr: addr, up: true}
		}
		if s.e.bb != nil && s.e.bb.peerUpForDevice(d.id, tenant) {
			return siteRoute{addr: addr, remote: true, up: true}
		}
	}
	return siteRoute{}
}

// send wraps pkt, a packet of device d, and sends it to site. It drops the packet when the
// site is not available: a flow never changes its exit.
func (s *siteExits) send(d *device, site string, pkt []byte, now time.Time) {
	r, up := s.route(d.tenantID, site, now)
	if !up {
		return
	}
	s.e.reg.mu.Lock()
	src, _, ok := d.tunnelAddrs()
	s.e.reg.mu.Unlock()
	if !ok {
		return
	}
	out, err := siteexit.Wrap(siteexit.ToSite, src, r.addr, pkt)
	if err != nil {
		return
	}
	if r.remote {
		deliver(&s.bb, out)
	} else {
		deliver(&s.peers, out)
	}
}

// fromDevice handles a wrapped packet that device d, a peer of this Edge, sent.
func (s *siteExits) fromDevice(d *device, pkt []byte, now time.Time) {
	c := d.compiled.Load()
	dir, src, dst, inner, ok := siteexit.Unwrap(pkt)
	if !ok || dir != siteexit.FromSite || c == nil || c.SiteEgress() == "" || s.e.reg.byTunnelIP(src) != d {
		return
	}
	if s.reply(d.tenantID, c.SiteEgress(), inner, now) {
		return
	}
	// The flow belongs to an Edge across the backbone, where the device is.
	to := s.e.reg.byTunnelIP(dst)
	if s.e.bb != nil && to != nil && to.tenantID == d.tenantID && s.e.bb.peerUpForDevice(to.id, to.tenantID) {
		deliver(&s.bb, append([]byte(nil), pkt...))
	}
}

// fromBackbone handles a wrapped packet from another Edge. The caller checked that src and dst
// are devices of one tenant, src on another Edge and dst live here.
func (s *siteExits) fromBackbone(src, dst *device, pkt []byte) {
	dir, _, _, inner, ok := siteexit.Unwrap(pkt)
	if !ok {
		return
	}
	switch dir {
	case siteexit.ToSite: // the other Edge decided the flow; the connector checks the site
		if c := dst.compiled.Load(); c != nil && c.SiteEgress() != "" {
			deliver(&s.peers, append([]byte(nil), pkt...))
		}
	case siteexit.FromSite:
		if c := src.compiled.Load(); c != nil && c.SiteEgress() != "" {
			s.reply(src.tenantID, c.SiteEgress(), inner, time.Now())
		}
	}
}

// reply delivers inner, which came back from site of tenant, to the flow it belongs to. It
// returns false when this Edge has no such flow.
func (s *siteExits) reply(tenant, site string, inner []byte, now time.Time) bool {
	var p packet.Packet
	if packet.Parse(inner, &p) != nil || p.FragmentOffset > 0 {
		return false
	}
	key := p.FlowKey().Reverse()
	if cn := s.e.ct.get(key); cn != nil && cn.site != "" {
		d := s.e.reg.get(cn.deviceID)
		if cn.site != site || d == nil || d.tenantID != tenant {
			return false
		}
		if !cn.blocked.Load() {
			cn.touch(now, len(inner), false, &p)
			deliver(&s.peers, append([]byte(nil), inner...))
		}
		return true
	}
	s.ownMu.RLock()
	o, ok := s.own[key]
	s.ownMu.RUnlock()
	if !ok || o.site != site || o.d.tenantID != tenant {
		return false
	}
	if n := s.stack(); n != nil {
		n.Inject(append([]byte(nil), inner...))
	}
	return true
}

func (s *siteExits) stack() *siteexit.Net {
	s.netMu.Lock()
	defer s.netMu.Unlock()
	return s.net
}

// dial opens a connection ("tcp" or "udp") to dst that leaves from site, on behalf of d. The
// error is errNoSite when the site is not available.
func (s *siteExits) dial(ctx context.Context, network string, d *device, site string, dst netip.AddrPort) (net.Conn, error) {
	if _, up := s.route(d.tenantID, site, time.Now()); !up {
		return nil, errNoSite
	}
	s.netMu.Lock()
	if s.net == nil && !s.closed {
		n, err := siteexit.NewNet(s.e.cfg.MTU, s.fromOwn)
		if err != nil {
			s.netMu.Unlock()
			return nil, err
		}
		s.net = n
	}
	n := s.net
	s.netMu.Unlock()
	if n == nil {
		return nil, net.ErrClosed
	}
	s.e.reg.mu.Lock()
	src, src6, ok := d.tunnelAddrs()
	s.e.reg.mu.Unlock()
	if !ok {
		return nil, errNoSite
	}
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	if dst.Addr().Is6() {
		src = src6
	}
	proto := packet.ProtoTCP
	if network == "udp" {
		proto = packet.ProtoUDP
	}
	key, ok := s.reserve(packet.FlowKey{Proto: proto, Src: src, Dst: dst.Addr(), DstPort: dst.Port()}, ownFlow{d, site})
	if !ok {
		return nil, errors.New("edge: no free port for a site exit")
	}
	ctx, cancel := context.WithTimeout(ctx, inspectDialTimeout)
	defer cancel()
	c, err := n.Dial(ctx, network, netip.AddrPortFrom(src, key.SrcPort), dst)
	if err != nil {
		s.release(key)
		return nil, err
	}
	return &siteConn{Conn: c, release: func() { s.release(key) }}, nil
}

// reserve picks a source port for key that neither the device nor another connection uses.
func (s *siteExits) reserve(key packet.FlowKey, o ownFlow) (packet.FlowKey, bool) {
	s.ownMu.Lock()
	defer s.ownMu.Unlock()
	for range 64 {
		key.SrcPort = uint16(sitePortMin + rand.IntN(sitePorts)) //nolint:gosec // G404,G115: a port, not a secret; below 65536
		if _, used := s.own[key]; !used && s.e.ct.get(key) == nil {
			s.own[key] = o
			return key, true
		}
	}
	return key, false
}

func (s *siteExits) release(key packet.FlowKey) {
	s.ownMu.Lock()
	delete(s.own, key)
	s.ownMu.Unlock()
}

// fromOwn sends a packet of the Edge's userspace stack to the site of its connection.
func (s *siteExits) fromOwn(pkt []byte) {
	var p packet.Packet
	if packet.Parse(pkt, &p) != nil {
		return
	}
	s.ownMu.RLock()
	o, ok := s.own[p.FlowKey()]
	s.ownMu.RUnlock()
	if ok {
		s.send(o.d, o.site, pkt, time.Now())
	}
}

// siteConn is a connection through a site; closing it frees its port after the last packets.
type siteConn struct {
	net.Conn
	once    sync.Once
	release func()
}

const siteLinger = 10 * time.Second // for the end of the TCP connection

func (c *siteConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { time.AfterFunc(siteLinger, c.release) })
	return err
}

// CloseWrite half-closes a TCP connection.
func (c *siteConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
