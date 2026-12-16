package edge

import (
	"crypto/tls"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/yuky2020/opensase/internal/wgtls"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/pqsession"
)

// TCP tunnel connections (ADR-0056): WireGuard over TLS on the session port, ALPN
// api.WGOverTLSALPN.
const (
	// tunnelIdleTimeout closes a connection with no frame for this long. Clients send a
	// WireGuard keepalive at least every 25 s.
	tunnelIdleTimeout = 90 * time.Second
	// tunnelRecheck is how often a connection re-checks that its device still has a session
	// with the current certificate (revocation, renewal, session moved).
	tunnelRecheck = 30 * time.Second
	// maxTunnelsPerDevice bounds the connections of one device. A new one beyond it closes
	// the oldest, so a client that reconnects before the old connection times out is not
	// locked out.
	maxTunnelsPerDevice = 2
)

// tunnelConns tracks the open TCP tunnel connections per device.
type tunnelConns struct {
	mu     sync.Mutex
	byDev  map[string][]*wgtls.Endpoint
	closed bool
}

// add registers ep for device and returns the connections it displaced.
func (t *tunnelConns) add(device string, ep *wgtls.Endpoint) (evicted []*wgtls.Endpoint, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, false
	}
	if t.byDev == nil {
		t.byDev = map[string][]*wgtls.Endpoint{}
	}
	list := append(t.byDev[device], ep)
	if over := len(list) - maxTunnelsPerDevice; over > 0 {
		evicted = slices.Clone(list[:over])
		list = list[over:]
	}
	t.byDev[device] = list
	return evicted, true
}

func (t *tunnelConns) remove(device string, ep *wgtls.Endpoint) {
	t.mu.Lock()
	defer t.mu.Unlock()
	list := slices.DeleteFunc(t.byDev[device], func(x *wgtls.Endpoint) bool { return x == ep })
	if len(list) == 0 {
		delete(t.byDev, device)
		return
	}
	t.byDev[device] = list
}

func (t *tunnelConns) count(device string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.byDev[device])
}

// closeAll closes every connection and refuses new ones (server shutdown).
func (t *tunnelConns) closeAll() {
	t.mu.Lock()
	t.closed = true
	all := t.byDev
	t.byDev = nil
	t.mu.Unlock()
	for _, list := range all {
		for _, ep := range list {
			_ = ep.Close()
		}
	}
}

// newSessionServer returns the session-setup HTTP server. Besides HTTP/1.1 and HTTP/2 for the
// session API it accepts TCP tunnel connections (ALPN api.WGOverTLSALPN).
func (e *Edge) newSessionServer(addr string) *http.Server {
	srv := &http.Server{
		Addr:              addr,
		Handler:           (&sessionServer{e: e}).handler(),
		TLSConfig:         e.sessionTLSConfig(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){
			api.WGOverTLSALPN: func(_ *http.Server, c *tls.Conn, _ http.Handler) { e.serveTunnel(c) },
		},
	}
	// A non-nil TLSNextProto turns off automatic HTTP/2; ask for it explicitly.
	srv.Protocols = new(http.Protocols)
	srv.Protocols.SetHTTP1(true)
	srv.Protocols.SetHTTP2(true)
	srv.RegisterOnShutdown(e.tunnels.closeAll)
	return srv
}

// tunnelDeviceLive reports whether device id of tenant has a session on this Edge set up
// with the certificate serial.
func (e *Edge) tunnelDeviceLive(id pki.Identity, serial string) bool {
	e.reg.mu.Lock()
	d := e.reg.devices[id.DeviceID]
	ok := d != nil && d.tenantID == id.TenantID && d.hasPeer
	e.reg.mu.Unlock()
	return ok && e.reg.serial(id.DeviceID) == serial
}

// serveTunnel carries WireGuard packets between one TCP tunnel connection and the bind. The
// TLS handshake is done (http.Server ran it with sessionTLSConfig, which requires a device
// certificate). The device must have a session here with this certificate: the tunnel
// connection is opened after POST /v1/session, never instead of it.
func (e *Edge) serveTunnel(c *tls.Conn) {
	defer c.Close()
	cs := c.ConnectionState()
	if pqsession.CheckPostQuantum(cs) != nil || e.wgBind == nil {
		return
	}
	id, err := pki.VerifyPeerChains(cs.VerifiedChains, e.cfg.Root)
	if err != nil || id.Kind != pki.PeerDevice {
		return
	}
	serial := cs.VerifiedChains[0][0].SerialNumber.String()
	if !e.tunnelDeviceLive(id, serial) {
		e.log.Info("TCP tunnel refused: no session with this certificate", "device", id.DeviceID)
		return
	}
	ep := wgtls.NewEndpoint(c)
	defer func() { _ = ep.Close() }()
	evicted, ok := e.tunnels.add(id.DeviceID, ep)
	if !ok {
		return
	}
	defer e.tunnels.remove(id.DeviceID, ep)
	for _, old := range evicted {
		_ = old.Close()
	}
	e.log.Info("TCP tunnel open", "device", id.DeviceID, "remote", c.RemoteAddr().String())
	defer e.log.Info("TCP tunnel closed", "device", id.DeviceID)

	buf := make([]byte, wgtls.MaxFrame)
	checked := time.Now()
	for {
		_ = c.SetReadDeadline(time.Now().Add(tunnelIdleTimeout))
		n, err := wgtls.ReadFrame(c, buf)
		if err != nil {
			return
		}
		if now := time.Now(); now.Sub(checked) >= tunnelRecheck {
			if !e.tunnelDeviceLive(id, serial) {
				e.log.Info("TCP tunnel closed: session ended or certificate superseded", "device", id.DeviceID)
				return
			}
			checked = now
		}
		if !e.wgBind.deliver(ep, slices.Clone(buf[:n])) {
			return
		}
	}
}
