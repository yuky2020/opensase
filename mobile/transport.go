package mobile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/device"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
)

// Transport preference (ADR-0056), persisted in stateDir/transport.
const (
	TransportAuto = "auto" // UDP, falling back to TCP 443 when UDP is blocked
	TransportTCP  = "tcp"  // always TCP 443

	transportFile = "transport"
	transportTick = time.Second
)

// SetTransport sets how the tunnel reaches the Edge: "auto" (UDP first, TCP 443 when UDP is
// blocked) or "tcp" (always TCP 443). The choice is saved and applies at once to a running
// tunnel.
func (e *Engine) SetTransport(mode string) error {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != TransportAuto && mode != TransportTCP {
		return fmt.Errorf("mobile: transport must be %q or %q", TransportAuto, TransportTCP)
	}
	if err := writeFileAtomic(e.stateDir, transportFile, []byte(mode+"\n")); err != nil {
		return err
	}
	e.transportTCP.Store(mode == TransportTCP)
	e.log.Info("transport preference set", "mode", mode)
	if rs := e.running.Load(); rs != nil {
		rs.notifyTransport()
	}
	return nil
}

// Transport returns the saved preference: "auto" or "tcp".
func (e *Engine) Transport() string {
	if e.transportTCP.Load() {
		return TransportTCP
	}
	return TransportAuto
}

// loadTransport reads the saved preference; a missing or unknown file means "auto".
func (e *Engine) loadTransport() {
	b, err := os.ReadFile(e.statePath(transportFile))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			e.log.Warn("transport preference unreadable; using auto", "err", err)
		}
		return
	}
	e.transportTCP.Store(strings.TrimSpace(string(b)) == TransportTCP)
}

// notifyTransport wakes the transport loop: the network or the preference changed.
func (rs *runState) notifyTransport() {
	select {
	case rs.transportNotify <- struct{}{}:
	default:
	}
}

// tunnelUserTimeout is how long data on the TCP tunnel may stay unacknowledged before the
// system closes the connection and the client dials again.
const tunnelUserTimeout = 20 * time.Second

type controlFunc = func(network, address string, c syscall.RawConn) error

// withUserTimeout adds the TCP user timeout to a dialer's Control function. A system that
// refuses it keeps its own, longer timeout.
func withUserTimeout(next controlFunc, d time.Duration, log *slog.Logger) controlFunc {
	return func(network, address string, c syscall.RawConn) error {
		if next != nil {
			if err := next(network, address, c); err != nil {
				return err
			}
		}
		var serr error
		if err := c.Control(func(fd uintptr) { serr = setTCPUserTimeout(fd, d) }); err != nil {
			return err
		}
		if serr != nil {
			log.Debug("TCP user timeout not set", "err", serr)
		}
		return nil
	}
}

// dialTunnel opens the TCP tunnel connection to the current session's Edge: the host and
// port of its session URL, TLS restricted to X25519MLKEM768 with the device certificate and
// ALPN api.WGOverTLSALPN.
func (e *Engine) dialTunnel(ctx context.Context, rs *runState) (net.Conn, error) {
	sess := rs.session()
	addr := urlHostPort(sess.edge.SessionURL)
	if addr == "" {
		return nil, fmt.Errorf("mobile: Edge %s has no session URL", sess.edge.ID)
	}
	cfg := mtlsConfig(rs.id.enrollment, pki.ServerEdge, sess.edge.ID)
	cfg.NextProtos = []string{api.WGOverTLSALPN}
	d := dialer(e.protect)
	// After sleep, or when a NAT forgot the connection, nothing answers and nothing closes it.
	// The Edge sends nothing on an idle tunnel, so a read deadline cannot tell; unacknowledged
	// keepalives can.
	d.Control = withUserTimeout(d.Control, tunnelUserTimeout, e.log)
	dial := d.DialContext
	if e.hosts != nil {
		dial = e.hosts.dialContext(d)
	}
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	tc, err := dialPQTLS(dctx, dial, cfg, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if p := tc.ConnectionState().NegotiatedProtocol; p != api.WGOverTLSALPN {
		tc.Close()
		return nil, fmt.Errorf("mobile: Edge %s does not offer the TCP tunnel (ALPN %q)", sess.edge.ID, p)
	}
	return tc, nil
}

// transportLoop picks UDP or TCP for the tunnel (ADR-0056) from the WireGuard handshake
// and the packets received over UDP.
func (e *Engine) transportLoop(rs *runState) {
	defer rs.wg.Done()
	forced := e.transportTCP.Load()
	f := newFallback(forced, time.Now())
	t := time.NewTicker(transportTick)
	defer t.Stop()
	for {
		prove := false
		select {
		case <-rs.ctx.Done():
			return
		case <-rs.transportNotify:
			prove = true
			now := time.Now()
			if fc := e.transportTCP.Load(); fc != forced {
				forced = fc
				f.setForced(forced, now)
			} else {
				f.reset(now)
				e.log.Debug("network or session changed, trying UDP first", "udp_rx", rs.tb.UDPRx())
			}
		case <-t.C:
		}
		hs, _, _ := peerStats(rs.dev)
		var last time.Time
		if hs > 0 {
			last = time.Unix(hs, 0)
		}
		next := f.step(time.Now(), last, rs.tb.UDPRx())
		if cur := rs.tb.Mode(); next != cur {
			rs.tb.SetMode(next)
			switch {
			case next == modeDual:
				e.log.Debug("probing UDP to the Edge")
			case cur == modeDual && next == modeTCP:
				e.log.Debug("UDP to the Edge still blocked")
			default:
				e.log.Info("tunnel transport changed", "transport", next.String(), "forced", forced)
				if e.isConnected() {
					e.emit("state", map[string]any{"state": StateConnected, "transport": next.String()})
				}
			}
			// Tell the Edge the new path at once (an authenticated packet moves its endpoint).
			rs.dev.SendKeepalivesToPeersWithCurrentKeypair()
		}
		// After a reset or leaving "always TCP", an idle Edge would never answer over UDP
		// and a working UDP path would look blocked: a handshake gets an answer over UDP.
		if prove && f.awaitingProof() {
			rs.initiateHandshake()
		}
	}
}

// initiateHandshake starts a WireGuard handshake with the current Edge, over the bind's
// current transport. WireGuard rate-limits initiations, so a repeat call is harmless.
func (rs *runState) initiateHandshake() {
	rs.sessMu.Lock()
	s := rs.sess
	rs.sessMu.Unlock()
	if s == nil || len(s.edgePub) != device.NoisePublicKeySize {
		return
	}
	var pk device.NoisePublicKey
	copy(pk[:], s.edgePub)
	if p := rs.dev.LookupPeer(pk); p != nil {
		_ = p.SendHandshakeInitiation(false)
	}
}
