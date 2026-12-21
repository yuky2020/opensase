package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/yuky2020/opensase/internal/clientnet"
	"github.com/yuky2020/opensase/internal/siteexit"
	"github.com/yuky2020/opensase/mobile"
	"github.com/yuky2020/opensase/pkg/netset"
	"github.com/yuky2020/opensase/pkg/tunneladdr"
)

// startSiteExit makes this Branch Connector the exit of its site (ADR-0060): forwarded flows
// that the Edge sends through the tunnel leave from the connector's own internet line. It
// carries traffic only while the signed policy says that the site allows it. Call it before
// StartDevice.
func startSiteExit(eng *mobile.Engine, mtu int, siteNets []netip.Prefix, mark uint32, log *slog.Logger) (func(), error) {
	// The mark keeps the connections out of the tunnel, like the sockets of direct links, and
	// follows the active uplink (ADR-0052).
	dialer := &net.Dialer{KeepAlive: 30 * time.Second, Control: clientnet.WANDialControl(mark, "")}
	gw, err := siteexit.NewGateway(siteexit.GatewayConfig{
		MTU:     mtu,
		Enabled: func() bool { return eng.SiteEgress() != "" },
		Allowed: func(a netip.Addr) bool { return siteExitAllowed(a, siteNets, hostAddrs()) },
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Connecting a UDP socket sends nothing but picks the route. Without a default route
			// of its own the connector would send the flow back into the tunnel, in a loop.
			c, err := dialer.DialContext(ctx, "udp", addr)
			if err != nil {
				return nil, err
			}
			if inTunnel(c.LocalAddr()) {
				_ = c.Close()
				return nil, errNoUplink
			}
			if network == "udp" {
				return c, nil
			}
			_ = c.Close()
			return dialer.DialContext(ctx, network, addr)
		},
		Send: func(pkt []byte) { eng.SendToEdge(pkt) },
		Log:  log.With("component", "site-exit"),
	})
	if err != nil {
		return nil, err
	}
	eng.SetEdgeTap(gw.Receive)
	return gw.Close, nil
}

var errNoUplink = errors.New("no route to the internet outside the tunnel")

// inTunnel reports whether a socket with local address a sends into the tunnel.
func inTunnel(a net.Addr) bool {
	u, ok := a.(*net.UDPAddr)
	if !ok {
		return true
	}
	ip := u.AddrPort().Addr().Unmap()
	return tunneladdr.Prefix4.Contains(ip) || tunneladdr.Prefix6.Contains(ip)
}

// siteExitAllowed reports whether forwarded traffic may go to a: a public address that is
// neither in the site's subnets nor on the connector itself.
func siteExitAllowed(a netip.Addr, siteNets []netip.Prefix, host []netip.Addr) bool {
	a = a.Unmap()
	return netset.IsPublic(a) && !slices.Contains(host, a) &&
		!slices.ContainsFunc(siteNets, func(p netip.Prefix) bool { return p.Contains(a) })
}

// hostAddrs returns the addresses of the connector's interfaces.
func hostAddrs() []netip.Addr {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	out := make([]netip.Addr, 0, len(as))
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}
