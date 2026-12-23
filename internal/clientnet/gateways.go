package clientnet

import (
	"context"
	"net"
	"net/netip"
	"strings"
)

// Gateways describes the default routes of the physical network. Two values differ when the
// machine moved to another network, so the routes that Configure made through the old gateway
// lead nowhere.
type Gateways struct {
	V4, V6 string // empty: no default route for this family
}

// None reports that there is no physical network.
func (g Gateways) None() bool { return g == Gateways{} }

// PhysicalGateways returns the current default routes outside the tunnel interface tunName.
func PhysicalGateways(ctx context.Context, tunName string) Gateways {
	return physicalGatewaysPlatform(ctx, tunName)
}

// WatchNetwork calls changed after every change of the system's routes, addresses or
// interfaces, including those that Configure makes, until ctx is done. changed must not block.
func WatchNetwork(ctx context.Context, changed func()) error {
	return watchNetworkPlatform(ctx, changed)
}

// gatewayKey4 identifies an IPv4 default route. It holds the interface's own addresses too: many
// networks use the same gateway address.
func gatewayKey4(gw, dev string) string {
	parts := []string{gw, dev}
	if iface, err := net.InterfaceByName(dev); err == nil {
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
				parts = append(parts, p.String())
			}
		}
	}
	return strings.Join(parts, " ")
}
