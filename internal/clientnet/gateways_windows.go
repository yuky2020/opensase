//go:build windows

package clientnet

import (
	"context"
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func physicalGatewaysPlatform(_ context.Context, tunName string) Gateways {
	var tun winipcfg.LUID
	if iface, err := net.InterfaceByName(tunName); err == nil {
		tun, _ = winipcfg.LUIDFromIndex(uint32(iface.Index))
	}
	var g Gateways
	if gw, err := findPhysicalDefaultGateway(tun, windows.AF_INET); err == nil && gw.nextHop.IsValid() {
		dev := fmt.Sprint(gw.ifIndex)
		if iface, err := net.InterfaceByIndex(int(gw.ifIndex)); err == nil {
			dev = iface.Name
		}
		g.V4 = gatewayKey4(gw.nextHop.String(), dev)
	}
	if gw, err := findPhysicalDefaultGateway(tun, windows.AF_INET6); err == nil && gw.nextHop.IsValid() {
		g.V6 = fmt.Sprint(gw.nextHop, " ", gw.ifIndex)
	}
	return g
}

func watchNetworkPlatform(ctx context.Context, changed func()) error {
	route, err := winipcfg.RegisterRouteChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibIPforwardRow2) { changed() })
	if err != nil {
		return fmt.Errorf("watch routes: %w", err)
	}
	addr, err := winipcfg.RegisterUnicastAddressChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibUnicastIPAddressRow) { changed() })
	if err != nil {
		return errors.Join(fmt.Errorf("watch addresses: %w", err), route.Unregister())
	}
	<-ctx.Done()
	return errors.Join(route.Unregister(), addr.Unregister())
}
