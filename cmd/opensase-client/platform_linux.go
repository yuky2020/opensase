//go:build linux

package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
)

const defaultHostname = "linux-client"

func gatewaySupported() bool {
	return true
}

type gatewayConfig struct {
	name          string
	gwCIDRs       []netip.Prefix
	gwMaps        []gatewayMapping
	gnvCIDRs      []netip.Prefix
	dns           []string
	geneveListen  string
	gatewayRouted bool
}

func setupGatewayPlatform(ctx context.Context, cfg gatewayConfig, log *slog.Logger) (func(), error) {
	dns := netip.MustParseAddr("100.64.0.1")
	var dns6 netip.Addr // the Edge's IPv6 resolver, when the Edge has IPv6 (issue #92)
	for _, d := range cfg.dns {
		a, err := netip.ParseAddr(d)
		switch {
		case err != nil:
		case a.Is4() && dns == netip.MustParseAddr("100.64.0.1"):
			dns = a
		case a.Is6() && !a.Is4In6() && !dns6.IsValid():
			dns6 = a
		}
	}
	var gnvCloser func()
	gnvDev := ""
	if cfg.geneveListen != "" {
		gnvDev = geneveTUNName
		gnvIngress, err := startGeneveIngress(ctx, cfg.geneveListen, cfg.gnvCIDRs, log)
		if err != nil {
			return nil, fmt.Errorf("geneve ingress: %w", err)
		}
		gnvCloser = func() { _ = gnvIngress.Close() }
		log.Info("geneve ingress active", "listen", cfg.geneveListen, "tun", geneveTUNName)
	}
	cleanup, err := setupGateway(ctx, cfg.name, cfg.gwCIDRs, dns, log, cfg.gatewayRouted, cfg.gwMaps, gnvDev, cfg.gnvCIDRs, dns6)
	if err != nil {
		if gnvCloser != nil {
			gnvCloser()
		}
		return nil, fmt.Errorf("workload gateway: %w", err)
	}
	return func() {
		cleanup()
		if gnvCloser != nil {
			gnvCloser()
		}
	}, nil
}
