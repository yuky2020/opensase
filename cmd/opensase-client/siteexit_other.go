//go:build !linux

package main

import (
	"log/slog"
	"net/netip"

	"github.com/yuky2020/opensase/mobile"
)

// startSiteExit does nothing: gateway mode is only supported on Linux.
func startSiteExit(*mobile.Engine, int, []netip.Prefix, uint32, *slog.Logger) (func(), error) {
	return func() {}, nil
}
