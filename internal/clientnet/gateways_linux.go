//go:build linux

package clientnet

import (
	"context"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func physicalGatewaysPlatform(ctx context.Context, tunName string) Gateways {
	var g Gateways
	if gw, dev, err := defaultGateway(ctx); err == nil && dev != tunName {
		g.V4 = gatewayKey4(gw, dev)
	}
	if gw, dev, err := defaultGateway6(ctx); err == nil && dev != tunName {
		g.V6 = gw + " " + dev
	}
	return g
}

func watchNetworkPlatform(ctx context.Context, changed func()) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("netlink socket: %w", err)
	}
	groups := uint32(unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("netlink bind: %w", err)
	}
	f := os.NewFile(uintptr(fd), "netlink")
	stop := context.AfterFunc(ctx, func() { _ = f.Close() })
	defer func() {
		if stop() {
			_ = f.Close()
		}
	}()
	buf := make([]byte, 64*1024)
	for {
		_, err := f.Read(buf)
		switch {
		case ctx.Err() != nil:
			return nil
		case err != nil && !errors.Is(err, unix.ENOBUFS): // ENOBUFS: messages were lost, so something changed
			return fmt.Errorf("netlink read: %w", err)
		}
		changed()
	}
}
