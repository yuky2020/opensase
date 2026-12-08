//go:build !linux

package clientnet

import (
	"context"
	"errors"
	"net/netip"
	"syscall"
)

var errWANUnsupported = errors.New("clientnet: multi-WAN is only supported on Linux")

// WANSetup is only supported on Linux.
func WANSetup(_ context.Context, _ []Uplink) (func(), error) {
	return nil, errWANUnsupported
}

// WANSwitch is only supported on Linux.
func WANSwitch(_ context.Context, _ Uplink, _ []netip.Addr, _ bool) error {
	return errWANUnsupported
}

// WANDialControl is only supported on Linux.
func WANDialControl(_ uint32, _ string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, _ syscall.RawConn) error {
		return errWANUnsupported
	}
}
