//go:build !linux

package edge

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

var errUDPNotSupported = errors.New("edge: ztna udp TPROXY listener is only supported on Linux")

func listenTPROXYUDP(context.Context, string, string) (*net.UDPConn, error) {
	return nil, errUDPNotSupported
}

func readTPROXYUDP(*net.UDPConn, []byte, []byte) (int, netip.AddrPort, netip.AddrPort, bool, error) {
	return 0, netip.AddrPort{}, netip.AddrPort{}, false, errUDPNotSupported
}

func openTransparentReply(context.Context, netip.AddrPort) (udpReplySink, error) {
	return nil, errUDPNotSupported
}
