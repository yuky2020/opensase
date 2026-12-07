//go:build linux

package edge

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// listenTPROXYUDP opens a transparent UDP socket for TPROXY redirection (ADR-0049) with
// IP_TRANSPARENT / IP_RECVORIGDSTADDR (or their IPv6 equivalents for "udp6").
func listenTPROXYUDP(ctx context.Context, network, addr string) (*net.UDPConn, error) {
	v6 := network == "udp6"
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var serr error
			err := c.Control(func(fd uintptr) {
				if serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); serr != nil {
					return
				}
				if v6 {
					if serr = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_V6ONLY, 1); serr != nil {
						return
					}
					if serr = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1); serr != nil {
						return
					}
					serr = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_RECVORIGDSTADDR, 1)
					return
				}
				if serr = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1); serr != nil {
					return
				}
				serr = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1)
			})
			if err != nil {
				return err
			}
			return serr
		},
	}
	pc, err := lc.ListenPacket(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// readTPROXYUDP reads one datagram from a TPROXY UDP socket and extracts its pre-TPROXY
// destination address and port from the IP_ORIGDSTADDR / IPV6_ORIGDSTADDR control message.
func readTPROXYUDP(conn *net.UDPConn, buf, oob []byte) (n int, src, dst netip.AddrPort, truncated bool, err error) {
	var oobn, flags int
	n, oobn, flags, src, err = conn.ReadMsgUDPAddrPort(buf, oob)
	if err != nil {
		return 0, netip.AddrPort{}, netip.AddrPort{}, false, err
	}
	truncated = flags&unix.MSG_TRUNC != 0
	dst, err = parseOrigDstOOB(oob[:oobn])
	if err != nil {
		return 0, src, netip.AddrPort{}, truncated, err
	}
	return n, netip.AddrPortFrom(src.Addr().Unmap(), src.Port()), netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port()), truncated, nil
}

// parseOrigDstOOB extracts the original destination from a SOL_IP/IP_ORIGDSTADDR or
// SOL_IPV6/IPV6_ORIGDSTADDR socket control message.
func parseOrigDstOOB(oob []byte) (netip.AddrPort, error) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.AddrPort{}, err
	}
	for _, m := range msgs {
		switch {
		case m.Header.Level == unix.SOL_IP && m.Header.Type == unix.IP_ORIGDSTADDR:
			if len(m.Data) < 8 || binary.NativeEndian.Uint16(m.Data[0:2]) != unix.AF_INET {
				return netip.AddrPort{}, errNoOrigDst
			}
			port := binary.BigEndian.Uint16(m.Data[2:4])
			return netip.AddrPortFrom(netip.AddrFrom4([4]byte(m.Data[4:8])), port), nil
		case m.Header.Level == unix.SOL_IPV6 && m.Header.Type == unix.IPV6_ORIGDSTADDR:
			if len(m.Data) < 24 || binary.NativeEndian.Uint16(m.Data[0:2]) != unix.AF_INET6 {
				return netip.AddrPort{}, errNoOrigDst
			}
			port := binary.BigEndian.Uint16(m.Data[2:4])
			return netip.AddrPortFrom(netip.AddrFrom16([16]byte(m.Data[8:24])).Unmap(), port), nil
		}
	}
	return netip.AddrPort{}, errNoOrigDst
}

type transparentReplySink struct {
	conn *net.UDPConn
}

func (s *transparentReplySink) send(dst netip.AddrPort, payload []byte) error {
	_, err := s.conn.WriteToUDPAddrPort(payload, dst)
	return err
}

func (s *transparentReplySink) close() error {
	return s.conn.Close()
}

// openTransparentReply opens a per-flow transparent UDP socket bound to origDst so replies
// sent back to the client carry the synthetic destination address and port as their source.
func openTransparentReply(ctx context.Context, origDst netip.AddrPort) (udpReplySink, error) {
	origDst = netip.AddrPortFrom(origDst.Addr().Unmap(), origDst.Port())
	network := "udp4"
	v6 := origDst.Addr().Is6()
	if v6 {
		network = "udp6"
	}
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var serr error
			err := c.Control(func(fd uintptr) {
				if serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); serr != nil {
					return
				}
				if serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); serr != nil {
					return
				}
				if v6 {
					if serr = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_V6ONLY, 1); serr != nil {
						return
					}
					serr = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
					return
				}
				serr = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1)
			})
			if err != nil {
				return err
			}
			return serr
		},
	}
	pc, err := lc.ListenPacket(ctx, network, origDst.String())
	if err != nil {
		return nil, err
	}
	return &transparentReplySink{conn: pc.(*net.UDPConn)}, nil
}
