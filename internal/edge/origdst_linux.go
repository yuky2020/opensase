//go:build linux

package edge

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
)

// soOriginalDst is SO_ORIGINAL_DST from <linux/netfilter_ipv4.h>; IP6T_SO_ORIGINAL_DST from
// <linux/netfilter_ipv6/ip6_tables.h> has the same value.
const soOriginalDst = 80

// originalDst returns the pre-REDIRECT destination of an accepted connection (netfilter
// conntrack). IPv4 uses getsockopt(SOL_IP, SO_ORIGINAL_DST), which fills a struct sockaddr_in
// that fits in the 16 bytes of IPv6Mreq.Multiaddr. A connection accepted on an IPv6 socket
// uses getsockopt(SOL_IPV6, IP6T_SO_ORIGINAL_DST), which fills a struct sockaddr_in6, the
// first field of IPv6MTUInfo (issue #92).
func originalDst(c *net.TCPConn) (netip.AddrPort, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	if la, ok := c.LocalAddr().(*net.TCPAddr); ok && la.IP.To4() == nil {
		return originalDst6(rc)
	}
	var mreq *syscall.IPv6Mreq
	var serr error
	if err := rc.Control(func(fd uintptr) {
		mreq, serr = syscall.GetsockoptIPv6Mreq(int(fd), syscall.IPPROTO_IP, soOriginalDst)
	}); err != nil {
		return netip.AddrPort{}, err
	}
	if serr != nil {
		return netip.AddrPort{}, serr
	}
	raw := mreq.Multiaddr
	if family := binary.NativeEndian.Uint16(raw[0:2]); family != syscall.AF_INET {
		return netip.AddrPort{}, errors.New("edge: original destination is not IPv4")
	}
	port := uint16(raw[2])<<8 | uint16(raw[3])
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(raw[4:8])), port), nil
}

func originalDst6(rc syscall.RawConn) (netip.AddrPort, error) {
	var info *syscall.IPv6MTUInfo
	var serr error
	if err := rc.Control(func(fd uintptr) {
		info, serr = syscall.GetsockoptIPv6MTUInfo(int(fd), syscall.IPPROTO_IPV6, soOriginalDst)
	}); err != nil {
		return netip.AddrPort{}, err
	}
	if serr != nil {
		return netip.AddrPort{}, serr
	}
	return sockaddr6(&info.Addr)
}

// sockaddr6 decodes a struct sockaddr_in6 filled by the kernel. Port holds network byte order
// in memory, so it is re-read as big endian.
func sockaddr6(sa *syscall.RawSockaddrInet6) (netip.AddrPort, error) {
	if sa.Family != syscall.AF_INET6 {
		return netip.AddrPort{}, errors.New("edge: original destination is not IPv6")
	}
	var p [2]byte
	binary.NativeEndian.PutUint16(p[:], sa.Port)
	return netip.AddrPortFrom(netip.AddrFrom16(sa.Addr), binary.BigEndian.Uint16(p[:])), nil
}
