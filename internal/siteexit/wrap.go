// Package siteexit carries flows between an Edge and the connector of a site that lets
// traffic out of its own internet line (ADR-0060, amendment "transport to a site"): the
// encapsulation, the userspace TCP/IP stack that both ends use, and the connector's gateway.
package siteexit

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"github.com/yuky2020/opensase/pkg/geneve"
	"github.com/yuky2020/opensase/pkg/packet"
)

// Port is the UDP source and destination port of the encapsulated packets inside the tunnel.
const Port = 6082

// Direction says which end sent a packet; it is the GENEVE virtual network identifier.
type Direction uint32

// Directions.
const (
	ToSite   Direction = 1 // Edge -> connector
	FromSite Direction = 2 // connector -> Edge
)

const (
	ipv4Len   = 20
	udpLen    = 8
	geneveLen = 8
	// Overhead is what Wrap adds to a packet. The outer header is always IPv4.
	Overhead = ipv4Len + udpLen + geneveLen
)

var (
	errAddr = errors.New("siteexit: outer addresses must be IPv4")
	errSize = errors.New("siteexit: packet does not fit")
)

// Wrap returns a new packet that carries inner from src to dst, both tunnel addresses.
func Wrap(dir Direction, src, dst netip.Addr, inner []byte) ([]byte, error) {
	if !src.Is4() || !dst.Is4() {
		return nil, errAddr
	}
	total := Overhead + len(inner)
	if len(inner) == 0 || total > 65535 {
		return nil, errSize
	}
	h := geneve.Header{VNI: uint32(dir), Protocol: geneve.ProtoIPv4}
	if inner[0]>>4 == 6 {
		h.Protocol = geneve.ProtoIPv6
	}
	b := make([]byte, ipv4Len+udpLen, total)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], uint16(total)) //nolint:gosec // G115: checked above
	b[6] = 0x40                                      // don't fragment
	b[8] = 64
	b[9] = packet.ProtoUDP
	s, d := src.As4(), dst.As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[10:], headerChecksum(b[:ipv4Len]))
	binary.BigEndian.PutUint16(b[20:], Port)
	binary.BigEndian.PutUint16(b[22:], Port)
	// The UDP checksum stays 0 (none): WireGuard authenticates the packet.
	binary.BigEndian.PutUint16(b[24:], uint16(total-ipv4Len)) //nolint:gosec // G115: checked above
	return h.AppendTo(b, inner)
}

// Is reports whether p is UDP to Port, so an encapsulated packet or an attempt at one.
func Is(p *packet.Packet) bool {
	return p.Protocol == packet.ProtoUDP && p.FragmentOffset == 0 && p.DstPort == Port
}

// Unwrap returns the direction, the outer addresses and the packet inside pkt, which shares
// its memory. ok is false for anything that Wrap would not produce.
func Unwrap(pkt []byte) (dir Direction, src, dst netip.Addr, inner []byte, ok bool) {
	if len(pkt) < Overhead || pkt[0] != 0x45 || pkt[9] != packet.ProtoUDP ||
		binary.BigEndian.Uint16(pkt[6:])&0x3fff != 0 || // more fragments, or not the first
		binary.BigEndian.Uint16(pkt[20:]) != Port || binary.BigEndian.Uint16(pkt[22:]) != Port {
		return 0, netip.Addr{}, netip.Addr{}, nil, false
	}
	total := int(binary.BigEndian.Uint16(pkt[2:]))
	if total < Overhead || total > len(pkt) || int(binary.BigEndian.Uint16(pkt[24:])) != total-ipv4Len {
		return 0, netip.Addr{}, netip.Addr{}, nil, false
	}
	h, inner, err := geneve.Parse(pkt[ipv4Len+udpLen : total])
	if err != nil || len(inner) == 0 || len(h.Options) > 0 || h.OAM || h.Critical {
		return 0, netip.Addr{}, netip.Addr{}, nil, false
	}
	dir = Direction(h.VNI)
	v := inner[0] >> 4
	if (dir != ToSite && dir != FromSite) || !(h.Protocol == geneve.ProtoIPv4 && v == 4 || h.Protocol == geneve.ProtoIPv6 && v == 6) {
		return 0, netip.Addr{}, netip.Addr{}, nil, false
	}
	return dir, netip.AddrFrom4([4]byte(pkt[12:16])), netip.AddrFrom4([4]byte(pkt[16:20])), inner, true
}

func headerChecksum(h []byte) uint16 {
	var sum uint32
	for i := 0; i < len(h); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(h[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum) //nolint:gosec // G115: folded to 16 bits
}
