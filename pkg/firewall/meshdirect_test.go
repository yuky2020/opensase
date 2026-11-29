package firewall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/policy"
)

var (
	peerA4    = netip.MustParseAddr("100.64.0.9")
	peerA6    = netip.MustParseAddr("fd7a:5a5e::9")
	peerB4    = netip.MustParseAddr("100.64.0.10")
	peerB6    = netip.MustParseAddr("fd7a:5a5e::10")
	otherTun4 = netip.MustParseAddr("100.64.0.11")
	otherTun6 = netip.MustParseAddr("fd7a:5a5e::11")

	peerAInfo = MeshPeerInfo{DeviceID: "dev-a", UserID: "user-a", TunnelIPv4: peerA4, TunnelIPv6: peerA6}
	peerBInfo = MeshPeerInfo{DeviceID: "dev-b", UserID: "user-b", TunnelIPv4: peerB4, TunnelIPv6: peerB6}
)

func meshDirectSnapshot(def policy.Action, directLinks bool, grants ...policy.MeshGrant) *policy.Snapshot {
	s := snapshot(def)
	s.MeshDirectLinks = directLinks
	s.MeshInbound = grants
	return s
}

func icmp4Echo(src, dst netip.Addr, typ uint8, id, seq uint16, payload []byte) []byte {
	l4 := make([]byte, 8+len(payload))
	l4[0] = typ
	binary.BigEndian.PutUint16(l4[4:6], id)
	binary.BigEndian.PutUint16(l4[6:8], seq)
	copy(l4[8:], payload)
	return ipv4(packet.ProtoICMP, src, dst, l4)
}

func verifyRejectChecksums(t *testing.T, pkt []byte) {
	t.Helper()
	p := mustParse(t, pkt)
	l4 := pkt[p.IPHeaderLen:p.TotalLen]
	switch p.Version {
	case 4:
		if c := fold(csum(pkt[:p.IPHeaderLen], 0)); c != 0 {
			t.Fatalf("IPv4 header checksum invalid: residue=%#04x", c)
		}
		var c uint16
		if p.Protocol == packet.ProtoICMP {
			c = fold(csum(l4, 0))
		} else {
			s, d := p.Src.As4(), p.Dst.As4()
			acc := csum(s[:], 0)
			acc = csum(d[:], acc)
			acc += uint32(p.Protocol) + uint32(len(l4))
			c = fold(csum(l4, acc))
		}
		if c != 0 {
			t.Fatalf("IPv4 L4 checksum invalid: proto=%d residue=%#04x", p.Protocol, c)
		}
	case 6:
		s, d := p.Src.As16(), p.Dst.As16()
		acc := csum(s[:], 0)
		acc = csum(d[:], acc)
		acc += uint32(len(l4)>>16) + uint32(len(l4)&0xffff) + uint32(p.Protocol)
		if c := fold(csum(l4, acc)); c != 0 {
			t.Fatalf("IPv6 L4 checksum invalid: proto=%d residue=%#04x", p.Protocol, c)
		}
	default:
		t.Fatalf("unexpected IP version %d", p.Version)
	}
}

func TestDirectInboundAllow(t *testing.T) {
	tests := []struct {
		name     string
		grants   []policy.MeshGrant
		inPkt    []byte
		replyPkt []byte
		wantRule string
	}{
		{
			name:     "by user tcp v4",
			grants:   []policy.MeshGrant{{RuleID: "user-ssh", FromUsers: []string{"user-a"}, Protocol: "tcp", Ports: []policy.PortRange{{From: 22}}}},
			inPkt:    tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagSYN, nil),
			replyPkt: tcp(ap(devIP, 22), ap(peerA4, 50000), packet.FlagSYN|packet.FlagACK, nil),
			wantRule: "mesh:user-ssh",
		},
		{
			name:     "by user tcp v6",
			grants:   []policy.MeshGrant{{RuleID: "user-ssh6", FromUsers: []string{"user-a"}, Protocol: "tcp", Ports: []policy.PortRange{{From: 22}}}},
			inPkt:    tcp6(ap(peerA6, 50000), ap(devIP6, 22), packet.FlagSYN, nil),
			replyPkt: tcp6(ap(devIP6, 22), ap(peerA6, 50000), packet.FlagSYN|packet.FlagACK, nil),
			wantRule: "mesh:user-ssh6",
		},
		{
			name:     "by device udp v4",
			grants:   []policy.MeshGrant{{RuleID: "dev-udp", FromDevices: []string{"dev-a"}, Protocol: "udp", Ports: []policy.PortRange{{From: 5353}}}},
			inPkt:    udp(ap(peerA4, 51000), ap(devIP, 5353), []byte("hi")),
			replyPkt: udp(ap(devIP, 5353), ap(peerA4, 51000), []byte("ok")),
			wantRule: "mesh:dev-udp",
		},
		{
			name:     "by device udp v6",
			grants:   []policy.MeshGrant{{RuleID: "dev-udp6", FromDevices: []string{"dev-a"}, Protocol: "udp", Ports: []policy.PortRange{{From: 5353}}}},
			inPkt:    udp6(ap(peerA6, 51000), ap(devIP6, 5353), []byte("hi")),
			replyPkt: udp6(ap(devIP6, 5353), ap(peerA6, 51000), []byte("ok")),
			wantRule: "mesh:dev-udp6",
		},
		{
			name:     "by all port range tcp v4",
			grants:   []policy.MeshGrant{{RuleID: "all-range", FromAll: true, Protocol: "tcp", Ports: []policy.PortRange{{From: 8000, To: 8010}}}},
			inPkt:    tcp(ap(peerB4, 52000), ap(devIP, 8005), packet.FlagSYN, nil),
			replyPkt: tcp(ap(devIP, 8005), ap(peerB4, 52000), packet.FlagSYN|packet.FlagACK, nil),
			wantRule: "mesh:all-range",
		},
		{
			name:     "by all any protocol udp v6",
			grants:   []policy.MeshGrant{{RuleID: "all-any", FromAll: true}},
			inPkt:    udp6(ap(peerB6, 52001), ap(devIP6, 9000), []byte("hello")),
			replyPkt: udp6(ap(devIP6, 9000), ap(peerB6, 52001), []byte("world")),
			wantRule: "mesh:all-any",
		},
		{
			name:     "icmpv4 echo",
			grants:   []policy.MeshGrant{{RuleID: "ping4", FromUsers: []string{"user-a"}, Protocol: "icmp"}},
			inPkt:    icmp4Echo(peerA4, devIP, 8, 0x0042, 1, []byte("ping")),
			replyPkt: icmp4Echo(devIP, peerA4, 0, 0x0042, 1, []byte("ping")),
			wantRule: "mesh:ping4",
		},
		{
			name:     "icmpv6 echo with icmpv6 grant",
			grants:   []policy.MeshGrant{{RuleID: "ping6", FromDevices: []string{"dev-a"}, Protocol: "icmpv6"}},
			inPkt:    icmpv6Echo(peerA6, devIP6, 128, 0x0077, 1, []byte("ping6")),
			replyPkt: icmpv6Echo(devIP6, peerA6, 129, 0x0077, 1, []byte("ping6")),
			wantRule: "mesh:ping6",
		},
		{
			name:     "icmpv6 echo with icmp grant",
			grants:   []policy.MeshGrant{{RuleID: "ping-both", FromAll: true, Protocol: "icmp"}},
			inPkt:    icmpv6Echo(peerB6, devIP6, 128, 0x0088, 1, []byte("ping6")),
			replyPkt: icmpv6Echo(devIP6, peerB6, 129, 0x0088, 1, []byte("ping6")),
			wantRule: "mesh:ping-both",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, meshDirectSnapshot(policy.ActionBlock, true, tt.grants...))
			e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerAInfo, peerBInfo})

			pass, reject := e.fw.DirectInbound(tt.inPkt)
			if !pass || reject != nil {
				t.Fatalf("DirectInbound = (%v, len=%d), want (true, nil)", pass, len(reject))
			}
			if !e.fw.outbound(tt.replyPkt) {
				t.Fatal("outbound reply to allowed direct-link flow dropped by default block")
			}

			e.fw.Flush()
			recs := e.fw.Drain()
			if len(recs) != 1 {
				t.Fatalf("drained %d records, want 1", len(recs))
			}
			rec := recs[0]
			if rec.Where != whereDeviceMesh {
				t.Fatalf("Where = %q, want %q", rec.Where, whereDeviceMesh)
			}
			if rec.Decision.Action != policy.ActionAllow || rec.Decision.RuleID != tt.wantRule {
				t.Fatalf("Decision = %+v, want allow %q", rec.Decision, tt.wantRule)
			}
			if rec.BytesIn != uint64(len(tt.inPkt)) || rec.BytesOut != uint64(len(tt.replyPkt)) {
				t.Fatalf("bytes in=%d out=%d, want in=%d out=%d", rec.BytesIn, rec.BytesOut, len(tt.inPkt), len(tt.replyPkt))
			}
		})
	}
}

func TestDirectInboundDeny(t *testing.T) {
	tests := []struct {
		name         string
		grants       []policy.MeshGrant
		pkt          []byte
		wantVersion  uint8
		wantProto    uint8
		wantICMPType uint8
		wantICMPCode uint8
	}{
		{
			name:        "tcp v4 no rule returns RST",
			pkt:         tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagSYN, nil),
			wantVersion: 4,
			wantProto:   packet.ProtoTCP,
		},
		{
			name:        "tcp v6 wrong user returns RST",
			grants:      []policy.MeshGrant{{RuleID: "b-only", FromUsers: []string{"user-b"}, Protocol: "tcp", Ports: []policy.PortRange{{From: 22}}}},
			pkt:         tcp6(ap(peerA6, 50001), ap(devIP6, 22), packet.FlagSYN, nil),
			wantVersion: 6,
			wantProto:   packet.ProtoTCP,
		},
		{
			name:        "tcp v4 wrong device returns RST",
			grants:      []policy.MeshGrant{{RuleID: "dev-b", FromDevices: []string{"dev-b"}, Protocol: "tcp", Ports: []policy.PortRange{{From: 22}}}},
			pkt:         tcp(ap(peerA4, 50002), ap(devIP, 22), packet.FlagSYN, nil),
			wantVersion: 4,
			wantProto:   packet.ProtoTCP,
		},
		{
			name:        "tcp v4 wrong port returns RST",
			grants:      []policy.MeshGrant{{RuleID: "ssh", FromAll: true, Protocol: "tcp", Ports: []policy.PortRange{{From: 22}}}},
			pkt:         tcp(ap(peerA4, 50003), ap(devIP, 80), packet.FlagSYN, nil),
			wantVersion: 4,
			wantProto:   packet.ProtoTCP,
		},
		{
			name:        "tcp v4 wrong protocol returns RST",
			grants:      []policy.MeshGrant{{RuleID: "udp22", FromAll: true, Protocol: "udp", Ports: []policy.PortRange{{From: 22}}}},
			pkt:         tcp(ap(peerA4, 50004), ap(devIP, 22), packet.FlagSYN, nil),
			wantVersion: 4,
			wantProto:   packet.ProtoTCP,
		},
		{
			name:         "udp v4 no rule returns ICMP unreachable",
			pkt:          udp(ap(peerA4, 51000), ap(devIP, 5353), []byte("hello")),
			wantVersion:  4,
			wantProto:    packet.ProtoICMP,
			wantICMPType: 3,
			wantICMPCode: 13,
		},
		{
			name:         "udp v6 wrong port returns ICMPv6 unreachable",
			grants:       []policy.MeshGrant{{RuleID: "udp5353", FromAll: true, Protocol: "udp", Ports: []policy.PortRange{{From: 5353}}}},
			pkt:          udp6(ap(peerA6, 51001), ap(devIP6, 9999), []byte("hello")),
			wantVersion:  6,
			wantProto:    packet.ProtoICMPv6,
			wantICMPType: 1,
			wantICMPCode: 1,
		},
		{
			name:         "icmpv4 echo denied by icmpv6-only rule returns ICMP unreachable",
			grants:       []policy.MeshGrant{{RuleID: "ping6", FromAll: true, Protocol: "icmpv6"}},
			pkt:          icmp4Echo(peerA4, devIP, 8, 0x0042, 1, []byte("ping")),
			wantVersion:  4,
			wantProto:    packet.ProtoICMP,
			wantICMPType: 3,
			wantICMPCode: 13,
		},
		{
			name:         "icmpv6 echo denied by tcp-only rule returns ICMPv6 unreachable",
			grants:       []policy.MeshGrant{{RuleID: "ssh", FromAll: true, Protocol: "tcp", Ports: []policy.PortRange{{From: 22}}}},
			pkt:          icmpv6Echo(peerA6, devIP6, 128, 0x0042, 1, []byte("ping6")),
			wantVersion:  6,
			wantProto:    packet.ProtoICMPv6,
			wantICMPType: 1,
			wantICMPCode: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, meshDirectSnapshot(policy.ActionAllow, true, tt.grants...))
			e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerAInfo, peerBInfo})

			orig := mustParse(t, tt.pkt)
			pass, reject := e.fw.DirectInbound(tt.pkt)
			if pass {
				t.Fatal("DirectInbound passed denied packet")
			}
			if len(reject) == 0 {
				t.Fatal("DirectInbound returned nil reject for denied new flow")
			}

			r := mustParse(t, reject)
			verifyRejectChecksums(t, reject)
			if r.Version != tt.wantVersion || r.Protocol != tt.wantProto {
				t.Fatalf("reject v%d proto=%d, want v%d proto=%d", r.Version, r.Protocol, tt.wantVersion, tt.wantProto)
			}
			if r.Src != orig.Dst || r.Dst != orig.Src {
				t.Fatalf("reject addrs %v->%v, want %v->%v", r.Src, r.Dst, orig.Dst, orig.Src)
			}
			if tt.wantProto == packet.ProtoTCP {
				if !r.RST() {
					t.Fatalf("reject TCP flags=%#x, want RST set", r.TCPFlags)
				}
				if r.SrcPort != orig.DstPort || r.DstPort != orig.SrcPort {
					t.Fatalf("reject ports %d->%d, want %d->%d", r.SrcPort, r.DstPort, orig.DstPort, orig.SrcPort)
				}
			} else {
				if r.ICMPType != tt.wantICMPType || r.ICMPCode != tt.wantICMPCode {
					t.Fatalf("reject ICMP type=%d code=%d, want type=%d code=%d", r.ICMPType, r.ICMPCode, tt.wantICMPType, tt.wantICMPCode)
				}
			}

			// The denied flow is tracked as one blocked entry: a repeat of the same packet is
			// dropped without a second reject or record (no flow log flooding by a peer).
			if e.fw.ct.len() != 1 {
				t.Fatalf("denied inbound flow: conntrack len=%d, want 1 blocked entry", e.fw.ct.len())
			}
			if pass, again := e.fw.DirectInbound(tt.pkt); pass || again != nil {
				t.Fatalf("repeat of denied packet: pass=%v reject=%d bytes, want drop", pass, len(again))
			}
			recs := e.fw.RecentFlows(10)
			if len(recs) != 1 {
				t.Fatalf("got %d flow records, want 1", len(recs))
			}
			rec := recs[0]
			if rec.Where != whereDeviceMesh {
				t.Fatalf("Where = %q, want %q", rec.Where, whereDeviceMesh)
			}
			if rec.Decision.Action != policy.ActionBlock || rec.Decision.RuleID != RuleMeshInbound || rec.Decision.Layer != policy.LayerTenant {
				t.Fatalf("Decision = %+v, want block %q", rec.Decision, RuleMeshInbound)
			}
			if rec.DeviceID != "dev1" {
				t.Fatalf("DeviceID = %q, want dev1", rec.DeviceID)
			}
		})
	}
}

func TestDirectInboundDisabled(t *testing.T) {
	allGrant := policy.MeshGrant{RuleID: "all", FromAll: true}
	tests := []struct {
		name string
		snap *policy.Snapshot
		pkt  []byte
	}{
		{"directLinks false tcp v4", meshDirectSnapshot(policy.ActionAllow, false, allGrant), tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagSYN, nil)},
		{"directLinks false tcp v6", meshDirectSnapshot(policy.ActionAllow, false, allGrant), tcp6(ap(peerA6, 50000), ap(devIP6, 22), packet.FlagSYN, nil)},
		{"directLinks false udp v4", meshDirectSnapshot(policy.ActionAllow, false, allGrant), udp(ap(peerA4, 50001), ap(devIP, 5353), []byte("x"))},
		{"directLinks false udp v6", meshDirectSnapshot(policy.ActionAllow, false, allGrant), udp6(ap(peerA6, 50001), ap(devIP6, 5353), []byte("x"))},
		{"directLinks false icmp v4", meshDirectSnapshot(policy.ActionAllow, false, allGrant), icmp4Echo(peerA4, devIP, 8, 1, 1, nil)},
		{"directLinks false icmpv6", meshDirectSnapshot(policy.ActionAllow, false, allGrant), icmpv6Echo(peerA6, devIP6, 128, 1, 1, nil)},
		{"no snapshot", nil, tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagSYN, nil)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, tt.snap)
			e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerAInfo})
			pass, reject := e.fw.DirectInbound(tt.pkt)
			if pass || reject != nil {
				t.Fatalf("DirectInbound = (%v, len=%d), want (false, nil)", pass, len(reject))
			}
			if recs := e.fw.RecentFlows(10); len(recs) != 0 {
				t.Fatalf("unexpected flow records: %+v", recs)
			}
		})
	}
}

func TestDirectInboundValidationDrops(t *testing.T) {
	allGrant := policy.MeshGrant{RuleID: "all", FromAll: true}
	mappedPeerA4 := netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 100, 64, 0, 9})
	mappedDevIP := netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 100, 64, 0, 7})

	fragPkt := append([]byte(nil), udp(ap(peerA4, 50000), ap(devIP, 5353), []byte("payload"))...)
	binary.BigEndian.PutUint16(fragPkt[6:8], 0x0003) // non-first fragment offset 24
	fragPkt[10], fragPkt[11] = 0, 0
	binary.BigEndian.PutUint16(fragPkt[10:12], fold(csum(fragPkt[:20], 0)))

	v4OnlyPeer := MeshPeerInfo{DeviceID: "dev-v4", UserID: "user-a", TunnelIPv4: peerA4}
	v6OnlyPeer := MeshPeerInfo{DeviceID: "dev-v6", UserID: "user-a", TunnelIPv6: peerA6}

	tests := []struct {
		name     string
		setPeers bool
		localV4  netip.Addr
		localV6  netip.Addr
		peers    []MeshPeerInfo
		pkt      []byte
	}{
		{"malformed empty", true, devIP, devIP6, []MeshPeerInfo{peerAInfo}, nil},
		{"malformed truncated", true, devIP, devIP6, []MeshPeerInfo{peerAInfo}, []byte{0x45, 0x00, 0x00, 0x28}},
		{"non-first fragment", true, devIP, devIP6, []MeshPeerInfo{peerAInfo}, fragPkt},
		{"peers never configured", false, netip.Addr{}, netip.Addr{}, nil, tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagSYN, nil)},
		{"source internet v4", true, devIP, devIP6, []MeshPeerInfo{peerAInfo}, tcp(ap(webIP, 50000), ap(devIP, 22), packet.FlagSYN, nil)},
		{"source internet v6", true, devIP, devIP6, []MeshPeerInfo{peerAInfo}, tcp6(ap(webIP6, 50000), ap(devIP6, 22), packet.FlagSYN, nil)},
		{"source edge v4", true, devIP, devIP6, []MeshPeerInfo{peerAInfo}, tcp(ap(dnsIP, 50000), ap(devIP, 22), packet.FlagSYN, nil)},
		{"source edge v6", true, devIP, devIP6, []MeshPeerInfo{peerAInfo}, tcp6(ap(dnsIP6, 50000), ap(devIP6, 22), packet.FlagSYN, nil)},
		{"source non-peer tunnel v4", true, devIP, devIP6, []MeshPeerInfo{peerAInfo}, tcp(ap(otherTun4, 50000), ap(devIP, 22), packet.FlagSYN, nil)},
		{"source non-peer tunnel v6", true, devIP, devIP6, []MeshPeerInfo{peerAInfo}, tcp6(ap(otherTun6, 50000), ap(devIP6, 22), packet.FlagSYN, nil)},
		{"source own local v4", true, devIP, devIP6, []MeshPeerInfo{peerAInfo}, tcp(ap(devIP, 50000), ap(devIP, 22), packet.FlagSYN, nil)},
		{"source own local v6", true, devIP, devIP6, []MeshPeerInfo{peerAInfo}, tcp6(ap(devIP6, 50000), ap(devIP6, 22), packet.FlagSYN, nil)},
		{"source peer of other family (4in6 src)", true, devIP, devIP6, []MeshPeerInfo{peerAInfo}, tcp6(ap(mappedPeerA4, 50000), ap(devIP6, 22), packet.FlagSYN, nil)},
		{"source peer registered v4 only sending v6", true, devIP, devIP6, []MeshPeerInfo{v4OnlyPeer}, tcp6(ap(peerA6, 50000), ap(devIP6, 22), packet.FlagSYN, nil)},
		{"source peer registered v6 only sending v4", true, devIP, devIP6, []MeshPeerInfo{v6OnlyPeer}, tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagSYN, nil)},
		{"dst internet v4", true, devIP, devIP6, []MeshPeerInfo{peerAInfo}, tcp(ap(peerA4, 50000), ap(webIP, 443), packet.FlagSYN, nil)},
		{"dst internet v6", true, devIP, devIP6, []MeshPeerInfo{peerAInfo}, tcp6(ap(peerA6, 50000), ap(webIP6, 443), packet.FlagSYN, nil)},
		{"dst other tunnel v4", true, devIP, devIP6, []MeshPeerInfo{peerAInfo, peerBInfo}, tcp(ap(peerA4, 50000), ap(otherTun4, 22), packet.FlagSYN, nil)},
		{"dst other tunnel v6", true, devIP, devIP6, []MeshPeerInfo{peerAInfo, peerBInfo}, tcp6(ap(peerA6, 50000), ap(otherTun6, 22), packet.FlagSYN, nil)},
		{"dst another active peer v4", true, devIP, devIP6, []MeshPeerInfo{peerAInfo, peerBInfo}, tcp(ap(peerA4, 50000), ap(peerB4, 22), packet.FlagSYN, nil)},
		{"dst another active peer v6", true, devIP, devIP6, []MeshPeerInfo{peerAInfo, peerBInfo}, tcp6(ap(peerA6, 50000), ap(peerB6, 22), packet.FlagSYN, nil)},
		{"dst edge v4", true, devIP, devIP6, []MeshPeerInfo{peerAInfo}, tcp(ap(peerA4, 50000), ap(dnsIP, 53), packet.FlagSYN, nil)},
		{"dst 4in6 local", true, devIP, devIP6, []MeshPeerInfo{peerAInfo}, tcp6(ap(peerA6, 50000), ap(mappedDevIP, 22), packet.FlagSYN, nil)},
		{"local v4 unset", true, netip.Addr{}, devIP6, []MeshPeerInfo{peerAInfo}, tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagSYN, nil)},
		{"local v6 unset", true, devIP, netip.Addr{}, []MeshPeerInfo{peerAInfo}, tcp6(ap(peerA6, 50000), ap(devIP6, 22), packet.FlagSYN, nil)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, meshDirectSnapshot(policy.ActionAllow, true, allGrant))
			if tt.setPeers {
				e.fw.SetMeshPeers(tt.localV4, tt.localV6, tt.peers)
			}
			pass, reject := e.fw.DirectInbound(tt.pkt)
			if pass || reject != nil {
				t.Fatalf("DirectInbound = (%v, len=%d), want (false, nil)", pass, len(reject))
			}
		})
	}
}

func TestDirectInboundStateful(t *testing.T) {
	allGrant := policy.MeshGrant{RuleID: "all", FromAll: true}

	t.Run("non-opening packets without state dropped", func(t *testing.T) {
		tests := []struct {
			name string
			pkt  []byte
		}{
			{"tcp v4 ACK", tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagACK, []byte("data"))},
			{"tcp v4 SYN+ACK", tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagSYN|packet.FlagACK, nil)},
			{"tcp v4 FIN", tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagFIN, nil)},
			{"tcp v4 RST", tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagRST, nil)},
			{"tcp v4 SYN+RST", tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagSYN|packet.FlagRST, nil)},
			{"tcp v4 SYN+FIN", tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagSYN|packet.FlagFIN, nil)},
			{"tcp v6 ACK", tcp6(ap(peerA6, 50000), ap(devIP6, 22), packet.FlagACK, []byte("data"))},
			{"icmpv4 echo reply", icmp4Echo(peerA4, devIP, 0, 0x0042, 1, nil)},
			{"icmpv6 echo reply", icmpv6Echo(peerA6, devIP6, 129, 0x0042, 1, nil)},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				e := newEnv(t, meshDirectSnapshot(policy.ActionAllow, true, allGrant))
				e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerAInfo})
				pass, reject := e.fw.DirectInbound(tt.pkt)
				if pass || reject != nil {
					t.Fatalf("DirectInbound = (%v, len=%d), want (false, nil)", pass, len(reject))
				}
			})
		}
	})

	t.Run("established inbound direct TCP flow passes subsequent packets", func(t *testing.T) {
		e := newEnv(t, meshDirectSnapshot(policy.ActionBlock, true,
			policy.MeshGrant{RuleID: "ssh", FromUsers: []string{"user-a"}, Protocol: "tcp", Ports: []policy.PortRange{{From: 22}}},
		))
		e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerAInfo})

		syn := tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagSYN, nil)
		synack := tcp(ap(devIP, 22), ap(peerA4, 50000), packet.FlagSYN|packet.FlagACK, nil)
		ack := tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagACK|packet.FlagPSH, []byte("hello"))
		fin := tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagFIN|packet.FlagACK, nil)

		if pass, rej := e.fw.DirectInbound(syn); !pass || rej != nil {
			t.Fatalf("SYN = (%v, len=%d), want (true, nil)", pass, len(rej))
		}
		if !e.fw.outbound(synack) {
			t.Fatal("SYN-ACK dropped")
		}
		if pass, rej := e.fw.DirectInbound(ack); !pass || rej != nil {
			t.Fatalf("ACK = (%v, len=%d), want (true, nil)", pass, len(rej))
		}
		if pass, rej := e.fw.DirectInbound(fin); !pass || rej != nil {
			t.Fatalf("FIN = (%v, len=%d), want (true, nil)", pass, len(rej))
		}
	})

	t.Run("outbound flow to direct peer accepts replies and rejects forged cross-flow ICMP errors", func(t *testing.T) {
		// No MeshInbound grants needed for replies to a flow this device opened.
		e := newEnv(t, meshDirectSnapshot(policy.ActionAllow, true))
		e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerAInfo})

		outPeer := tcp(ap(devIP, 40000), ap(peerA4, 443), packet.FlagSYN, nil)
		outWeb := tcp(ap(devIP, 40001), ap(webIP, 443), packet.FlagSYN, nil)
		if !e.fw.outbound(outPeer) || !e.fw.outbound(outWeb) {
			t.Fatal("outbound SYNs dropped")
		}

		reply := tcp(ap(peerA4, 443), ap(devIP, 40000), packet.FlagSYN|packet.FlagACK, nil)
		if pass, rej := e.fw.DirectInbound(reply); !pass || rej != nil {
			t.Fatalf("reply to outbound flow = (%v, len=%d), want (true, nil)", pass, len(rej))
		}

		// ICMP error from peerA quoting our flow to peerA passes.
		peerErr := icmpUnreachable(peerA4, devIP, outPeer, 4)
		if pass, rej := e.fw.DirectInbound(peerErr); !pass || rej != nil {
			t.Fatalf("ICMP error for peer flow = (%v, len=%d), want (true, nil)", pass, len(rej))
		}

		// Forged ICMP error from peerA quoting our flow to webIP must be dropped.
		forgedErr := icmpUnreachable(peerA4, devIP, outWeb, 4)
		if pass, rej := e.fw.DirectInbound(forgedErr); pass || rej != nil {
			t.Fatalf("forged ICMP error for internet flow = (%v, len=%d), want (false, nil)", pass, len(rej))
		}
	})

	t.Run("edge-path mesh entry is not accepted on DirectInbound", func(t *testing.T) {
		e := newEnv(t, meshDirectSnapshot(policy.ActionBlock, true, allGrant))
		e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerAInfo})

		syn := tcp(ap(peerA4, 50500), ap(devIP, 22), packet.FlagSYN, nil)
		ack := tcp(ap(peerA4, 50500), ap(devIP, 22), packet.FlagACK, []byte("x"))
		if !e.fw.inbound(syn) {
			t.Fatal("edge-path mesh SYN dropped")
		}
		if pass, rej := e.fw.DirectInbound(ack); pass || rej != nil {
			t.Fatalf("DirectInbound accepted Edge-path mesh flow: (%v, len=%d)", pass, len(rej))
		}
	})
}

func TestDirectInboundReevaluation(t *testing.T) {
	sshGrant := policy.MeshGrant{
		RuleID:    "ssh",
		FromUsers: []string{"user-a"},
		Protocol:  "tcp",
		Ports:     []policy.PortRange{{From: 22}},
	}

	tests := []struct {
		name      string
		mutate    func(e *env)
		wantAllow bool
	}{
		{
			name: "policy swap removes matching rule",
			mutate: func(e *env) {
				s2 := meshDirectSnapshot(policy.ActionBlock, true)
				s2.Version = 2
				e.setPolicy(s2)
			},
			wantAllow: false,
		},
		{
			name: "policy swap disables MeshDirectLinks",
			mutate: func(e *env) {
				s2 := meshDirectSnapshot(policy.ActionBlock, false, sshGrant)
				s2.Version = 2
				e.setPolicy(s2)
			},
			wantAllow: false,
		},
		{
			name: "SetMeshPeers removes peer",
			mutate: func(e *env) {
				e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerBInfo})
			},
			wantAllow: false,
		},
		{
			name: "SetMeshPeers changes peer user to disallowed user",
			mutate: func(e *env) {
				changed := peerAInfo
				changed.UserID = "user-b"
				e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{changed})
			},
			wantAllow: false,
		},
		{
			name: "SetMeshPeers keeps peer while adding another",
			mutate: func(e *env) {
				e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerAInfo, peerBInfo})
			},
			wantAllow: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, meshDirectSnapshot(policy.ActionBlock, true, sshGrant))
			e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerAInfo})

			syn := tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagSYN, nil)
			synack := tcp(ap(devIP, 22), ap(peerA4, 50000), packet.FlagSYN|packet.FlagACK, nil)
			inData := tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagACK, []byte("more"))
			outData := tcp(ap(devIP, 22), ap(peerA4, 50000), packet.FlagACK, []byte("reply"))

			if pass, rej := e.fw.DirectInbound(syn); !pass || rej != nil {
				t.Fatalf("SYN = (%v, len=%d), want (true, nil)", pass, len(rej))
			}
			if !e.fw.outbound(synack) {
				t.Fatal("SYN-ACK dropped")
			}

			tt.mutate(e)

			pass, rej := e.fw.DirectInbound(inData)
			if pass != tt.wantAllow || rej != nil {
				t.Fatalf("after mutate DirectInbound = (%v, len=%d), want (%v, nil)", pass, len(rej), tt.wantAllow)
			}
			if got := e.fw.outbound(outData); got != tt.wantAllow {
				t.Fatalf("after mutate outbound = %v, want %v", got, tt.wantAllow)
			}
			inj := e.inner.take()
			if !tt.wantAllow {
				if len(inj) != 1 || !isRST(t, inj[0]) {
					t.Fatalf("expected 1 injected RST on blocked live flow, got %d", len(inj))
				}
				recs := e.fw.RecentFlows(10)
				if len(recs) != 1 || recs[0].Where != whereDeviceMesh || recs[0].Decision.Action != policy.ActionBlock {
					t.Fatalf("blocked live flow records = %+v", recs)
				}
			} else if len(inj) != 0 {
				t.Fatalf("unexpected injected packets: %d", len(inj))
			}
		})
	}
}

func TestDirectFlowRecordsWhere(t *testing.T) {
	allGrant := policy.MeshGrant{RuleID: "all", FromAll: true}
	tests := []struct {
		name      string
		run       func(t *testing.T, e *env)
		wantWhere string
	}{
		{
			name: "outbound to direct peer v4",
			run: func(t *testing.T, e *env) {
				if !e.fw.outbound(tcp(ap(devIP, 40000), ap(peerA4, 443), packet.FlagSYN, nil)) {
					t.Fatal("outbound to direct peer v4 dropped")
				}
				// Removing the peer later must not change Where recorded for the already-started flow.
				e.fw.SetMeshPeers(devIP, devIP6, nil)
				e.fw.Flush()
			},
			wantWhere: whereDeviceMesh,
		},
		{
			name: "outbound to direct peer v6",
			run: func(t *testing.T, e *env) {
				if !e.fw.outbound(tcp6(ap(devIP6, 40000), ap(peerA6, 443), packet.FlagSYN, nil)) {
					t.Fatal("outbound to direct peer v6 dropped")
				}
				e.fw.Flush()
			},
			wantWhere: whereDeviceMesh,
		},
		{
			name: "outbound to internet v4",
			run: func(t *testing.T, e *env) {
				if !e.fw.outbound(tcp(ap(devIP, 40001), ap(webIP, 443), packet.FlagSYN, nil)) {
					t.Fatal("outbound to internet v4 dropped")
				}
				e.fw.Flush()
			},
			wantWhere: "device",
		},
		{
			name: "outbound to internet v6",
			run: func(t *testing.T, e *env) {
				if !e.fw.outbound(tcp6(ap(devIP6, 40001), ap(webIP6, 443), packet.FlagSYN, nil)) {
					t.Fatal("outbound to internet v6 dropped")
				}
				e.fw.Flush()
			},
			wantWhere: "device",
		},
		{
			name: "outbound to non-direct tunnel address",
			run: func(t *testing.T, e *env) {
				if !e.fw.outbound(tcp(ap(devIP, 40002), ap(otherTun4, 443), packet.FlagSYN, nil)) {
					t.Fatal("outbound to non-direct tunnel addr dropped")
				}
				e.fw.Flush()
			},
			wantWhere: "device",
		},
		{
			name: "inbound direct flow allowed",
			run: func(t *testing.T, e *env) {
				if pass, rej := e.fw.DirectInbound(tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagSYN, nil)); !pass || rej != nil {
					t.Fatalf("DirectInbound = (%v, len=%d)", pass, len(rej))
				}
				e.fw.Flush()
			},
			wantWhere: whereDeviceMesh,
		},
		{
			name: "inbound edge mesh flow keeps device",
			run: func(t *testing.T, e *env) {
				if !e.fw.inbound(tcp(ap(peerA4, 50001), ap(devIP, 22), packet.FlagSYN, nil)) {
					t.Fatal("edge inbound dropped")
				}
				e.fw.Flush()
			},
			wantWhere: "device",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, meshDirectSnapshot(policy.ActionAllow, true, allGrant))
			e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerAInfo})
			tt.run(t, e)
			recs := e.fw.Drain()
			if len(recs) != 1 {
				t.Fatalf("drained %d records, want 1", len(recs))
			}
			if recs[0].Where != tt.wantWhere {
				t.Fatalf("Where = %q, want %q (rec=%+v)", recs[0].Where, tt.wantWhere, recs[0])
			}
		})
	}
}

func TestIsDirectPeer(t *testing.T) {
	e := newEnv(t, meshDirectSnapshot(policy.ActionAllow, true))
	if e.fw.IsDirectPeer(peerA4) || e.fw.IsDirectPeer(peerA6) {
		t.Fatal("IsDirectPeer true before SetMeshPeers")
	}

	e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerAInfo})
	tests := []struct {
		name string
		addr netip.Addr
		want bool
	}{
		{"peer v4", peerA4, true},
		{"peer v6", peerA6, true},
		{"local v4", devIP, false},
		{"local v6", devIP6, false},
		{"other tunnel v4", otherTun4, false},
		{"internet v4", webIP, false},
		{"invalid addr", netip.Addr{}, false},
		{"zoned v6", peerA6.WithZone("eth0"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := e.fw.IsDirectPeer(tt.addr); got != tt.want {
				t.Fatalf("IsDirectPeer(%v) = %v, want %v", tt.addr, got, tt.want)
			}
		})
	}

	e.fw.SetMeshPeers(devIP, devIP6, nil)
	if e.fw.IsDirectPeer(peerA4) || e.fw.IsDirectPeer(peerA6) {
		t.Fatal("IsDirectPeer still true after clearing peers")
	}
}

func TestDirectInboundConcurrent(t *testing.T) {
	allowGrant := policy.MeshGrant{RuleID: "ssh", FromUsers: []string{"user-a"}, Protocol: "tcp", Ports: []policy.PortRange{{From: 22}}}
	sAllow := meshDirectSnapshot(policy.ActionAllow, true, allowGrant)
	sDeny := meshDirectSnapshot(policy.ActionAllow, true)
	sDeny.Version = 2
	sOff := meshDirectSnapshot(policy.ActionAllow, false, allowGrant)
	sOff.Version = 3

	cAllow, err := policy.Compile(sAllow)
	if err != nil {
		t.Fatal(err)
	}
	cDeny, err := policy.Compile(sDeny)
	if err != nil {
		t.Fatal(err)
	}
	cOff, err := policy.Compile(sOff)
	if err != nil {
		t.Fatal(err)
	}

	e := newEnv(t, sAllow)
	e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerAInfo, peerBInfo})

	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			for i := range 200 {
				port := uint16(30000 + g*500 + i%25)
				e.fw.DirectInbound(tcp(ap(peerA4, port), ap(devIP, 22), packet.FlagSYN, nil))
				e.fw.outbound(tcp(ap(devIP, 22), ap(peerA4, port), packet.FlagSYN|packet.FlagACK, nil))
				e.fw.DirectInbound(tcp(ap(peerA4, port), ap(devIP, 22), packet.FlagACK, []byte("x")))
				e.fw.DirectInbound(udp6(ap(peerB6, port), ap(devIP6, 9999), []byte("denied")))
				_ = e.fw.IsDirectPeer(peerA4)
			}
		})
	}
	wg.Go(func() {
		for i := range 60 {
			switch i % 3 {
			case 0:
				e.fw.SetPolicy(cAllow, policy.ActionAllow)
				e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerAInfo, peerBInfo})
			case 1:
				e.fw.SetPolicy(cDeny, policy.ActionAllow)
				e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerBInfo})
			default:
				e.fw.SetPolicy(cOff, policy.ActionAllow)
				e.fw.SetMeshPeers(devIP, devIP6, nil)
			}
			e.fw.GC()
		}
	})
	wg.Wait()
	_ = e.fw.RecentFlows(10)
	_ = e.fw.Drain()
}

type errWriteTUN struct {
	*memTUN
	err error
}

func (w *errWriteTUN) Write([][]byte, int) (int, error) { return 0, w.err }

func TestWriteDirect(t *testing.T) {
	v4Pkt := tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagSYN, []byte("hello-v4"))
	v6Pkt := tcp6(ap(peerA6, 50001), ap(devIP6, 22), packet.FlagSYN, []byte("hello-v6"))

	tests := []struct {
		name    string
		snap    *policy.Snapshot
		pkt     []byte
		wantLen int
	}{
		{
			name:    "ipv4 delivered unchanged without policy or conntrack",
			snap:    nil,
			pkt:     v4Pkt,
			wantLen: 1,
		},
		{
			name:    "ipv6 delivered unchanged under default block without directLinks",
			snap:    meshDirectSnapshot(policy.ActionBlock, false),
			pkt:     v6Pkt,
			wantLen: 1,
		},
		{
			name:    "nil packet is a no-op",
			snap:    nil,
			pkt:     nil,
			wantLen: 0,
		},
		{
			name:    "empty packet is a no-op",
			snap:    nil,
			pkt:     []byte{},
			wantLen: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, tt.snap)
			in := append([]byte(nil), tt.pkt...)
			if err := e.fw.WriteDirect(in); err != nil {
				t.Fatalf("WriteDirect: %v", err)
			}
			// Mutate caller buffer after WriteDirect to ensure delivery copied the packet.
			clear(in)

			got := e.inner.take()
			if len(got) != tt.wantLen {
				t.Fatalf("inner received %d packets, want %d", len(got), tt.wantLen)
			}
			if tt.wantLen == 1 && !bytes.Equal(got[0], tt.pkt) {
				t.Fatalf("delivered packet mismatch:\ngot  %x\nwant %x", got[0], tt.pkt)
			}
			c := e.fw.Counters()
			if c.DropsInbound != 0 || c.Injected != 0 {
				t.Fatalf("unexpected counters after WriteDirect: %+v", c)
			}
		})
	}

	t.Run("propagates inner write error", func(t *testing.T) {
		wantErr := errors.New("inner write failed")
		fw, err := New(Config{
			Inner:      &errWriteTUN{memTUN: newMemTUN(), err: wantErr},
			GCInterval: -1,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = fw.Close() })
		if err := fw.WriteDirect(v4Pkt); !errors.Is(err, wantErr) {
			t.Fatalf("WriteDirect err = %v, want %v", err, wantErr)
		}
	})

	t.Run("concurrent with Write", func(t *testing.T) {
		e := newEnv(t, meshDirectSnapshot(policy.ActionAllow, true,
			policy.MeshGrant{RuleID: "ssh", FromUsers: []string{"user-a"}, Protocol: "tcp", Ports: []policy.PortRange{{From: 22}}},
		))
		e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerAInfo})

		// Establish an outbound Edge flow so Write delivers its replies to inner.
		if !e.fw.outbound(tcp(ap(devIP, 40000), ap(webIP, 443), packet.FlagSYN, nil)) {
			t.Fatal("outbound SYN dropped")
		}
		edgeReply := tcp(ap(webIP, 443), ap(devIP, 40000), packet.FlagSYN|packet.FlagACK, []byte("edge"))
		directPkt := tcp(ap(peerA4, 50000), ap(devIP, 22), packet.FlagSYN, []byte("direct"))
		if pass, rej := e.fw.DirectInbound(directPkt); !pass || rej != nil {
			t.Fatalf("DirectInbound = (%v, len=%d), want (true, nil)", pass, len(rej))
		}

		const (
			workers = 4
			iters   = 100
			offset  = 16
		)
		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() {
				for range iters {
					if err := e.fw.WriteDirect(directPkt); err != nil {
						t.Errorf("WriteDirect: %v", err)
						return
					}
				}
			})
			wg.Go(func() {
				buf := make([]byte, offset+len(edgeReply))
				copy(buf[offset:], edgeReply)
				for range iters {
					n, err := e.fw.Write([][]byte{buf}, offset)
					if err != nil || n != 1 {
						t.Errorf("Write = (%d, %v), want (1, nil)", n, err)
						return
					}
				}
			})
		}
		wg.Wait()

		got := e.inner.take()
		wantTotal := 2 * workers * iters
		if len(got) != wantTotal {
			t.Fatalf("inner received %d packets, want %d", len(got), wantTotal)
		}
		var directCount, edgeCount int
		for _, p := range got {
			switch {
			case bytes.Equal(p, directPkt):
				directCount++
			case bytes.Equal(p, edgeReply):
				edgeCount++
			default:
				t.Fatalf("unexpected packet delivered to inner: %x", p)
			}
		}
		if directCount != workers*iters || edgeCount != workers*iters {
			t.Fatalf("delivered direct=%d edge=%d, want %d each", directCount, edgeCount, workers*iters)
		}
	})
}

func TestDirectInboundDenyRateLimit(t *testing.T) {
	sshB := policy.MeshGrant{RuleID: "ssh-b", FromUsers: []string{"user-b"}, Protocol: "tcp", Ports: []policy.PortRange{{From: 22}}}
	newMesh := func(t *testing.T) *env {
		t.Helper()
		// perShard = MaxFlows/numShards+1 leaves room for one allowed flow plus a full
		// burst of denied ones in a single shard, but not for an unlimited flood.
		e := newEnv(t, meshDirectSnapshot(policy.ActionBlock, true, sshB),
			func(c *Config) { c.MaxFlows = numShards * (directDenyBurst + 4) })
		e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerAInfo, peerBInfo})
		return e
	}
	denied := func(src netip.Addr, port uint16) []byte {
		return udp(ap(src, port), ap(devIP, 5353), []byte("x"))
	}
	// spray sends n denied UDP packets from src on distinct source ports and returns how
	// many produced a reject.
	spray := func(t *testing.T, e *env, src netip.Addr, base uint16, n int) int {
		t.Helper()
		rejects := 0
		for i := range n {
			pass, rej := e.fw.DirectInbound(denied(src, base+uint16(i)))
			if pass {
				t.Fatalf("denied packet %d passed", i)
			}
			if rej != nil {
				rejects++
			}
		}
		return rejects
	}

	t.Run("within budget a denied flow is recorded and rejected once", func(t *testing.T) {
		e := newMesh(t)
		pkt := denied(peerA4, 40000)
		pass, rej := e.fw.DirectInbound(pkt)
		if pass || rej == nil {
			t.Fatalf("DirectInbound = (%v, len=%d), want (false, reject)", pass, len(rej))
		}
		verifyRejectChecksums(t, rej)
		// Repeats hit the blocked entry: no new record, no reject, no budget spent.
		for range 3 * directDenyBurst {
			if pass, rej := e.fw.DirectInbound(pkt); pass || rej != nil {
				t.Fatalf("repeat = (%v, len=%d), want (false, nil)", pass, len(rej))
			}
		}
		if n := e.fw.Counters().Flows; n != 1 {
			t.Fatalf("flows = %d, want 1", n)
		}
		if recs := e.fw.Drain(); len(recs) != 1 || recs[0].Decision.Action != policy.ActionBlock {
			t.Fatalf("records = %+v, want one block record", recs)
		}
		if c := e.fw.Counters(); c.DropsDirectRate != 0 {
			t.Fatalf("DropsDirectRate = %d, want 0", c.DropsDirectRate)
		}
	})

	t.Run("flood is capped at the burst and does not evict another peer's flow", func(t *testing.T) {
		e := newMesh(t)
		synB := tcp(ap(peerB4, 50000), ap(devIP, 22), packet.FlagSYN, nil)
		if pass, rej := e.fw.DirectInbound(synB); !pass || rej != nil {
			t.Fatalf("peer B SYN = (%v, len=%d), want (true, nil)", pass, len(rej))
		}
		keyB := keyOf(t, synB).Reverse()
		shardB := e.fw.ct.shardFor(keyB)
		// Every flood packet lands in peer B's shard: without the budget it would evict B.
		const flood = 500
		sent, rejects := 0, 0
		for port := uint16(1024); sent < flood; port++ {
			pkt := denied(peerA4, port)
			if e.fw.ct.shardFor(keyOf(t, pkt)) != shardB {
				continue
			}
			sent++
			pass, rej := e.fw.DirectInbound(pkt)
			if pass {
				t.Fatalf("flood packet on port %d passed", port)
			}
			if rej != nil {
				rejects++
			}
		}
		if rejects != directDenyBurst {
			t.Fatalf("rejects = %d, want %d", rejects, directDenyBurst)
		}
		c := e.fw.Counters()
		if c.Flows != 1+directDenyBurst {
			t.Fatalf("flows = %d, want %d", c.Flows, 1+directDenyBurst)
		}
		if c.DropsDirectRate != flood-directDenyBurst {
			t.Fatalf("DropsDirectRate = %d, want %d", c.DropsDirectRate, flood-directDenyBurst)
		}
		if recs := e.fw.Drain(); len(recs) != directDenyBurst {
			t.Fatalf("records = %d, want %d", len(recs), directDenyBurst)
		}
		if e.fw.ct.get(keyB) == nil {
			t.Fatal("peer B's allowed flow was evicted")
		}
		ackB := tcp(ap(peerB4, 50000), ap(devIP, 22), packet.FlagACK, []byte("data"))
		if pass, rej := e.fw.DirectInbound(ackB); !pass || rej != nil {
			t.Fatalf("peer B ACK = (%v, len=%d), want (true, nil)", pass, len(rej))
		}
	})

	t.Run("budgets are per peer", func(t *testing.T) {
		e := newMesh(t)
		if got := spray(t, e, peerA4, 2000, directDenyBurst+10); got != directDenyBurst {
			t.Fatalf("peer A rejects = %d, want %d", got, directDenyBurst)
		}
		if got := spray(t, e, peerB4, 2000, directDenyBurst+10); got != directDenyBurst {
			t.Fatalf("peer B rejects = %d, want %d", got, directDenyBurst)
		}
		if c := e.fw.Counters(); c.DropsDirectRate != 20 {
			t.Fatalf("DropsDirectRate = %d, want 20", c.DropsDirectRate)
		}
	})

	t.Run("bucket refills over time", func(t *testing.T) {
		tests := []struct {
			name    string
			advance time.Duration
			want    int
		}{
			{"no time", 0, 0},
			{"one token", time.Second / directDenyRate, 1},
			{"half a second", 500 * time.Millisecond, 5},
			{"capped at burst", time.Minute, directDenyBurst},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				e := newMesh(t)
				if got := spray(t, e, peerA4, 3000, directDenyBurst+1); got != directDenyBurst {
					t.Fatalf("initial rejects = %d, want %d", got, directDenyBurst)
				}
				e.clock.advance(tt.advance)
				if got := spray(t, e, peerA4, 10000, directDenyBurst+5); got != tt.want {
					t.Fatalf("rejects after %v = %d, want %d", tt.advance, got, tt.want)
				}
			})
		}
	})

	t.Run("SetMeshPeers drops buckets of removed peers", func(t *testing.T) {
		e := newMesh(t)
		spray(t, e, peerA4, 4000, directDenyBurst+1)
		spray(t, e, peerB4, 4000, 1)
		e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerBInfo})
		e.fw.directDeny.mu.Lock()
		_, hasA := e.fw.directDeny.buckets[peerAInfo.DeviceID]
		_, hasB := e.fw.directDeny.buckets[peerBInfo.DeviceID]
		e.fw.directDeny.mu.Unlock()
		if hasA || !hasB {
			t.Fatalf("buckets: A=%v B=%v, want A=false B=true", hasA, hasB)
		}
		e.fw.SetMeshPeers(devIP, devIP6, []MeshPeerInfo{peerAInfo, peerBInfo})
		if got := spray(t, e, peerA4, 5000, 1); got != 1 {
			t.Fatalf("re-added peer A rejects = %d, want 1 (fresh budget)", got)
		}
	})
}

func TestDirectDenyLimiterBounded(t *testing.T) {
	var l directDenyLimiter
	now := time.Unix(1_700_000_000, 0).UnixNano()
	for i := range directDenyMaxPeers {
		id := fmt.Sprintf("dev-%d", i)
		for range directDenyBurst {
			if !l.allow(id, now) {
				t.Fatalf("%s denied within burst", id)
			}
		}
	}
	if l.allow("dev-new", now) {
		t.Fatal("new peer admitted while every bucket is exhausted and the map is full")
	}
	if len(l.buckets) != directDenyMaxPeers {
		t.Fatalf("buckets = %d, want %d", len(l.buckets), directDenyMaxPeers)
	}
	later := now + int64(2*time.Second*directDenyBurst/directDenyRate)
	if !l.allow("dev-new", later) {
		t.Fatal("new peer denied after the other buckets refilled")
	}
	if len(l.buckets) > directDenyMaxPeers {
		t.Fatalf("buckets = %d, exceeds cap %d", len(l.buckets), directDenyMaxPeers)
	}
}
