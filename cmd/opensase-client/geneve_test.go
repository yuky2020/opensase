//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/geneve"
	"github.com/yuky2020/opensase/pkg/packet"
)

type fakePacketDev struct {
	mu     sync.Mutex
	in     chan []byte
	out    chan []byte
	closed bool
}

func newFakePacketDev() *fakePacketDev {
	return &fakePacketDev{
		in:  make(chan []byte, 100),
		out: make(chan []byte, 100),
	}
}

func (d *fakePacketDev) ReadPacket(buf []byte) (int, error) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return 0, net.ErrClosed
	}
	d.mu.Unlock()
	pkt, ok := <-d.out
	if !ok {
		return 0, net.ErrClosed
	}
	return copy(buf, pkt), nil
}

func (d *fakePacketDev) WritePacket(buf []byte) error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return net.ErrClosed
	}
	d.mu.Unlock()
	d.in <- bytes.Clone(buf)
	return nil
}

func (d *fakePacketDev) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed {
		d.closed = true
		close(d.out)
	}
	return nil
}

type fakeDatagram struct {
	b    []byte
	addr net.Addr
}

type fakePacketConn struct {
	mu     sync.Mutex
	in     chan fakeDatagram
	out    chan fakeDatagram
	closed bool
}

func newFakePacketConn() *fakePacketConn {
	return &fakePacketConn{
		in:  make(chan fakeDatagram, 100),
		out: make(chan fakeDatagram, 100),
	}
}

func (c *fakePacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, nil, net.ErrClosed
	}
	c.mu.Unlock()
	dg, ok := <-c.in
	if !ok {
		return 0, nil, net.ErrClosed
	}
	return copy(b, dg.b), dg.addr, nil
}

func (c *fakePacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	c.mu.Unlock()
	c.out <- fakeDatagram{b: bytes.Clone(b), addr: addr}
	return len(b), nil
}

func (c *fakePacketConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		close(c.in)
	}
	return nil
}

func buildIPv4TCP(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	totalLen := 20 + 20 + len(payload)
	b := make([]byte, totalLen)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(totalLen))
	b[8] = 64
	b[9] = packet.ProtoTCP
	copy(b[12:16], src.AsSlice())
	copy(b[16:20], dst.AsSlice())

	binary.BigEndian.PutUint16(b[20:22], sport)
	binary.BigEndian.PutUint16(b[22:24], dport)
	binary.BigEndian.PutUint32(b[24:28], 1)
	binary.BigEndian.PutUint32(b[28:32], 1)
	b[32] = 0x50 // 20-byte TCP header
	b[33] = packet.FlagACK
	binary.BigEndian.PutUint16(b[34:36], 65535)

	copy(b[40:], payload)
	return b
}

func buildIPv6TCP(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	payloadLen := 20 + len(payload)
	b := make([]byte, 40+payloadLen)
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:6], uint16(payloadLen))
	b[6] = packet.ProtoTCP
	b[7] = 64
	copy(b[8:24], src.AsSlice())
	copy(b[24:40], dst.AsSlice())

	binary.BigEndian.PutUint16(b[40:42], sport)
	binary.BigEndian.PutUint16(b[42:44], dport)
	binary.BigEndian.PutUint32(b[44:48], 1)
	binary.BigEndian.PutUint32(b[48:52], 1)
	b[52] = 0x50 // 20-byte TCP header
	b[53] = packet.FlagACK
	binary.BigEndian.PutUint16(b[54:56], 65535)

	copy(b[60:], payload)
	return b
}

func TestGeneveIngressReceiveAndReturn(t *testing.T) {
	conn := newFakePacketConn()
	dev := newFakePacketDev()
	cidrs := []netip.Prefix{netip.MustParsePrefix("10.31.0.0/24")}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ingress := newGeneveIngress(conn, dev, cidrs, log, maxFlowEntries)

	encapBuf := make([]byte, 65535)
	senderAddr, _ := net.ResolveUDPAddr("udp", "192.0.2.10:6081")

	// 1. Accepted packet reaches fake TUN.
	innerTCP := buildIPv4TCP(netip.MustParseAddr("10.31.0.5"), netip.MustParseAddr("8.8.8.8"), 12345, 80, []byte("request data"))
	hdr := geneve.Header{
		VNI:      1001,
		Protocol: geneve.ProtoIPv4,
		Options: []geneve.Option{
			{Class: 0x0100, Type: 0x02, Data: []byte{1, 2, 3, 4}},
		},
	}
	geneveDatagram, err := hdr.AppendTo(nil, innerTCP)
	if err != nil {
		t.Fatalf("AppendTo failed: %v", err)
	}

	ingress.handleReceive(geneveDatagram, senderAddr)

	select {
	case pkt := <-dev.in:
		if !bytes.Equal(pkt, innerTCP) {
			t.Errorf("received packet on fake TUN mismatch: got %x, want %x", pkt, innerTCP)
		}
	default:
		t.Fatal("accepted packet did not reach fake TUN")
	}

	if ingress.accepted != 1 {
		t.Errorf("ingress.accepted = %d, want 1", ingress.accepted)
	}

	// 2. Return packet encapsulated with the same VNI and options to the original sender.
	returnTCP := buildIPv4TCP(netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.31.0.5"), 80, 12345, []byte("response data"))
	ingress.handleReturn(returnTCP, encapBuf)

	select {
	case dg := <-conn.out:
		if dg.addr.String() != senderAddr.String() {
			t.Errorf("return packet sent to %v, want %v", dg.addr, senderAddr)
		}
		parsedHdr, payload, err := geneve.Parse(dg.b)
		if err != nil {
			t.Fatalf("failed to parse return GENEVE datagram: %v", err)
		}
		if parsedHdr.VNI != 1001 {
			t.Errorf("return VNI = %d, want 1001", parsedHdr.VNI)
		}
		if parsedHdr.Protocol != geneve.ProtoIPv4 {
			t.Errorf("return Protocol = 0x%04x, want 0x%04x", parsedHdr.Protocol, geneve.ProtoIPv4)
		}
		if len(parsedHdr.Options) != 1 || !slices.Equal(parsedHdr.Options[0].Data, []byte{1, 2, 3, 4}) {
			t.Errorf("return options mismatch: %+v", parsedHdr.Options)
		}
		if !bytes.Equal(payload, returnTCP) {
			t.Errorf("return payload mismatch: got %x, want %x", payload, returnTCP)
		}
	default:
		t.Fatal("return packet was not sent over UDP")
	}

	if ingress.returnAccepted != 1 {
		t.Errorf("ingress.returnAccepted = %d, want 1", ingress.returnAccepted)
	}

	// 3. Source outside the CIDRs dropped (e.g. 10.30.0.5 is in -gateway but not in -geneve-cidrs).
	outsideTCP := buildIPv4TCP(netip.MustParseAddr("10.30.0.5"), netip.MustParseAddr("8.8.8.8"), 12345, 80, []byte("outside"))
	outsideDatagram, err := hdr.AppendTo(nil, outsideTCP)
	if err != nil {
		t.Fatal(err)
	}
	ingress.handleReceive(outsideDatagram, senderAddr)
	if len(dev.in) != 0 {
		t.Error("packet outside CIDR was forwarded to TUN")
	}
	if ingress.droppedOutsideCIDR != 1 {
		t.Errorf("droppedOutsideCIDR = %d, want 1", ingress.droppedOutsideCIDR)
	}

	// 4. Unsupported EtherType dropped.
	unsupportedHdr := geneve.Header{
		VNI:      1001,
		Protocol: 0x0806,
	}
	unsupportedDatagram, err := unsupportedHdr.AppendTo(nil, innerTCP)
	if err != nil {
		t.Fatal(err)
	}
	ingress.handleReceive(unsupportedDatagram, senderAddr)
	if len(dev.in) != 0 {
		t.Error("unsupported protocol datagram was forwarded to TUN")
	}
	if ingress.droppedUnsupportedProto != 1 {
		t.Errorf("droppedUnsupportedProto = %d, want 1", ingress.droppedUnsupportedProto)
	}

	// 5. Malformed GENEVE dropped.
	ingress.handleReceive([]byte{0x00, 0x00, 0x08}, senderAddr) // truncated
	if len(dev.in) != 0 {
		t.Error("malformed GENEVE was forwarded to TUN")
	}
	if ingress.droppedMalformedGeneve != 1 {
		t.Errorf("droppedMalformedGeneve = %d, want 1", ingress.droppedMalformedGeneve)
	}

	// 6. Unknown return dropped.
	unknownReturn := buildIPv4TCP(netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.31.0.99"), 80, 54321, []byte("unknown"))
	ingress.handleReturn(unknownReturn, encapBuf)
	if len(conn.out) != 0 {
		t.Error("unknown return packet was sent over UDP")
	}
	if ingress.droppedUnknownReturn != 1 {
		t.Errorf("droppedUnknownReturn = %d, want 1", ingress.droppedUnknownReturn)
	}
}

func TestGeneveIngressIPv6(t *testing.T) {
	conn := newFakePacketConn()
	dev := newFakePacketDev()
	cidrs := []netip.Prefix{
		netip.MustParsePrefix("10.31.0.0/24"),
		netip.MustParsePrefix("fd00:1::/64"),
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ingress := newGeneveIngress(conn, dev, cidrs, log, maxFlowEntries)

	encapBuf := make([]byte, 65535)
	senderAddr, _ := net.ResolveUDPAddr("udp", "192.0.2.10:6081")

	src6 := netip.MustParseAddr("fd00:1::5")
	dst6 := netip.MustParseAddr("2606:4700::1111")
	inner6 := buildIPv6TCP(src6, dst6, 23456, 443, []byte("v6 request"))
	hdr6 := geneve.Header{
		VNI:      2002,
		Protocol: geneve.ProtoIPv6,
		Options: []geneve.Option{
			{Class: 0x0100, Type: 0x03, Data: []byte{5, 6, 7, 8}},
		},
	}

	// 1. IPv6 packet with ProtoIPv6 inside configured CIDR is accepted.
	dg, err := hdr6.AppendTo(nil, inner6)
	if err != nil {
		t.Fatalf("AppendTo failed: %v", err)
	}
	ingress.handleReceive(dg, senderAddr)

	select {
	case pkt := <-dev.in:
		if !bytes.Equal(pkt, inner6) {
			t.Errorf("received IPv6 packet on fake TUN mismatch")
		}
	default:
		t.Fatal("accepted IPv6 packet did not reach fake TUN")
	}
	if ingress.accepted != 1 {
		t.Errorf("ingress.accepted = %d, want 1", ingress.accepted)
	}

	// 2. Return IPv6 packet is re-encapsulated with ProtoIPv6, VNI, and options.
	return6 := buildIPv6TCP(dst6, src6, 443, 23456, []byte("v6 response"))
	ingress.handleReturn(return6, encapBuf)

	select {
	case out := <-conn.out:
		if out.addr.String() != senderAddr.String() {
			t.Errorf("return packet sent to %v, want %v", out.addr, senderAddr)
		}
		parsedHdr, payload, err := geneve.Parse(out.b)
		if err != nil {
			t.Fatalf("parse return GENEVE datagram: %v", err)
		}
		if parsedHdr.VNI != 2002 {
			t.Errorf("return VNI = %d, want 2002", parsedHdr.VNI)
		}
		if parsedHdr.Protocol != geneve.ProtoIPv6 {
			t.Errorf("return Protocol = 0x%04x, want 0x%04x", parsedHdr.Protocol, geneve.ProtoIPv6)
		}
		if len(parsedHdr.Options) != 1 || !slices.Equal(parsedHdr.Options[0].Data, []byte{5, 6, 7, 8}) {
			t.Errorf("return options mismatch: %+v", parsedHdr.Options)
		}
		if !bytes.Equal(payload, return6) {
			t.Errorf("return payload mismatch")
		}
	default:
		t.Fatal("IPv6 return packet was not sent over UDP")
	}
	if ingress.returnAccepted != 1 {
		t.Errorf("ingress.returnAccepted = %d, want 1", ingress.returnAccepted)
	}

	// 3. IPv6 source outside configured CIDRs is dropped.
	outside6 := buildIPv6TCP(netip.MustParseAddr("fd00:2::5"), dst6, 23456, 443, []byte("outside"))
	outsideDG, err := hdr6.AppendTo(nil, outside6)
	if err != nil {
		t.Fatal(err)
	}
	ingress.handleReceive(outsideDG, senderAddr)
	if len(dev.in) != 0 {
		t.Error("IPv6 packet outside CIDR was forwarded to TUN")
	}
	if ingress.droppedOutsideCIDR != 1 {
		t.Errorf("droppedOutsideCIDR = %d, want 1", ingress.droppedOutsideCIDR)
	}

	// 4. EtherType/version mismatch is dropped in both directions.
	inner4 := buildIPv4TCP(netip.MustParseAddr("10.31.0.5"), netip.MustParseAddr("8.8.8.8"), 12345, 80, []byte("v4"))
	mismatchCases := []struct {
		name  string
		proto uint16
		inner []byte
	}{
		{"ProtoIPv6 with IPv4 inner packet", geneve.ProtoIPv6, inner4},
		{"ProtoIPv4 with IPv6 inner packet", geneve.ProtoIPv4, inner6},
	}
	for i, tc := range mismatchCases {
		t.Run(tc.name, func(t *testing.T) {
			h := geneve.Header{VNI: 2002, Protocol: tc.proto}
			b, err := h.AppendTo(nil, tc.inner)
			if err != nil {
				t.Fatal(err)
			}
			ingress.handleReceive(b, senderAddr)
			if len(dev.in) != 0 {
				t.Fatal("mismatched packet was forwarded to TUN")
			}
			if want := uint64(i + 1); ingress.droppedProtoMismatch != want {
				t.Errorf("droppedProtoMismatch = %d, want %d", ingress.droppedProtoMismatch, want)
			}
		})
	}
}

func TestValidateGeneveFlags(t *testing.T) {
	tests := []struct {
		name        string
		opts        options
		wantErr     bool
		errContains string
	}{
		{
			name: "missing -geneve-cidrs with -geneve-listen is an error",
			opts: options{
				gateway:      "10.30.0.0/24",
				geneveListen: ":6081",
				geneveCIDRs:  "",
			},
			wantErr:     true,
			errContains: "-geneve-cidrs",
		},
		{
			name: "a GENEVE CIDR outside -gateway is an error",
			opts: options{
				gateway:      "10.30.0.0/24",
				geneveListen: ":6081",
				geneveCIDRs:  "192.168.1.0/24",
			},
			wantErr:     true,
			errContains: "-gateway",
		},
		{
			name: "a GENEVE CIDR partially outside or supernet of -gateway is an error",
			opts: options{
				gateway:      "10.30.0.0/24",
				geneveListen: ":6081",
				geneveCIDRs:  "10.0.0.0/8",
			},
			wantErr:     true,
			errContains: "-gateway",
		},
		{
			name: "-geneve-cidrs without -geneve-listen is an error",
			opts: options{
				gateway:     "10.30.0.0/24",
				geneveCIDRs: "10.30.0.0/24",
			},
			wantErr:     true,
			errContains: "-geneve-listen",
		},
		{
			name: "-geneve-listen without -gateway is an error",
			opts: options{
				geneveListen: ":6081",
				geneveCIDRs:  "10.30.0.0/24",
			},
			wantErr:     true,
			errContains: "-gateway",
		},
		{
			name: "valid geneve cidrs matching gateway subset",
			opts: options{
				gateway:      "10.30.0.0/24,10.31.0.0/24",
				geneveListen: ":6081",
				geneveCIDRs:  "10.31.0.0/24",
			},
			wantErr: false,
		},
		{
			name: "valid geneve cidrs contained within larger gateway cidr",
			opts: options{
				gateway:      "10.0.0.0/8",
				geneveListen: ":6081",
				geneveCIDRs:  "10.31.0.0/24",
			},
			wantErr: false,
		},
		{
			name: "valid mixed ipv4 and ipv6 geneve cidrs",
			opts: options{
				gateway:      "10.30.0.0/24,fd00:1::/48",
				geneveListen: ":6081",
				geneveCIDRs:  "10.30.0.0/24,fd00:1:0:2::/64",
			},
			wantErr: false,
		},
		{
			name: "ipv6 geneve cidr outside gateway is an error",
			opts: options{
				gateway:      "10.30.0.0/24,fd00:1::/64",
				geneveListen: ":6081",
				geneveCIDRs:  "fd00:2::/64",
			},
			wantErr:     true,
			errContains: "-gateway",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := parseGatewayFlags(tc.opts)
			if (err != nil) != tc.wantErr {
				t.Fatalf("parseGatewayFlags() err = %v, wantErr = %v", err, tc.wantErr)
			}
			if tc.wantErr && tc.errContains != "" && !strings.Contains(err.Error(), tc.errContains) {
				t.Fatalf("expected error containing %q, got %v", tc.errContains, err)
			}
		})
	}
}

func TestGeneveIngressDropsGatewayCIDRNotInGeneveCIDRs(t *testing.T) {
	conn := newFakePacketConn()
	dev := newFakePacketDev()
	// Gateway has 10.30.0.0/24 and 10.31.0.0/24, but geneve-cidrs only has 10.31.0.0/24
	geneveCIDRs := []netip.Prefix{netip.MustParsePrefix("10.31.0.0/24")}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ingress := newGeneveIngress(conn, dev, geneveCIDRs, log, maxFlowEntries)

	senderAddr, _ := net.ResolveUDPAddr("udp", "192.0.2.10:6081")
	hdr := geneve.Header{VNI: 1001, Protocol: geneve.ProtoIPv4}

	// Source 10.30.0.10 is in -gateway but NOT in -geneve-cidrs -> dropped
	pkt := buildIPv4TCP(netip.MustParseAddr("10.30.0.10"), netip.MustParseAddr("8.8.8.8"), 12345, 80, []byte("payload"))
	dg, err := hdr.AppendTo(nil, pkt)
	if err != nil {
		t.Fatal(err)
	}
	ingress.handleReceive(dg, senderAddr)
	if len(dev.in) != 0 {
		t.Fatal("packet with source in gateway CIDR but outside geneve-cidrs was forwarded to TUN")
	}
	if ingress.droppedOutsideCIDR != 1 {
		t.Fatalf("droppedOutsideCIDR = %d, want 1", ingress.droppedOutsideCIDR)
	}
}

func TestFlowTableExpiry(t *testing.T) {
	ft := newFlowTable(100)
	sender, _ := net.ResolveUDPAddr("udp", "10.0.0.1:6081")
	hdr := geneve.Header{VNI: 50, Protocol: geneve.ProtoIPv4}
	now := time.Now()

	// UDP flow expires in 60 seconds
	udpKey := flowKey{
		proto: packet.ProtoUDP,
		src:   netip.MustParseAddr("10.30.0.1"),
		dst:   netip.MustParseAddr("8.8.8.8"),
		sport: 53,
		dport: 53,
	}
	ft.put(udpKey, sender, hdr, now)

	// Within 60 seconds: present
	if _, ok := ft.get(udpKey, now.Add(50*time.Second)); !ok {
		t.Fatal("UDP flow should not have expired at 50s")
	}
	// Past 60 seconds: expired
	if _, ok := ft.get(udpKey, now.Add(120*time.Second)); ok {
		t.Fatal("UDP flow should have expired past 60s idle")
	}

	// TCP flow expires in 5 minutes
	tcpKey := flowKey{
		proto: packet.ProtoTCP,
		src:   netip.MustParseAddr("10.30.0.1"),
		dst:   netip.MustParseAddr("8.8.8.8"),
		sport: 1000,
		dport: 80,
	}
	ft.put(tcpKey, sender, hdr, now)

	// At 4 minutes: present
	if _, ok := ft.get(tcpKey, now.Add(4*time.Minute)); !ok {
		t.Fatal("TCP flow should not have expired at 4 minutes")
	}
	// Past 5 minutes idle: expired
	if _, ok := ft.get(tcpKey, now.Add(4*time.Minute+6*time.Minute)); ok {
		t.Fatal("TCP flow should have expired past 5 minutes idle")
	}
}

func TestFlowTableEvictionAtCap(t *testing.T) {
	conn := newFakePacketConn()
	dev := newFakePacketDev()
	cidrs := []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24")}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	// Ingress with cap of 2 entries
	ingress := newGeneveIngress(conn, dev, cidrs, log, 2)
	sender, _ := net.ResolveUDPAddr("udp", "10.0.0.1:6081")
	hdr := geneve.Header{VNI: 1, Protocol: geneve.ProtoIPv4}
	encapBuf := make([]byte, 65535)

	flow1 := buildIPv4TCP(netip.MustParseAddr("10.30.0.1"), netip.MustParseAddr("8.8.8.8"), 1001, 80, nil)
	flow2 := buildIPv4TCP(netip.MustParseAddr("10.30.0.2"), netip.MustParseAddr("8.8.8.8"), 1002, 80, nil)
	flow3 := buildIPv4TCP(netip.MustParseAddr("10.30.0.3"), netip.MustParseAddr("8.8.8.8"), 1003, 80, nil)

	dg1, _ := hdr.AppendTo(nil, flow1)
	dg2, _ := hdr.AppendTo(nil, flow2)
	dg3, _ := hdr.AppendTo(nil, flow3)

	ingress.handleReceive(dg1, sender)
	ingress.handleReceive(dg2, sender)
	// Inserting flow3 must evict flow1 (oldest)
	ingress.handleReceive(dg3, sender)

	// Drain dev.in
	for len(dev.in) > 0 {
		<-dev.in
	}

	// Return for flow1 should be dropped as unknown
	ret1 := buildIPv4TCP(netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.30.0.1"), 80, 1001, nil)
	ingress.handleReturn(ret1, encapBuf)
	if len(conn.out) != 0 {
		t.Fatal("evicted flow1 return packet was forwarded")
	}
	if ingress.droppedUnknownReturn != 1 {
		t.Errorf("droppedUnknownReturn = %d, want 1", ingress.droppedUnknownReturn)
	}

	// Return for flow2 should succeed
	ret2 := buildIPv4TCP(netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.30.0.2"), 80, 1002, nil)
	ingress.handleReturn(ret2, encapBuf)
	if len(conn.out) != 1 {
		t.Fatal("flow2 return packet was not forwarded")
	}
	<-conn.out

	// Return for flow3 should succeed
	ret3 := buildIPv4TCP(netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.30.0.3"), 80, 1003, nil)
	ingress.handleReturn(ret3, encapBuf)
	if len(conn.out) != 1 {
		t.Fatal("flow3 return packet was not forwarded")
	}
	<-conn.out
}

func TestHealthCheckServer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var tunnelUp atomic.Bool
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	srv, err := startHealthServer(ctx, "127.0.0.1:0", tunnelUp.Load, nil, log)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	url := "http://" + srv.Addr + "/healthz"

	// 1. When tunnel is down: 503
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503; body: %s", resp.StatusCode, body)
	}

	// 2. When tunnel is up: 200 "ok\n"
	tunnelUp.Store(true)
	resp, err = http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200; body: %s", resp.StatusCode, body)
	}
	if string(body) != "ok\n" {
		t.Errorf("body = %q, want %q", body, "ok\n")
	}

	// 3. Without -wan, /uplinks returns 404.
	resp, err = http.Get("http://" + srv.Addr + "/uplinks")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET /uplinks without -wan status = %d, want 404", resp.StatusCode)
	}
}

func TestHealthCheckServerUplinks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var tunnelUp atomic.Bool
	tunnelUp.Store(true)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	var mu sync.Mutex
	cur := uplinkStatus{
		Active: "eth0",
		Uplinks: []uplinkItemStatus{
			{Dev: "eth0", Up: true},
			{Dev: "wwan0", Up: false},
		},
	}
	provider := func() uplinkStatus {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}

	srv, err := startHealthServer(ctx, "127.0.0.1:0", tunnelUp.Load, provider, log)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	resp, err := http.Get("http://" + srv.Addr + "/uplinks")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	wantJSON := `{"active":"eth0","uplinks":[{"dev":"eth0","up":true},{"dev":"wwan0","up":false}]}`
	if got := strings.TrimSpace(string(body)); got != wantJSON {
		t.Errorf("body = %s, want %s", got, wantJSON)
	}
	var decoded uplinkStatus
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.Active != "eth0" || len(decoded.Uplinks) != 2 || !decoded.Uplinks[0].Up || decoded.Uplinks[1].Up {
		t.Errorf("decoded = %+v", decoded)
	}

	// Reflects updated uplink state after failover.
	mu.Lock()
	cur = uplinkStatus{
		Active: "wwan0",
		Uplinks: []uplinkItemStatus{
			{Dev: "eth0", Up: false},
			{Dev: "wwan0", Up: true},
		},
	}
	mu.Unlock()
	resp, err = http.Get("http://" + srv.Addr + "/uplinks")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	wantSwitched := `{"active":"wwan0","uplinks":[{"dev":"eth0","up":false},{"dev":"wwan0","up":true}]}`
	if got := strings.TrimSpace(string(body)); got != wantSwitched {
		t.Errorf("body after switch = %s, want %s", got, wantSwitched)
	}

	// Non-GET/HEAD returns 405.
	resp, err = http.Post("http://"+srv.Addr+"/uplinks", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /uplinks status = %d, want 405", resp.StatusCode)
	}

	// /healthz remains unchanged.
	resp, err = http.Get("http://" + srv.Addr + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok\n" {
		t.Errorf("/healthz = %d %q, want 200 ok", resp.StatusCode, body)
	}
}
