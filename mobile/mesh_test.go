package mobile

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/firewall"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/policy"
)

type fakeMeshPeerSpec struct {
	deviceID      string
	userID        string
	tunnel4       netip.Addr
	tunnel6       netip.Addr
	certSerial    string
	overrideWGPub string
	overrideCands []api.MeshCandidate
	hidden        bool
}

type fakeMeshHub struct {
	mu           sync.Mutex
	pollAfterSec int
	specs        map[string]*fakeMeshPeerSpec
	reported     map[string]api.MeshCandidatesRequest
	reportCount  map[string]int
}

func newFakeMeshHub(pollAfterSec int) *fakeMeshHub {
	return &fakeMeshHub{
		pollAfterSec: pollAfterSec,
		specs:        make(map[string]*fakeMeshPeerSpec),
		reported:     make(map[string]api.MeshCandidatesRequest),
		reportCount:  make(map[string]int),
	}
}

func (h *fakeMeshHub) register(spec fakeMeshPeerSpec) {
	h.mu.Lock()
	cp := spec
	cp.overrideCands = append([]api.MeshCandidate(nil), spec.overrideCands...)
	h.specs[spec.deviceID] = &cp
	h.mu.Unlock()
}

func (h *fakeMeshHub) setHidden(deviceID string, hidden bool) {
	h.mu.Lock()
	if s := h.specs[deviceID]; s != nil {
		s.hidden = hidden
	}
	h.mu.Unlock()
}

func (h *fakeMeshHub) setCertSerial(deviceID, serial string) {
	h.mu.Lock()
	if s := h.specs[deviceID]; s != nil {
		s.certSerial = serial
	}
	h.mu.Unlock()
}

func (h *fakeMeshHub) reportedPort(deviceID string) uint16 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.reported[deviceID].MeshPort
}

func (h *fakeMeshHub) reportedWGPub(deviceID string) ([32]byte, bool) {
	h.mu.Lock()
	raw := h.reported[deviceID].WGPublicKey
	h.mu.Unlock()
	if raw == "" {
		return [32]byte{}, false
	}
	pub, err := decodeMeshWGPub(raw)
	if err != nil {
		return [32]byte{}, false
	}
	return pub, true
}

func (h *fakeMeshHub) client(deviceID string) *fakeMeshPeerDiscovery {
	return &fakeMeshPeerDiscovery{hub: h, selfID: deviceID}
}

type fakeMeshPeerDiscovery struct {
	hub    *fakeMeshHub
	selfID string
}

func (d *fakeMeshPeerDiscovery) report(_ context.Context, req api.MeshCandidatesRequest) error {
	d.hub.mu.Lock()
	d.hub.reported[d.selfID] = req
	d.hub.reportCount[d.selfID]++
	d.hub.mu.Unlock()
	return nil
}

func (d *fakeMeshPeerDiscovery) peers(_ context.Context) (api.MeshPeersResponse, error) {
	d.hub.mu.Lock()
	defer d.hub.mu.Unlock()

	peers := make([]api.MeshPeer, 0, len(d.hub.specs))
	for _, spec := range d.hub.specs {
		if spec.deviceID == d.selfID || spec.hidden {
			continue
		}
		rep, hasRep := d.hub.reported[spec.deviceID]
		wgPub := spec.overrideWGPub
		if wgPub == "" && hasRep {
			wgPub = rep.WGPublicKey
		}
		if wgPub == "" {
			continue
		}
		var cands []api.MeshCandidate
		if spec.overrideCands != nil {
			cands = append([]api.MeshCandidate(nil), spec.overrideCands...)
		} else if hasRep && rep.MeshPort > 0 {
			cands = []api.MeshCandidate{{
				Addr: netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), rep.MeshPort).String(),
				Kind: api.MeshCandidateLAN,
			}}
		}
		peers = append(peers, api.MeshPeer{
			DeviceID:    spec.deviceID,
			UserID:      spec.userID,
			TunnelIPv4:  spec.tunnel4.String(),
			TunnelIPv6:  spec.tunnel6.String(),
			WGPublicKey: wgPub,
			MeshPort:    rep.MeshPort,
			CertSerial:  spec.certSerial,
			Candidates:  cands,
		})
	}
	slices.SortFunc(peers, func(a, b api.MeshPeer) int {
		return cmp.Compare(a.DeviceID, b.DeviceID)
	})
	return api.MeshPeersResponse{
		Peers:            peers,
		PollAfterSeconds: d.hub.pollAfterSec,
	}, nil
}

type meshTestNode struct {
	dev      *meshTestDevice
	userID   string
	ip4      netip.Addr
	ip6      netip.Addr
	port     uint16
	inner    *fakeBatchTUN
	fw       *firewall.FilteringTUN
	mt       *meshTUN
	edge     *edgeTUN
	mgr      *meshManager
	protectN atomic.Int32

	cancel   context.CancelFunc
	runDone  chan struct{}
	pumpDone chan struct{}
	stopOnce sync.Once

	edgeMu   sync.Mutex
	edgeSent [][]byte
	rxBuf    [][]byte
}

func newMeshTestNode(t *testing.T, tp *meshTestPKI, hub *fakeMeshHub, tenantID, deviceID, userID string,
	ip4, ip6 netip.Addr, port uint16, grants []policy.MeshGrant, cfg meshConfig) *meshTestNode {
	t.Helper()

	dev := tp.newDevice(t, tenantID, deviceID)
	snap := &policy.Snapshot{
		SchemaVersion:   policy.CurrentSchemaVersion,
		Version:         1,
		TenantID:        tenantID,
		UserID:          userID,
		DeviceID:        deviceID,
		IssuedAt:        time.Now().Add(-time.Minute),
		ExpiresAt:       time.Now().Add(time.Hour),
		Firewall:        policy.FirewallPolicy{DefaultAction: policy.ActionAllow},
		DNS:             policy.DNSPolicy{BlockResponse: "nxdomain"},
		MeshDirectLinks: true,
		MeshInbound:     grants,
	}
	compiled, err := policy.Compile(snap)
	if err != nil {
		t.Fatalf("policy.Compile(%s): %v", deviceID, err)
	}

	inner := newFakeBatchTUN(64)
	fw, err := firewall.New(firewall.Config{
		Inner:      inner,
		DeviceID:   deviceID,
		GCInterval: -1,
	})
	if err != nil {
		t.Fatalf("firewall.New(%s): %v", deviceID, err)
	}
	fw.SetPolicy(compiled, snap.Firewall.DefaultAction)

	mt := newMeshTUN(fw, 1280)
	hub.register(fakeMeshPeerSpec{
		deviceID:   deviceID,
		userID:     userID,
		tunnel4:    ip4,
		tunnel6:    ip6,
		certSerial: dev.serial(),
	})

	if cfg.localAddrs == nil {
		cfg.localAddrs = func() []netip.Addr { return nil }
	}
	cfg.port = port

	node := &meshTestNode{
		dev:      dev,
		userID:   userID,
		ip4:      ip4,
		ip6:      ip6,
		port:     port,
		inner:    inner,
		fw:       fw,
		mt:       mt,
		runDone:  make(chan struct{}),
		pumpDone: make(chan struct{}),
	}
	protectFn := func(int) bool {
		node.protectN.Add(1)
		return true
	}
	node.mgr = newMeshManager(
		dev.en, fw, mt, hub.client(deviceID),
		ip4, ip6, protectFn, slog.New(slog.DiscardHandler), cfg,
	)
	node.edge = &edgeTUN{fw: fw, router: node.mgr, mesh: mt}

	go func() {
		defer close(node.pumpDone)
		bufs, sizes := tunmuxAllocBufs(8, 16, 1500)
		for {
			n, rerr := node.edge.Read(bufs, sizes, 16)
			if n > 0 {
				node.edgeMu.Lock()
				for i := range n {
					node.edgeSent = append(node.edgeSent, append([]byte(nil), bufs[i][16:16+sizes[i]]...))
				}
				node.edgeMu.Unlock()
			}
			if rerr != nil {
				return
			}
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	node.cancel = cancel
	go func() {
		defer close(node.runDone)
		node.mgr.run(ctx)
	}()

	t.Cleanup(node.stop)
	return node
}

func (n *meshTestNode) stop() {
	n.stopOnce.Do(func() {
		n.cancel()
		<-n.runDone
		_ = n.mt.Close()
		_ = n.edge.Close()
		<-n.pumpDone
	})
}

func (n *meshTestNode) waitInnerPacket(t *testing.T, timeout time.Duration) []byte {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if len(n.rxBuf) == 0 {
			n.rxBuf = append(n.rxBuf, n.inner.take()...)
		}
		if len(n.rxBuf) > 0 {
			pkt := n.rxBuf[0]
			n.rxBuf = n.rxBuf[1:]
			return pkt
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for packet on %s inner device", n.dev.deviceID)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (n *meshTestNode) assertNoInnerPacket(t *testing.T, wait time.Duration) {
	t.Helper()
	time.Sleep(wait)
	n.rxBuf = append(n.rxBuf, n.inner.take()...)
	if len(n.rxBuf) > 0 {
		t.Fatalf("%s unexpectedly received %d packet(s) on inner device", n.dev.deviceID, len(n.rxBuf))
	}
}

func (n *meshTestNode) takeEdgeSent() [][]byte {
	n.edgeMu.Lock()
	defer n.edgeMu.Unlock()
	out := n.edgeSent
	n.edgeSent = nil
	return out
}

type meshWGPeerInfo struct {
	pub        [32]byte
	psk        [32]byte
	endpoint   string
	keepalive  int
	allowedIPs []string
	handshake  int64
}

func readMeshWGPeers(t *testing.T, m *meshManager) []meshWGPeerInfo {
	t.Helper()
	dev := m.dev.Load()
	if dev == nil {
		return nil
	}
	var buf bytes.Buffer
	if err := dev.IpcGetOperation(&buf); err != nil {
		clear(buf.Bytes())
		t.Fatalf("IpcGetOperation: %v", err)
	}
	defer clear(buf.Bytes())

	var out []meshWGPeerInfo
	var cur *meshWGPeerInfo
	for line := range bytes.Lines(buf.Bytes()) {
		k, v, ok := bytes.Cut(bytes.TrimSpace(line), []byte("="))
		if !ok {
			continue
		}
		switch {
		case bytes.Equal(k, []byte("public_key")):
			var pub [32]byte
			if len(v) == 64 {
				_, _ = hex.Decode(pub[:], v)
			}
			out = append(out, meshWGPeerInfo{pub: pub})
			cur = &out[len(out)-1]
		case cur == nil:
		case bytes.Equal(k, []byte("preshared_key")):
			if len(v) == 64 {
				_, _ = hex.Decode(cur.psk[:], v)
			}
		case bytes.Equal(k, []byte("endpoint")):
			cur.endpoint = string(v)
		case bytes.Equal(k, []byte("persistent_keepalive_interval")):
			cur.keepalive, _ = strconv.Atoi(string(v))
		case bytes.Equal(k, []byte("allowed_ip")):
			cur.allowedIPs = append(cur.allowedIPs, string(v))
		case bytes.Equal(k, []byte("last_handshake_time_sec")):
			cur.handshake, _ = strconv.ParseInt(string(v), 10, 64)
		}
	}
	return out
}

func clearMeshWGPeerInfos(peers []meshWGPeerInfo) {
	for i := range peers {
		clear(peers[i].psk[:])
	}
}

func allocTestPortPair(t *testing.T, exclude ...uint16) uint16 {
	t.Helper()
	for range 64 {
		// Random, not chosen by the system: Windows hands out consecutive ports and reserves
		// whole blocks for TCP, so every attempt could land in the same reserved block.
		port := uint16(20000 + rand.IntN(28000))
		if port == meshDefaultUDPPort || port+1 == meshDefaultUDPPort || port == meshDefaultUDPPort+1 {
			continue
		}
		conflict := false
		for _, ex := range exclude {
			if port == ex || port == ex+1 || port+1 == ex {
				conflict = true
				break
			}
		}
		if conflict {
			continue
		}
		udpWild, err := net.ListenPacket("udp", net.JoinHostPort("", strconv.Itoa(int(port))))
		if err != nil {
			continue
		}
		tcpWild, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(int(port)+1)))
		if err != nil {
			_ = udpWild.Close()
			continue
		}
		_ = tcpWild.Close()
		_ = udpWild.Close()
		return port
	}
	t.Fatal("failed to allocate free UDP/TCP test port pair")
	return 0
}

func TestMeshLocalCandidates(t *testing.T) {
	manyLAN := make([]netip.Addr, 0, api.MaxMeshCandidates+8)
	for i := byte(1); i <= api.MaxMeshCandidates+8; i++ {
		manyLAN = append(manyLAN, netip.AddrFrom4([4]byte{192, 168, 10, i}))
	}

	tests := []struct {
		name  string
		addrs []netip.Addr
		port  uint16
		want  []api.MeshCandidate
		count int // if > 0, assert exact length instead of full slice
	}{
		{
			name: "filters disallowed addresses and deduplicates",
			addrs: []netip.Addr{
				netip.MustParseAddr("127.0.0.1"),
				netip.MustParseAddr("::1"),
				netip.MustParseAddr("169.254.1.2"),
				netip.MustParseAddr("fe80::1"),
				netip.MustParseAddr("fe80::2%eth0"),
				netip.MustParseAddr("2001:db8::99%eth0"),
				netip.MustParseAddr("0.0.0.0"),
				netip.MustParseAddr("::"),
				netip.MustParseAddr("224.0.0.251"),
				netip.MustParseAddr("ff02::1"),
				netip.MustParseAddr("239.1.2.3"),
				netip.MustParseAddr("ff0e::1"),
				netip.MustParseAddr("100.64.0.7"),
				netip.MustParseAddr("fd7a:5a5e::7"),
				netip.MustParseAddr("100.127.0.5"),
				netip.MustParseAddr("192.168.1.10"),
				netip.MustParseAddr("192.168.1.10"),
				netip.MustParseAddr("10.0.0.5"),
				netip.MustParseAddr("fd00:1::5"),
				netip.MustParseAddr("2001:db8::5"), // public: the Control Plane refuses it as LAN
				netip.MustParseAddr("192.0.2.5"),
			},
			port: 51821,
			want: []api.MeshCandidate{
				{Addr: "192.168.1.10:51821", Kind: api.MeshCandidateLAN},
				{Addr: "10.0.0.5:51821", Kind: api.MeshCandidateLAN},
				{Addr: "[fd00:1::5]:51821", Kind: api.MeshCandidateLAN},
			},
		},
		{
			name:  "capped at MaxMeshCandidates",
			addrs: manyLAN,
			port:  51821,
			count: api.MaxMeshCandidates,
		},
		{
			name:  "invalid port 0 returns nil",
			addrs: []netip.Addr{netip.MustParseAddr("192.168.1.10")},
			port:  0,
			want:  nil,
		},
		{
			name:  "invalid port 65535 returns nil",
			addrs: []netip.Addr{netip.MustParseAddr("192.168.1.10")},
			port:  math.MaxUint16,
			want:  nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := meshLocalCandidates(tt.addrs, tt.port)
			if tt.count > 0 {
				if len(got) != tt.count {
					t.Fatalf("len(got) = %d, want %d", len(got), tt.count)
				}
				return
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("meshLocalCandidates = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestOrderMeshCandidates(t *testing.T) {
	in := []api.MeshCandidate{
		{Addr: "198.51.100.1:51821", Kind: api.MeshCandidatePublic},
		{Addr: "192.168.1.10:51821", Kind: api.MeshCandidateLAN},
		{Addr: "127.0.0.1:52000", Kind: api.MeshCandidateLAN},
		{Addr: "192.168.1.10:51821", Kind: api.MeshCandidateLAN}, // duplicate
		{Addr: "0.0.0.0:51821", Kind: api.MeshCandidateLAN},      // unspecified
		{Addr: "224.0.0.1:51821", Kind: api.MeshCandidateLAN},    // multicast
		{Addr: "192.168.1.11:0", Kind: api.MeshCandidateLAN},     // port 0
		{Addr: "192.168.1.12:65535", Kind: api.MeshCandidateLAN}, // port 65535
		{Addr: "[fe80::1%eth0]:51821", Kind: api.MeshCandidateLAN},
		{Addr: "192.168.1.13:51821", Kind: "other"},
		{Addr: "not-an-endpoint", Kind: api.MeshCandidateLAN},
		{Addr: "8.8.8.8:51821", Kind: api.MeshCandidateLAN},       // public address reported as LAN
		{Addr: "100.64.0.9:51821", Kind: api.MeshCandidateLAN},    // tunnel address
		{Addr: "100.64.0.9:51821", Kind: api.MeshCandidatePublic}, // tunnel address
	}
	want := []meshCandidateTarget{
		{udp: netip.MustParseAddrPort("192.168.1.10:51821"), kind: api.MeshCandidateLAN},
		{udp: netip.MustParseAddrPort("127.0.0.1:52000"), kind: api.MeshCandidateLAN},
	}
	if meshPublicCandidates {
		want = append(want, meshCandidateTarget{udp: netip.MustParseAddrPort("198.51.100.1:51821"), kind: api.MeshCandidatePublic})
	}
	if got := orderMeshCandidates(in, true); !slices.Equal(got, want) {
		t.Fatalf("orderMeshCandidates = %+v, want %+v", got, want)
	}
	// Without the test override loopback is dropped too.
	if got := orderMeshCandidates(in, false); slices.ContainsFunc(got, func(c meshCandidateTarget) bool { return c.udp.Addr().IsLoopback() }) {
		t.Fatalf("loopback candidate kept: %+v", got)
	}
}

func TestParseMeshHandshakes(t *testing.T) {
	var pub1, pub2, pub3 [32]byte
	pub1[0], pub2[0], pub3[0] = 1, 2, 3

	uapi := fmt.Sprintf(
		"private_key=%s\nlisten_port=51821\n"+
			"public_key=%s\npreshared_key=%s\nlast_handshake_time_sec=1700000100\nlast_handshake_time_nsec=500\n"+
			"public_key=%s\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\n"+
			"public_key=%s\nlast_handshake_time_sec=1700000200\nlast_handshake_time_nsec=250\n",
		strings.Repeat("aa", 32),
		hex.EncodeToString(pub1[:]), strings.Repeat("bb", 32),
		hex.EncodeToString(pub2[:]),
		hex.EncodeToString(pub3[:]),
	)
	got := parseMeshHandshakes([]byte(uapi))
	if len(got) != 2 {
		t.Fatalf("len(got) = %d, want 2", len(got))
	}
	if want := time.Unix(1700000100, 500); !got[pub1].Equal(want) {
		t.Fatalf("pub1 handshake = %v, want %v", got[pub1], want)
	}
	if _, ok := got[pub2]; ok {
		t.Fatal("pub2 with zero handshake should be omitted")
	}
	if want := time.Unix(1700000200, 250); !got[pub3].Equal(want) {
		t.Fatalf("pub3 handshake = %v, want %v", got[pub3], want)
	}
}

func TestParseTunnelAddr(t *testing.T) {
	tests := []struct {
		in     string
		want   netip.Addr
		wantOK bool
	}{
		{in: "100.64.0.7/32", want: netip.MustParseAddr("100.64.0.7"), wantOK: true},
		{in: "fd7a:5a5e::7/128", want: netip.MustParseAddr("fd7a:5a5e::7"), wantOK: true},
		{in: "100.64.0.9", want: netip.MustParseAddr("100.64.0.9"), wantOK: true},
		{in: "fd7a:5a5e::9", want: netip.MustParseAddr("fd7a:5a5e::9"), wantOK: true},
		{in: "", wantOK: false},
		{in: "not-an-ip", wantOK: false},
	}
	for _, tt := range tests {
		got := parseTunnelAddr(tt.in)
		if got.IsValid() != tt.wantOK || (tt.wantOK && got != tt.want) {
			t.Fatalf("parseTunnelAddr(%q) = %v, want (%v, valid=%v)", tt.in, got, tt.want, tt.wantOK)
		}
	}
}

func TestMeshDirectLinkDataPathAndPolicy(t *testing.T) {
	tp := newMeshTestPKI(t)
	hub := newFakeMeshHub(1)

	portA := allocTestPortPair(t)
	portB := allocTestPortPair(t, portA)

	cfg := meshConfig{
		allowLoopback: true,
		retry:         200 * time.Millisecond,
		handshake:     3 * time.Second,
		rotate:        30 * time.Minute,
	}
	grantsA := []policy.MeshGrant{{
		RuleID:      "ssh-from-b",
		FromDevices: []string{"dev-b"},
		Protocol:    "tcp",
		Ports:       []policy.PortRange{{From: 22}},
	}}
	grantsB := []policy.MeshGrant{{
		RuleID:      "ssh-from-a",
		FromDevices: []string{"dev-a"},
		Protocol:    "tcp",
		Ports:       []policy.PortRange{{From: 22}},
	}}

	nodeA := newMeshTestNode(t, tp, hub, "acme", "dev-a", "user-a",
		netip.MustParseAddr("100.64.0.7"), netip.MustParseAddr("fd7a:5a5e::7"), portA, grantsA, cfg)
	nodeB := newMeshTestNode(t, tp, hub, "acme", "dev-b", "user-b",
		netip.MustParseAddr("100.64.0.9"), netip.MustParseAddr("fd7a:5a5e::9"), portB, grantsB, cfg)

	// Wait until both sides report linkUp for both IPv4 and IPv6 tunnel addresses.
	waitUntil(t, "direct link up on both peers", func() bool {
		return nodeA.mgr.linkUp(nodeB.ip4) && nodeA.mgr.linkUp(nodeB.ip6) &&
			nodeB.mgr.linkUp(nodeA.ip4) && nodeB.mgr.linkUp(nodeA.ip6)
	})

	if got := nodeA.mgr.directPeers(); got != 1 {
		t.Fatalf("nodeA.directPeers() = %d, want 1", got)
	}
	if got := nodeB.mgr.directPeers(); got != 1 {
		t.Fatalf("nodeB.directPeers() = %d, want 1", got)
	}
	if nodeA.mgr.linkUp(netip.MustParseAddr("203.0.113.10")) || nodeA.mgr.linkUp(nodeA.ip4) {
		t.Fatal("linkUp unexpectedly true for non-peer address")
	}
	if nodeA.protectN.Load() == 0 || nodeB.protectN.Load() == 0 {
		t.Fatalf("expected protect to be invoked on TCP dial/listen: A=%d B=%d", nodeA.protectN.Load(), nodeB.protectN.Load())
	}

	// Verify the smaller device ID ("dev-a") is the initiator and allowed IPs are strictly /32 and /128.
	peersA := readMeshWGPeers(t, nodeA.mgr)
	defer clearMeshWGPeerInfos(peersA)
	peersB := readMeshWGPeers(t, nodeB.mgr)
	defer clearMeshWGPeerInfos(peersB)

	pubA, okA := hub.reportedWGPub("dev-a")
	pubB, okB := hub.reportedWGPub("dev-b")
	if !okA || !okB {
		t.Fatal("missing reported WireGuard public keys in discovery hub")
	}
	if len(peersA) != 1 || len(peersB) != 1 {
		t.Fatalf("WG peer counts = (A:%d, B:%d), want (1, 1)", len(peersA), len(peersB))
	}
	if peersA[0].pub != pubB {
		t.Fatal("nodeA WG peer public key does not match nodeB")
	}
	if peersB[0].pub != pubA {
		t.Fatal("nodeB WG peer public key does not match nodeA")
	}
	if peersA[0].keepalive != meshKeepaliveInterval {
		t.Fatalf("initiator nodeA keepalive = %d, want %d", peersA[0].keepalive, meshKeepaliveInterval)
	}
	if wantEP := fmt.Sprintf("127.0.0.1:%d", portB); peersA[0].endpoint != wantEP {
		t.Fatalf("initiator nodeA endpoint = %q, want %q", peersA[0].endpoint, wantEP)
	}
	if peersB[0].keepalive != 0 {
		t.Fatalf("responder nodeB keepalive = %d, want 0", peersB[0].keepalive)
	}

	slices.Sort(peersA[0].allowedIPs)
	wantAllowedA := []string{nodeB.ip4.String() + "/32", nodeB.ip6.String() + "/128"}
	slices.Sort(wantAllowedA)
	if !slices.Equal(peersA[0].allowedIPs, wantAllowedA) {
		t.Fatalf("nodeA allowed_ips = %v, want %v", peersA[0].allowedIPs, wantAllowedA)
	}

	slices.Sort(peersB[0].allowedIPs)
	wantAllowedB := []string{nodeA.ip4.String() + "/32", nodeA.ip6.String() + "/128"}
	slices.Sort(wantAllowedB)
	if !slices.Equal(peersB[0].allowedIPs, wantAllowedB) {
		t.Fatalf("nodeB allowed_ips = %v, want %v", peersB[0].allowedIPs, wantAllowedB)
	}

	// Allowed IPv4 flow (A -> B port 22) arrives at B's inner device, and reverse reply arrives at A.
	syn4 := tunmuxTCP4(nodeA.ip4, 40000, nodeB.ip4, 22, packet.FlagSYN, nil)
	nodeA.inner.in <- syn4
	gotB4 := nodeB.waitInnerPacket(t, 5*time.Second)
	if !bytes.Equal(gotB4, syn4) {
		t.Fatalf("B received IPv4 packet mismatch:\ngot  %x\nwant %x", gotB4, syn4)
	}
	if sent := nodeA.takeEdgeSent(); len(sent) != 0 {
		t.Fatalf("A sent %d direct-link packet(s) to Edge instead of mesh", len(sent))
	}

	reply4 := tunmuxTCP4(nodeB.ip4, 22, nodeA.ip4, 40000, packet.FlagSYN|packet.FlagACK, []byte("ssh-ok"))
	nodeB.inner.in <- reply4
	gotA4 := nodeA.waitInnerPacket(t, 5*time.Second)
	if !bytes.Equal(gotA4, reply4) {
		t.Fatalf("A received IPv4 reply mismatch:\ngot  %x\nwant %x", gotA4, reply4)
	}
	if sent := nodeB.takeEdgeSent(); len(sent) != 0 {
		t.Fatalf("B sent %d direct-link reply packet(s) to Edge instead of mesh", len(sent))
	}

	// Allowed IPv6 flow (A -> B port 22) and reverse reply.
	syn6 := tunmuxTCP6(nodeA.ip6, 40001, nodeB.ip6, 22, packet.FlagSYN, nil)
	nodeA.inner.in <- syn6
	gotB6 := nodeB.waitInnerPacket(t, 5*time.Second)
	if !bytes.Equal(gotB6, syn6) {
		t.Fatalf("B received IPv6 packet mismatch:\ngot  %x\nwant %x", gotB6, syn6)
	}

	reply6 := tunmuxTCP6(nodeB.ip6, 22, nodeA.ip6, 40001, packet.FlagSYN|packet.FlagACK, []byte("ssh6-ok"))
	nodeB.inner.in <- reply6
	gotA6 := nodeA.waitInnerPacket(t, 5*time.Second)
	if !bytes.Equal(gotA6, reply6) {
		t.Fatalf("A received IPv6 reply mismatch:\ngot  %x\nwant %x", gotA6, reply6)
	}

	// Disallowed port (port 80): B drops it and A receives the TCP RST.
	denied := tunmuxTCP4(nodeA.ip4, 40002, nodeB.ip4, 80, packet.FlagSYN, nil)
	nodeA.inner.in <- denied
	rstPkt := nodeA.waitInnerPacket(t, 5*time.Second)
	var p packet.Packet
	if err := packet.Parse(rstPkt, &p); err != nil {
		t.Fatalf("parse RST packet: %v", err)
	}
	if p.Version != 4 || p.Protocol != packet.ProtoTCP || !p.RST() {
		t.Fatalf("got v%d proto=%d flags=%#x, want IPv4 TCP RST", p.Version, p.Protocol, p.TCPFlags)
	}
	if p.Src != nodeB.ip4 || p.Dst != nodeA.ip4 || p.SrcPort != 80 || p.DstPort != 40002 {
		t.Fatalf("RST %v:%d -> %v:%d, want %v:80 -> %v:40002", p.Src, p.SrcPort, p.Dst, p.DstPort, nodeB.ip4, nodeA.ip4)
	}
	nodeB.assertNoInnerPacket(t, 150*time.Millisecond)
}

func TestMeshPeerDisappearsAndSerialChange(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(hub *fakeMeshHub)
	}{
		{
			name: "peer disappears from discovery",
			mutate: func(hub *fakeMeshHub) {
				hub.setHidden("dev-b", true)
			},
		},
		{
			name: "peer certSerial changes in discovery",
			mutate: func(hub *fakeMeshHub) {
				hub.setCertSerial("dev-b", "999999999999")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tp := newMeshTestPKI(t)
			hub := newFakeMeshHub(1)
			portA := allocTestPortPair(t)
			portB := allocTestPortPair(t, portA)

			cfg := meshConfig{
				allowLoopback: true,
				retry:         200 * time.Millisecond,
				handshake:     3 * time.Second,
				rotate:        30 * time.Minute,
			}
			grant := []policy.MeshGrant{{RuleID: "all", FromAll: true}}
			nodeA := newMeshTestNode(t, tp, hub, "acme", "dev-a", "user-a",
				netip.MustParseAddr("100.64.0.7"), netip.MustParseAddr("fd7a:5a5e::7"), portA, grant, cfg)
			nodeB := newMeshTestNode(t, tp, hub, "acme", "dev-b", "user-b",
				netip.MustParseAddr("100.64.0.9"), netip.MustParseAddr("fd7a:5a5e::9"), portB, grant, cfg)

			waitUntil(t, "link up before teardown trigger", func() bool {
				return nodeA.mgr.linkUp(nodeB.ip4) && nodeA.mgr.linkUp(nodeB.ip6) && nodeA.mgr.directPeers() == 1
			})

			tt.mutate(hub)

			waitUntil(t, "link torn down after discovery update", func() bool {
				peers := readMeshWGPeers(t, nodeA.mgr)
				clearMeshWGPeerInfos(peers)
				return !nodeA.mgr.linkUp(nodeB.ip4) && !nodeA.mgr.linkUp(nodeB.ip6) &&
					nodeA.mgr.directPeers() == 0 && len(peers) == 0
			})
		})
	}
}

func TestMeshUnreachableCandidate(t *testing.T) {
	t.Run("closed TCP port", func(t *testing.T) {
		tp := newMeshTestPKI(t)
		hub := newFakeMeshHub(1)
		portA := allocTestPortPair(t)
		closedPort := allocTestPortPair(t, portA) // not bound: TCP closedPort+1 refuses

		devB := tp.newDevice(t, "acme", "dev-b")
		peer4 := netip.MustParseAddr("100.64.0.9")
		peer6 := netip.MustParseAddr("fd7a:5a5e::9")
		hub.register(fakeMeshPeerSpec{
			deviceID:      devB.deviceID,
			userID:        "user-b",
			tunnel4:       peer4,
			tunnel6:       peer6,
			certSerial:    devB.serial(),
			overrideWGPub: base64.StdEncoding.EncodeToString(devB.wgPub[:]),
			overrideCands: []api.MeshCandidate{{
				Addr: netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), closedPort).String(),
				Kind: api.MeshCandidateLAN,
			}},
		})

		cfg := meshConfig{
			allowLoopback: true,
			retry:         30 * time.Second,
			handshake:     300 * time.Millisecond,
			rotate:        30 * time.Minute,
		}
		nodeA := newMeshTestNode(t, tp, hub, "acme", "dev-a", "user-a",
			netip.MustParseAddr("100.64.0.7"), netip.MustParseAddr("fd7a:5a5e::7"), portA, nil, cfg)

		waitUntil(t, "nodeA reported", func() bool {
			return hub.reportedPort("dev-a") == portA
		})
		time.Sleep(500 * time.Millisecond)

		if nodeA.mgr.linkUp(peer4) || nodeA.mgr.linkUp(peer6) {
			t.Fatal("linkUp unexpectedly true for closed TCP candidate")
		}
		if got := nodeA.mgr.directPeers(); got != 0 {
			t.Fatalf("directPeers() = %d, want 0", got)
		}
		peers := readMeshWGPeers(t, nodeA.mgr)
		clearMeshWGPeerInfos(peers)
		if len(peers) != 0 {
			t.Fatalf("expected 0 WG peers for closed TCP candidate, got %d", len(peers))
		}
	})

	t.Run("TCP TLS succeeds but WireGuard UDP blackholed", func(t *testing.T) {
		tp := newMeshTestPKI(t)
		hub := newFakeMeshHub(1)
		portA := allocTestPortPair(t)
		sinkPort := allocTestPortPair(t, portA)

		// Occupy UDP sinkPort without answering WireGuard handshakes, while serving
		// real PQ TLS meshRespond on TCP sinkPort+1.
		udpSink, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", sinkPort))
		if err != nil {
			t.Fatalf("listen udp sink: %v", err)
		}
		defer udpSink.Close()
		tcpLn, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", sinkPort+1))
		if err != nil {
			t.Fatalf("listen tcp responder: %v", err)
		}
		defer tcpLn.Close()

		devB := tp.newDevice(t, "acme", "dev-b")
		peer4 := netip.MustParseAddr("100.64.0.9")
		peer6 := netip.MustParseAddr("fd7a:5a5e::9")
		hub.register(fakeMeshPeerSpec{
			deviceID:      devB.deviceID,
			userID:        "user-b",
			tunnel4:       peer4,
			tunnel6:       peer6,
			certSerial:    devB.serial(),
			overrideWGPub: base64.StdEncoding.EncodeToString(devB.wgPub[:]),
			overrideCands: []api.MeshCandidate{{
				Addr: netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), sinkPort).String(),
				Kind: api.MeshCandidateLAN,
			}},
		})

		hsCtx, hsCancel := context.WithCancel(context.Background())
		defer hsCancel()
		hsDone := make(chan error, 1)
		var srvWG sync.WaitGroup
		srvWG.Add(1)
		go func() {
			defer srvWG.Done()
			conn, aerr := tcpLn.Accept()
			if aerr != nil {
				hsDone <- aerr
				return
			}
			defer conn.Close()
			keys, rerr := meshRespond(hsCtx, conn, devB.en, devB.wgPub, func(deviceID string) (string, [32]byte, bool) {
				if deviceID != "dev-a" {
					return "", [32]byte{}, false
				}
				hub.mu.Lock()
				spec := hub.specs["dev-a"]
				serial := ""
				if spec != nil {
					serial = spec.certSerial
				}
				hub.mu.Unlock()
				pub, ok := hub.reportedWGPub("dev-a")
				if !ok || serial == "" {
					return "", [32]byte{}, false
				}
				return serial, pub, true
			})
			clear(keys.PSK[:])
			hsDone <- rerr
		}()
		defer func() {
			hsCancel()
			_ = tcpLn.Close()
			srvWG.Wait()
		}()

		cfg := meshConfig{
			allowLoopback: true,
			retry:         30 * time.Second,
			handshake:     300 * time.Millisecond,
			rotate:        30 * time.Minute,
		}
		nodeA := newMeshTestNode(t, tp, hub, "acme", "dev-a", "user-a",
			netip.MustParseAddr("100.64.0.7"), netip.MustParseAddr("fd7a:5a5e::7"), portA, nil, cfg)

		select {
		case rerr := <-hsDone:
			if rerr != nil {
				t.Fatalf("dummy responder meshRespond failed: %v", rerr)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timeout waiting for initiator to complete TLS handshake")
		}

		// After cfg.handshake elapses with no WireGuard reply, A must remove the peer and keep linkUp false.
		waitUntil(t, "failed candidate removed from WireGuard", func() bool {
			peers := readMeshWGPeers(t, nodeA.mgr)
			clearMeshWGPeerInfos(peers)
			return len(peers) == 0
		})
		if nodeA.mgr.linkUp(peer4) || nodeA.mgr.linkUp(peer6) {
			t.Fatal("linkUp unexpectedly true when WireGuard handshake timed out")
		}
		if got := nodeA.mgr.directPeers(); got != 0 {
			t.Fatalf("directPeers() = %d, want 0", got)
		}
	})
}

func TestMeshCancelAndCleanup(t *testing.T) {
	tp := newMeshTestPKI(t)
	hub := newFakeMeshHub(1)
	port := allocTestPortPair(t)

	devB := tp.newDevice(t, "acme", "dev-b")
	peer4 := netip.MustParseAddr("100.64.0.9")
	peer6 := netip.MustParseAddr("fd7a:5a5e::9")
	hub.register(fakeMeshPeerSpec{
		deviceID:      devB.deviceID,
		userID:        "user-b",
		tunnel4:       peer4,
		tunnel6:       peer6,
		certSerial:    devB.serial(),
		overrideWGPub: base64.StdEncoding.EncodeToString(devB.wgPub[:]),
		overrideCands: []api.MeshCandidate{},
	})

	node := newMeshTestNode(t, tp, hub, "acme", "dev-a", "user-a",
		netip.MustParseAddr("100.64.0.7"), netip.MustParseAddr("fd7a:5a5e::7"), port, nil, meshConfig{allowLoopback: true})

	waitUntil(t, "manager started and synced peer to firewall", func() bool {
		return hub.reportedPort("dev-a") == port && node.fw.IsDirectPeer(peer4)
	})

	node.cancel()
	select {
	case <-node.runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("meshManager.run did not return after cancel")
	}

	if node.fw.IsDirectPeer(peer4) || node.fw.IsDirectPeer(peer6) {
		t.Fatal("fw.SetMeshPeers was not cleared on cancel")
	}
	if node.mgr.linkUp(peer4) || node.mgr.directPeers() != 0 {
		t.Fatal("live state was not cleared on cancel")
	}

	// Both the WireGuard UDP port and the TCP handshake listener must be closed and re-bindable.
	udpCheck, err := net.ListenPacket("udp", net.JoinHostPort("", strconv.Itoa(int(port))))
	if err != nil {
		t.Fatalf("UDP port %d still bound after cancel: %v", port, err)
	}
	_ = udpCheck.Close()

	tcpCheck, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(int(port)+1)))
	if err != nil {
		t.Fatalf("TCP port %d still bound after cancel: %v", port+1, err)
	}
	_ = tcpCheck.Close()
}

func TestMeshPortChoice(t *testing.T) {
	tests := []struct {
		name      string
		occupyUDP bool
		occupyTCP bool
	}{
		{name: "both 51821 and 51822 occupied", occupyUDP: true, occupyTCP: true},
		{name: "only UDP 51821 occupied", occupyUDP: true, occupyTCP: false},
		{name: "only TCP 51822 occupied", occupyUDP: false, occupyTCP: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.occupyUDP {
				// udp4 on 0.0.0.0: on Windows a dual-stack [::] socket does not conflict with
				// WireGuard's separate IPv4 socket on the same port.
				udpOcc, err := net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", meshDefaultUDPPort))
				if err != nil {
					t.Skipf("cannot bind UDP :%d to test conflict fallback: %v", meshDefaultUDPPort, err)
				}
				defer udpOcc.Close()
			}
			if tt.occupyTCP {
				// "tcp" (dual-stack) like the mesh TLS listener, so it conflicts on every OS.
				tcpOcc, err := net.Listen("tcp", fmt.Sprintf(":%d", meshDefaultUDPPort+1))
				if err != nil {
					t.Skipf("cannot bind TCP :%d to test conflict fallback: %v", meshDefaultUDPPort+1, err)
				}
				defer tcpOcc.Close()
			}

			tp := newMeshTestPKI(t)
			hub := newFakeMeshHub(60)
			dev := tp.newDevice(t, "acme", "dev-port")
			inner := newFakeBatchTUN(16)
			fw, err := firewall.New(firewall.Config{Inner: inner, DeviceID: dev.deviceID, GCInterval: -1})
			if err != nil {
				t.Fatalf("firewall.New: %v", err)
			}
			mt := newMeshTUN(fw, 1280)
			defer func() {
				_ = mt.Close()
				_ = fw.Close()
			}()

			mgr := newMeshManager(
				dev.en, fw, mt, hub.client(dev.deviceID),
				netip.MustParseAddr("100.64.0.20"), netip.MustParseAddr("fd7a:5a5e::20"),
				nil, slog.New(slog.DiscardHandler),
				meshConfig{
					allowLoopback: true,
					port:          0,
					localAddrs:    func() []netip.Addr { return nil },
				},
			)

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				mgr.run(ctx)
			}()

			waitUntil(t, "fallback port reported", func() bool {
				return hub.reportedPort(dev.deviceID) != 0
			})

			chosen := hub.reportedPort(dev.deviceID)
			if chosen == meshDefaultUDPPort {
				t.Fatalf("chosen port = %d, expected fallback away from occupied default %d", chosen, meshDefaultUDPPort)
			}
			if chosen == math.MaxUint16 {
				t.Fatalf("chosen port = %d leaves no room for TLS port+1", chosen)
			}
			if got := mgr.listenPort(); got != chosen {
				t.Fatalf("listenPort() = %d, reported %d", got, chosen)
			}

			conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(chosen)+1)), 2*time.Second)
			if err != nil {
				t.Fatalf("dial fallback TCP port %d: %v", chosen+1, err)
			}
			_ = conn.Close()

			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("meshManager.run did not return after cancel")
			}
		})
	}
}

func TestMeshPortChoiceReservedTCPBlock(t *testing.T) {
	newMgr := func(t *testing.T, listenTCP func(context.Context, uint16) (net.Listener, error)) *meshManager {
		t.Helper()
		tp := newMeshTestPKI(t)
		hub := newFakeMeshHub(60)
		dev := tp.newDevice(t, "acme", "dev-port")
		inner := newFakeBatchTUN(16)
		fw, err := firewall.New(firewall.Config{Inner: inner, DeviceID: dev.deviceID, GCInterval: -1})
		if err != nil {
			t.Fatalf("firewall.New: %v", err)
		}
		mt := newMeshTUN(fw, 1280)
		t.Cleanup(func() {
			_ = mt.Close()
			_ = fw.Close()
		})
		return newMeshManager(
			dev.en, fw, mt, hub.client(dev.deviceID),
			netip.MustParseAddr("100.64.0.20"), netip.MustParseAddr("fd7a:5a5e::20"),
			nil, slog.New(slog.DiscardHandler),
			meshConfig{
				allowLoopback: true,
				port:          0,
				localAddrs:    func() []netip.Addr { return nil },
				listenTCP:     listenTCP,
			},
		)
	}

	t.Run("falls back to random port range", func(t *testing.T) {
		errReserved := errors.New("tcp port in reserved block")
		var refused int
		mgr := newMgr(t, func(_ context.Context, port uint16) (net.Listener, error) {
			if port == meshDefaultUDPPort+1 || port >= 32768 {
				refused++
				return nil, errReserved
			}
			return net.Listen("tcp", fmt.Sprintf(":%d", port))
		})

		key, err := newWGKey()
		if err != nil {
			t.Fatalf("newWGKey: %v", err)
		}
		dev, ln, port, err := mgr.bindPorts(context.Background(), key)
		if err != nil {
			t.Fatalf("bindPorts: %v", err)
		}
		defer dev.Close()
		defer ln.Close()

		if port < meshRandomPortMin || port >= meshRandomPortMin+meshRandomPortCount {
			t.Fatalf("port = %d, want in [%d, %d)", port, meshRandomPortMin, meshRandomPortMin+meshRandomPortCount)
		}
		tcpAddr, ok := ln.Addr().(*net.TCPAddr)
		if !ok {
			t.Fatalf("listener addr = %T, want *net.TCPAddr", ln.Addr())
		}
		if tcpAddr.Port != int(port)+1 {
			t.Fatalf("listener TCP port = %d, want %d", tcpAddr.Port, int(port)+1)
		}
		// The default port and at least one port chosen by the system came first.
		if refused < 2 {
			t.Fatalf("refused = %d, want the default and the OS-assigned ports tried first", refused)
		}
	})

	t.Run("every port refused returns error", func(t *testing.T) {
		errRefused := errors.New("all tcp ports refused")
		mgr := newMgr(t, func(_ context.Context, _ uint16) (net.Listener, error) {
			return nil, errRefused
		})

		key, err := newWGKey()
		if err != nil {
			t.Fatalf("newWGKey: %v", err)
		}
		dev, ln, port, err := mgr.bindPorts(context.Background(), key)
		if err == nil {
			_ = ln.Close()
			dev.Close()
			t.Fatalf("bindPorts succeeded on port %d, want error", port)
		}
		if !errors.Is(err, errRefused) {
			t.Fatalf("bindPorts err = %v, want errors.Is(_, %v)", err, errRefused)
		}
	})
}

func TestMeshPSKRotation(t *testing.T) {
	tp := newMeshTestPKI(t)
	hub := newFakeMeshHub(1)
	portA := allocTestPortPair(t)
	portB := allocTestPortPair(t, portA)

	cfg := meshConfig{
		allowLoopback: true,
		retry:         200 * time.Millisecond,
		handshake:     3 * time.Second,
		rotate:        800 * time.Millisecond,
	}
	grant := []policy.MeshGrant{{RuleID: "all", FromAll: true}}
	nodeA := newMeshTestNode(t, tp, hub, "acme", "dev-a", "user-a",
		netip.MustParseAddr("100.64.0.7"), netip.MustParseAddr("fd7a:5a5e::7"), portA, grant, cfg)
	nodeB := newMeshTestNode(t, tp, hub, "acme", "dev-b", "user-b",
		netip.MustParseAddr("100.64.0.9"), netip.MustParseAddr("fd7a:5a5e::9"), portB, grant, cfg)

	waitUntil(t, "initial link up", func() bool {
		return nodeA.mgr.linkUp(nodeB.ip4) && nodeB.mgr.linkUp(nodeA.ip4)
	})

	peers0 := readMeshWGPeers(t, nodeA.mgr)
	if len(peers0) != 1 {
		clearMeshWGPeerInfos(peers0)
		t.Fatalf("expected 1 WG peer on nodeA, got %d", len(peers0))
	}
	psk0 := peers0[0].psk
	clearMeshWGPeerInfos(peers0)
	defer clear(psk0[:])

	waitUntil(t, "PSK rotated on both peers", func() bool {
		pA := readMeshWGPeers(t, nodeA.mgr)
		defer clearMeshWGPeerInfos(pA)
		pB := readMeshWGPeers(t, nodeB.mgr)
		defer clearMeshWGPeerInfos(pB)
		return len(pA) == 1 && len(pB) == 1 && pA[0].psk != psk0 && pA[0].psk == pB[0].psk
	})

	// Traffic continues flowing across the rotated link.
	syn := tunmuxTCP4(nodeA.ip4, 45000, nodeB.ip4, 22, packet.FlagSYN, nil)
	nodeA.inner.in <- syn
	got := nodeB.waitInnerPacket(t, 5*time.Second)
	if !bytes.Equal(got, syn) {
		t.Fatal("packet mismatch after PSK rotation")
	}
}

func TestEngineMeshWiring(t *testing.T) {
	t.Run("cpMeshDiscovery calls Control Plane endpoints", func(t *testing.T) {
		fc := newFakeCloud(t)
		var gotCand atomic.Pointer[api.MeshCandidatesRequest]
		mux := http.NewServeMux()
		mux.HandleFunc("POST /v1/mesh/candidates", fc.requireCert(func(w http.ResponseWriter, r *http.Request) {
			var req api.MeshCandidatesRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			gotCand.Store(&req)
			w.WriteHeader(http.StatusNoContent)
		}))
		mux.HandleFunc("GET /v1/mesh/peers", fc.requireCert(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(api.MeshPeersResponse{
				Peers:            []api.MeshPeer{{DeviceID: "dev-2", UserID: "u2", TunnelIPv4: "100.64.0.9"}},
				PollAfterSeconds: 45,
			})
		}))
		srv := startTLS(t, fc.pki, mux, true, pki.ControlPlaneURI())

		e, _ := newTestEngine(t, fc)
		if err := e.Enroll(fc.cp.URL, "pk-good", "pixel"); err != nil {
			t.Fatal(err)
		}
		id := e.en.Load()
		enCopy := &enrollment{resp: id.resp, ca: id.ca, root: id.root}
		enCopy.resp.ControlURL = srv.URL
		enCopy.cert.Store(id.cert.Load())

		disc := cpMeshDiscovery{id: &identity{enrollment: enCopy, cp: id.cp, tr: id.tr}}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		wantReq := api.MeshCandidatesRequest{
			WGPublicKey: base64.StdEncoding.EncodeToString(edgeWGPub(t)),
			MeshPort:    51821,
			Candidates:  []api.MeshCandidate{{Addr: "192.168.1.5:51821", Kind: api.MeshCandidateLAN}},
		}
		if err := disc.report(ctx, wantReq); err != nil {
			t.Fatalf("report: %v", err)
		}
		if got := gotCand.Load(); got == nil || got.MeshPort != 51821 || len(got.Candidates) != 1 {
			t.Fatalf("reported = %+v, want port 51821 with 1 candidate", got)
		}
		resp, err := disc.peers(ctx)
		if err != nil {
			t.Fatalf("peers: %v", err)
		}
		if resp.PollAfterSeconds != 45 || len(resp.Peers) != 1 || resp.Peers[0].DeviceID != "dev-2" {
			t.Fatalf("peers response = %+v", resp)
		}
	})

	t.Run("Engine starts, stops, restarts meshManager with snapshot and closes on Stop", func(t *testing.T) {
		fc := newFakeCloud(t)
		e, _ := newTestEngine(t, fc)
		if err := e.Enroll(fc.cp.URL, "pk-good", "pixel"); err != nil {
			t.Fatal(err)
		}
		ct := tuntest.NewChannelTUN()
		if err := e.StartDevice(ct.TUN(), "wifi"); err != nil {
			t.Fatalf("StartDevice: %v", err)
		}
		defer e.Stop()

		rs := e.running.Load()
		if rs == nil || rs.meshTUN == nil || rs.meshRouter == nil {
			t.Fatal("runState missing meshTUN or meshRouter")
		}
		if rs.meshRouter.cur.Load() != nil {
			t.Fatal("meshManager started while MeshDirectLinks is false")
		}
		if strings.Contains(e.Status(), "meshDirectPeers") {
			t.Fatalf("Status() should omit meshDirectPeers when 0: %s", e.Status())
		}

		// Enable MeshDirectLinks: meshLoop starts a meshManager promptly via installEnvelope.
		fc.publish(func(s *policy.Snapshot) { s.MeshDirectLinks = true })
		waitUntil(t, "meshManager started on snapshot enable", func() bool {
			m := rs.meshRouter.cur.Load()
			return m != nil && m.listenPort() != 0
		})
		firstMgr := rs.meshRouter.cur.Load()
		firstPort := firstMgr.listenPort()

		// Disable MeshDirectLinks: meshManager stops and releases its ports.
		fc.publish(func(s *policy.Snapshot) { s.MeshDirectLinks = false })
		waitUntil(t, "meshManager stopped on snapshot disable", func() bool {
			return rs.meshRouter.cur.Load() == nil && firstMgr.listenPort() == 0
		})
		tcpCheck, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(int(firstPort)+1)))
		if err != nil {
			t.Fatalf("TCP port %d still bound after MeshDirectLinks disabled: %v", firstPort+1, err)
		}
		_ = tcpCheck.Close()

		// Re-enable MeshDirectLinks on the same running Engine: meshTUN is reusable.
		fc.publish(func(s *policy.Snapshot) { s.MeshDirectLinks = true })
		waitUntil(t, "meshManager restarted on snapshot re-enable", func() bool {
			m := rs.meshRouter.cur.Load()
			return m != nil && m.listenPort() != 0
		})
		secondPort := rs.meshRouter.cur.Load().listenPort()

		// Stop closes the mesh manager, its ports, and meshTUN.
		e.Stop()
		tcpCheck2, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(int(secondPort)+1)))
		if err != nil {
			t.Fatalf("TCP port %d still bound after Engine.Stop: %v", secondPort+1, err)
		}
		_ = tcpCheck2.Close()

		bufs, sizes := tunmuxAllocBufs(1, 16, 1500)
		if _, err := rs.meshTUN.Read(bufs, sizes, 16); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("meshTUN.Read after Stop = %v, want os.ErrClosed", err)
		}
	})
}

type meshBypassEvent struct {
	addr netip.Addr
	add  bool
}

type fakeMeshBypass struct {
	mu     sync.Mutex
	events []meshBypassEvent
	active map[netip.Addr]int
	addErr error
}

func (f *fakeMeshBypass) hook(addr netip.Addr, add bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, meshBypassEvent{addr: addr, add: add})
	if add {
		if f.addErr != nil {
			return f.addErr
		}
		if f.active == nil {
			f.active = make(map[netip.Addr]int)
		}
		f.active[addr]++
		return nil
	}
	f.active[addr]--
	if f.active[addr] <= 0 {
		delete(f.active, addr)
	}
	return nil
}

func (f *fakeMeshBypass) snapshot() ([]meshBypassEvent, map[netip.Addr]int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ev := append([]meshBypassEvent(nil), f.events...)
	act := make(map[netip.Addr]int, len(f.active))
	for k, v := range f.active {
		act[k] = v
	}
	return ev, act
}

func (f *fakeMeshBypass) countActive(addr netip.Addr) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active[addr]
}

func TestMeshBypassHook(t *testing.T) {
	// The hook serves public candidates, which Windows does not try (meshPublicCandidates);
	// exercise the logic on every OS.
	old := meshPublicCandidates
	meshPublicCandidates = true
	t.Cleanup(func() { meshPublicCandidates = old })
	loopback := netip.MustParseAddr("127.0.0.1")

	t.Run("candidate dialing", func(t *testing.T) {
		tests := []struct {
			name            string
			kind            string
			addErr          error
			wantDial        bool
			wantActiveAtAcc int
			wantEvents      []meshBypassEvent
		}{
			{
				name:            "public candidate adds before dial and removes after failure",
				kind:            api.MeshCandidatePublic,
				wantDial:        true,
				wantActiveAtAcc: 1,
				wantEvents: []meshBypassEvent{
					{addr: loopback, add: true},
					{addr: loopback, add: false},
				},
			},
			{
				name:       "public candidate skipped when add fails",
				kind:       api.MeshCandidatePublic,
				addErr:     errors.New("no physical gateway"),
				wantDial:   false,
				wantEvents: []meshBypassEvent{{addr: loopback, add: true}},
			},
			{
				name:            "LAN candidate never calls hook",
				kind:            api.MeshCandidateLAN,
				wantDial:        true,
				wantActiveAtAcc: 0,
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				tp := newMeshTestPKI(t)
				hub := newFakeMeshHub(60)
				portA := allocTestPortPair(t)
				peerPort := allocTestPortPair(t, portA)

				rec := &fakeMeshBypass{addErr: tc.addErr}

				tcpLn, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", peerPort+1))
				if err != nil {
					t.Fatalf("listen tcp4: %v", err)
				}
				var dialed atomic.Bool
				activeAtAccept := make(chan int, 1)
				var srvWG sync.WaitGroup
				srvWG.Add(1)
				go func() {
					defer srvWG.Done()
					conn, aerr := tcpLn.Accept()
					if aerr != nil {
						return
					}
					dialed.Store(true)
					// Read active state before closing conn so meshInitiate is still waiting.
					activeAtAccept <- rec.countActive(loopback)
					_ = conn.Close()
				}()
				defer func() {
					_ = tcpLn.Close()
					srvWG.Wait()
				}()

				devB := tp.newDevice(t, "acme", "dev-b")
				hub.register(fakeMeshPeerSpec{
					deviceID:      devB.deviceID,
					userID:        "user-b",
					tunnel4:       netip.MustParseAddr("100.64.0.9"),
					tunnel6:       netip.MustParseAddr("fd7a:5a5e::9"),
					certSerial:    devB.serial(),
					overrideWGPub: base64.StdEncoding.EncodeToString(devB.wgPub[:]),
					overrideCands: []api.MeshCandidate{{
						Addr: netip.AddrPortFrom(loopback, peerPort).String(),
						Kind: tc.kind,
					}},
				})

				cfg := meshConfig{
					allowLoopback: true,
					retry:         30 * time.Second,
					handshake:     300 * time.Millisecond,
					rotate:        30 * time.Minute,
					bypass:        rec.hook,
				}
				nodeA := newMeshTestNode(t, tp, hub, "acme", "dev-a", "user-a",
					netip.MustParseAddr("100.64.0.7"), netip.MustParseAddr("fd7a:5a5e::7"), portA, nil, cfg)

				if tc.wantDial {
					select {
					case gotActive := <-activeAtAccept:
						if gotActive != tc.wantActiveAtAcc {
							t.Fatalf("active bypass count during dial = %d, want %d", gotActive, tc.wantActiveAtAcc)
						}
					case <-time.After(5 * time.Second):
						t.Fatal("timeout waiting for TCP dial to candidate")
					}
					waitUntil(t, "hook events settled", func() bool {
						ev, act := rec.snapshot()
						return len(ev) == len(tc.wantEvents) && len(act) == 0
					})
				} else {
					waitUntil(t, "add hook attempted", func() bool {
						ev, _ := rec.snapshot()
						return len(ev) >= len(tc.wantEvents)
					})
					time.Sleep(150 * time.Millisecond)
					if dialed.Load() {
						t.Fatal("candidate was dialed despite bypass add failure")
					}
				}

				nodeA.stop()

				gotEvents, gotActive := rec.snapshot()
				if !slices.Equal(gotEvents, tc.wantEvents) {
					t.Errorf("hook events = %+v, want %+v", gotEvents, tc.wantEvents)
				}
				if len(gotActive) != 0 {
					t.Errorf("active bypass routes remaining: %v", gotActive)
				}
			})
		}
	})

	t.Run("established public link teardown and manager exit", func(t *testing.T) {
		tests := []struct {
			name             string
			removePeerBefore bool
		}{
			{name: "manager exit removes everything it added", removePeerBefore: false},
			{name: "peer teardown removes route once and exit does not double-remove", removePeerBefore: true},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				tp := newMeshTestPKI(t)
				hub := newFakeMeshHub(1)
				portA := allocTestPortPair(t)
				portB := allocTestPortPair(t, portA)

				grant := []policy.MeshGrant{{RuleID: "all", FromAll: true}}
				baseCfg := meshConfig{
					allowLoopback: true,
					retry:         200 * time.Millisecond,
					handshake:     3 * time.Second,
					rotate:        30 * time.Minute,
				}
				nodeB := newMeshTestNode(t, tp, hub, "acme", "dev-b", "user-b",
					netip.MustParseAddr("100.64.0.9"), netip.MustParseAddr("fd7a:5a5e::9"), portB, grant, baseCfg)

				// Expose nodeB's endpoint as a public candidate so nodeA uses the bypass hook.
				hub.mu.Lock()
				hub.specs["dev-b"].overrideCands = []api.MeshCandidate{{
					Addr: netip.AddrPortFrom(loopback, portB).String(),
					Kind: api.MeshCandidatePublic,
				}}
				hub.mu.Unlock()

				rec := &fakeMeshBypass{}
				cfgA := baseCfg
				cfgA.bypass = rec.hook
				nodeA := newMeshTestNode(t, tp, hub, "acme", "dev-a", "user-a",
					netip.MustParseAddr("100.64.0.7"), netip.MustParseAddr("fd7a:5a5e::7"), portA, grant, cfgA)

				waitUntil(t, "public direct link up", func() bool {
					return nodeA.mgr.linkUp(nodeB.ip4) && nodeB.mgr.linkUp(nodeA.ip4)
				})

				evWhileUp, actWhileUp := rec.snapshot()
				if len(evWhileUp) == 0 || evWhileUp[len(evWhileUp)-1] != (meshBypassEvent{addr: loopback, add: true}) || actWhileUp[loopback] != 1 {
					t.Fatalf("while link up: events=%+v active=%v, want trailing add and active=1", evWhileUp, actWhileUp)
				}
				addsWhileUp := 0
				removesWhileUp := 0
				for _, ev := range evWhileUp {
					if ev.addr != loopback {
						t.Fatalf("unexpected bypass address %s, want %s", ev.addr, loopback)
					}
					if ev.add {
						addsWhileUp++
					} else {
						removesWhileUp++
					}
				}
				if addsWhileUp != removesWhileUp+1 {
					t.Fatalf("while link up: adds=%d removes=%d, want adds=removes+1 (events=%+v)", addsWhileUp, removesWhileUp, evWhileUp)
				}

				wantDone := append(append([]meshBypassEvent(nil), evWhileUp...), meshBypassEvent{addr: loopback, add: false})

				if tc.removePeerBefore {
					hub.setHidden("dev-b", true)
					waitUntil(t, "public link torn down and bypass removed", func() bool {
						return !nodeA.mgr.linkUp(nodeB.ip4) && rec.countActive(loopback) == 0
					})
					evAfterTeardown, actAfterTeardown := rec.snapshot()
					if !slices.Equal(evAfterTeardown, wantDone) || len(actAfterTeardown) != 0 {
						t.Fatalf("after peer teardown: events=%+v active=%v, want %+v empty", evAfterTeardown, actAfterTeardown, wantDone)
					}
				}

				nodeA.stop()

				gotEvents, gotActive := rec.snapshot()
				if !slices.Equal(gotEvents, wantDone) {
					t.Errorf("events after exit = %+v, want %+v", gotEvents, wantDone)
				}
				if len(gotActive) != 0 {
					t.Errorf("active bypass routes after exit: %v", gotActive)
				}
			})
		}
	})

	t.Run("Engine.SetMeshBypassHook wires and clears hook on manager", func(t *testing.T) {
		fc := newFakeCloud(t)
		e, _ := newTestEngine(t, fc)
		if err := e.Enroll(fc.cp.URL, "pk-good", "pixel"); err != nil {
			t.Fatal(err)
		}
		id := e.en.Load()
		rec := &fakeMeshBypass{}
		e.SetMeshBypassHook(rec.hook)

		mgr := newMeshManager(
			id.enrollment, nil, nil, cpMeshDiscovery{id: id},
			netip.MustParseAddr("100.64.0.7"), netip.MustParseAddr("fd7a:5a5e::7"),
			nil, slog.New(slog.DiscardHandler), meshConfig{allowLoopback: true},
		)
		target := netip.MustParseAddr("198.51.100.10")
		ok, err := mgr.acquireBypass(target)
		if err != nil || !ok {
			t.Fatalf("acquireBypass = (%v, %v), want (true, nil)", ok, err)
		}
		mgr.releaseBypass(target)

		e.SetMeshBypassHook(nil)
		ok, err = mgr.acquireBypass(target)
		if err != nil || ok {
			t.Fatalf("acquireBypass after nil clear = (%v, %v), want (false, nil)", ok, err)
		}

		gotEvents, gotActive := rec.snapshot()
		want := []meshBypassEvent{
			{addr: target, add: true},
			{addr: target, add: false},
		}
		if !slices.Equal(gotEvents, want) || len(gotActive) != 0 {
			t.Fatalf("events=%+v active=%v, want %+v empty", gotEvents, gotActive, want)
		}
	})
}

func TestEngineSetLocalAddrs(t *testing.T) {
	e, err := NewEngine(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	if err := e.SetLocalAddrs(`["192.168.1.10","2001:db8::5","::ffff:10.0.0.5"]`); err != nil {
		t.Fatalf("SetLocalAddrs valid: %v", err)
	}
	wantValid := []netip.Addr{
		netip.MustParseAddr("192.168.1.10"),
		netip.MustParseAddr("2001:db8::5"),
		netip.MustParseAddr("10.0.0.5"),
	}
	if got := e.getLocalAddrs(); !slices.Equal(got, wantValid) {
		t.Fatalf("getLocalAddrs = %v, want %v", got, wantValid)
	}

	// Invalid JSON returns an error and preserves the previously stored addresses.
	for _, bad := range []string{"", "not-json", `{"ip":"10.0.0.1"}`, `[123]`} {
		if err := e.SetLocalAddrs(bad); err == nil {
			t.Fatalf("SetLocalAddrs(%q) succeeded, want error", bad)
		}
	}
	if got := e.getLocalAddrs(); !slices.Equal(got, wantValid) {
		t.Fatalf("getLocalAddrs mutated after invalid JSON: %v, want %v", got, wantValid)
	}

	// Invalid entries inside a valid JSON array are ignored.
	if err := e.SetLocalAddrs(`["not-an-ip","192.168.2.20","","10.0.0.1/24","2001:db8::20","999.999.999.999"]`); err != nil {
		t.Fatalf("SetLocalAddrs mixed: %v", err)
	}
	wantMixed := []netip.Addr{
		netip.MustParseAddr("192.168.2.20"),
		netip.MustParseAddr("2001:db8::20"),
	}
	if got := e.getLocalAddrs(); !slices.Equal(got, wantMixed) {
		t.Fatalf("getLocalAddrs mixed = %v, want %v", got, wantMixed)
	}

	// At most 32 valid addresses are kept; invalid entries do not count toward the cap.
	manyRaw := make([]string, 0, maxLocalAddrs+11)
	manyRaw = append(manyRaw, "bad-1", "bad-2", "bad-3")
	wantCap := make([]netip.Addr, 0, maxLocalAddrs)
	for i := 1; i <= maxLocalAddrs+8; i++ {
		addr := netip.AddrFrom4([4]byte{192, 168, 50, byte(i)})
		manyRaw = append(manyRaw, addr.String())
		if len(wantCap) < maxLocalAddrs {
			wantCap = append(wantCap, addr)
		}
	}
	manyJSON, err := json.Marshal(manyRaw)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if err := e.SetLocalAddrs(string(manyJSON)); err != nil {
		t.Fatalf("SetLocalAddrs cap: %v", err)
	}
	if got := e.getLocalAddrs(); !slices.Equal(got, wantCap) {
		t.Fatalf("getLocalAddrs capped len=%d (%v), want len=%d", len(got), got, len(wantCap))
	}

	// Empty array clears the stored addresses.
	if err := e.SetLocalAddrs(`[]`); err != nil {
		t.Fatalf("SetLocalAddrs empty: %v", err)
	}
	if got := e.getLocalAddrs(); len(got) != 0 || e.localAddrs.Load() != nil {
		t.Fatalf("getLocalAddrs after empty = %v (ptr=%v), want nil", got, e.localAddrs.Load())
	}

	// An array of only invalid entries also clears previously stored addresses.
	if err := e.SetLocalAddrs(`["192.168.1.10"]`); err != nil {
		t.Fatalf("SetLocalAddrs single: %v", err)
	}
	if err := e.SetLocalAddrs(`["bad","also-bad"]`); err != nil {
		t.Fatalf("SetLocalAddrs all invalid: %v", err)
	}
	if got := e.getLocalAddrs(); len(got) != 0 || e.localAddrs.Load() != nil {
		t.Fatalf("getLocalAddrs after all invalid = %v (ptr=%v), want nil", got, e.localAddrs.Load())
	}
}

func TestEngineSetLocalAddrsReportsCandidates(t *testing.T) {
	fc := newFakeCloud(t)

	var (
		repMu   sync.Mutex
		reports []api.MeshCandidatesRequest
	)
	latestReport := func() (api.MeshCandidatesRequest, int) {
		repMu.Lock()
		defer repMu.Unlock()
		if len(reports) == 0 {
			return api.MeshCandidatesRequest{}, 0
		}
		return reports[len(reports)-1], len(reports)
	}

	mux := fc.cp.Config.Handler.(*http.ServeMux)
	mux.HandleFunc("POST /v1/mesh/candidates", fc.requireCert(func(w http.ResponseWriter, r *http.Request) {
		var req api.MeshCandidatesRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		repMu.Lock()
		reports = append(reports, req)
		repMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("GET /v1/mesh/peers", fc.requireCert(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(api.MeshPeersResponse{PollAfterSeconds: 60})
	}))

	e, _ := newTestEngine(t, fc)
	if err := e.Enroll(fc.cp.URL, "pk-good", "pixel"); err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	// Set addresses before starting; disallowed ones must still be filtered by meshLocalCandidates.
	if err := e.SetLocalAddrs(`["192.168.10.20","127.0.0.1","fe80::1","224.0.0.251","100.64.0.7","fd7a:5a5e::7","100.127.0.5","2001:db8::20","fd00:1::20"]`); err != nil {
		t.Fatalf("SetLocalAddrs initial: %v", err)
	}

	ct := tuntest.NewChannelTUN()
	if err := e.StartDevice(ct.TUN(), "wifi"); err != nil {
		t.Fatalf("StartDevice: %v", err)
	}
	defer e.Stop()

	fc.publish(func(s *policy.Snapshot) { s.MeshDirectLinks = true })

	waitUntil(t, "initial candidates reported from SetLocalAddrs", func() bool {
		_, n := latestReport()
		return n >= 1
	})
	first, count1 := latestReport()
	wantFirst := []api.MeshCandidate{
		{Addr: netip.AddrPortFrom(netip.MustParseAddr("192.168.10.20"), first.MeshPort).String(), Kind: api.MeshCandidateLAN},
		{Addr: netip.AddrPortFrom(netip.MustParseAddr("fd00:1::20"), first.MeshPort).String(), Kind: api.MeshCandidateLAN},
	}
	if !slices.Equal(first.Candidates, wantFirst) {
		t.Fatalf("initial candidates = %+v, want %+v", first.Candidates, wantFirst)
	}

	// Changing local addresses wakes the running manager promptly without waiting 2 minutes.
	if err := e.SetLocalAddrs(`["10.20.30.40","fd00:1::40"]`); err != nil {
		t.Fatalf("SetLocalAddrs update: %v", err)
	}
	wantSecond := []api.MeshCandidate{
		{Addr: netip.AddrPortFrom(netip.MustParseAddr("10.20.30.40"), first.MeshPort).String(), Kind: api.MeshCandidateLAN},
		{Addr: netip.AddrPortFrom(netip.MustParseAddr("fd00:1::40"), first.MeshPort).String(), Kind: api.MeshCandidateLAN},
	}
	waitUntil(t, "updated candidates reported promptly after SetLocalAddrs", func() bool {
		req, n := latestReport()
		return n > count1 && slices.Equal(req.Candidates, wantSecond)
	})
	_, count2 := latestReport()

	// Clearing local addresses wakes the manager and falls back to net.InterfaceAddrs.
	if err := e.SetLocalAddrs(`[]`); err != nil {
		t.Fatalf("SetLocalAddrs clear: %v", err)
	}
	waitUntil(t, "fallback candidates reported after clearing SetLocalAddrs", func() bool {
		_, n := latestReport()
		return n > count2
	})
	cleared, _ := latestReport()
	sortCands := func(in []api.MeshCandidate) []api.MeshCandidate {
		cp := append([]api.MeshCandidate(nil), in...)
		slices.SortFunc(cp, func(a, b api.MeshCandidate) int {
			if c := cmp.Compare(a.Addr, b.Addr); c != 0 {
				return c
			}
			return cmp.Compare(a.Kind, b.Kind)
		})
		return cp
	}
	wantFallback := meshLocalCandidates(defaultMeshLocalAddrs(), cleared.MeshPort)
	if !slices.Equal(sortCands(cleared.Candidates), sortCands(wantFallback)) {
		t.Fatalf("cleared candidates = %+v, want fallback %+v", cleared.Candidates, wantFallback)
	}
}
