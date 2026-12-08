package edge

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/pqsession"
)

func issueEdgeCert(t *testing.T, auth *pki.Authority, edgeID string) tls.Certificate {
	t.Helper()
	dnsNames, ips := pki.DevServerSANs(pki.KindEdge)
	certPEM, keyPEM, err := auth.Root.IssueServerCert(pki.ServerCertOptions{
		Kind:     pki.KindEdge,
		ID:       edgeID,
		DNSNames: dnsNames,
		IPs:      ips,
	})
	if err != nil {
		t.Fatal(err)
	}
	chainPEM := append(certPEM, auth.Root.CertPEM()...)
	c, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newWGKeyPair(t *testing.T) (priv []byte, pub [32]byte, pubB64 string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	priv = k.Bytes()
	copy(pub[:], k.PublicKey().Bytes())
	return priv, pub, base64.StdEncoding.EncodeToString(pub[:])
}

func newEdgeWithID(t *testing.T, fx *fixture, edgeID string, mod func(*Config)) (*Edge, *fakeWG) {
	t.Helper()
	cert := issueEdgeCert(t, fx.auth, edgeID)
	priv, _, _ := newWGKeyPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cfg := Config{
		Root:           fx.auth.Root.Cert,
		Cert:           cert,
		WGPrivateKey:   priv,
		BackboneListen: ":51821",
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if mod != nil {
		mod(&cfg)
	}
	e, err := newEdge(ctx, cfg, fx.cp)
	if err != nil {
		t.Fatal(err)
	}
	wg := &fakeWG{}
	e.wg = &fakeWG{}
	if e.bb != nil {
		e.bb.setWG(wg)
	}
	return e, wg
}

func addBackboneDevice(t *testing.T, fx *fixture, tenant, user, id string, offset uint32, routes []string, grants []policy.MeshGrant) {
	t.Helper()
	snap := &policy.Snapshot{
		SchemaVersion: 1,
		Version:       1,
		TenantID:      tenant,
		UserID:        user,
		DeviceID:      id,
		IssuedAt:      time.Now(),
		ExpiresAt:     time.Now().Add(time.Hour),
		Firewall:      fx.tenantPolicy(),
		DNS:           policy.DNSPolicy{BlockResponse: "nxdomain"},
		MeshInbound:   grants,
	}
	env, err := policy.Sign(snap, fx.kid, fx.sk)
	if err != nil {
		t.Fatal(err)
	}
	fx.cp.mu.Lock()
	defer fx.cp.mu.Unlock()
	fx.cp.peers.Devices = append(fx.cp.peers.Devices, api.EdgeDevice{
		DeviceID:     id,
		TenantID:     tenant,
		Snapshot:     *env,
		Routes:       routes,
		TunnelOffset: offset,
	})
}

func startBBReader(f *bbFilter) reader {
	ch := make(reader, 16)
	go func() {
		for {
			bufs := [][]byte{make([]byte, 2000)}
			sizes := []int{0}
			n, err := f.Read(bufs, sizes, 0)
			if err != nil {
				close(ch)
				return
			}
			if n > 0 {
				ch <- bufs[0][:sizes[0]]
			}
		}
	}()
	return ch
}

func ipv4Frag(src, dst string, proto uint8, fragOffBytes int, l4 []byte) []byte {
	b := ipv4(src, dst, proto, l4)
	binary.BigEndian.PutUint16(b[6:8], uint16(fragOffBytes/8))
	return b
}

func TestBackboneUAPIAndNeverWithoutPSK(t *testing.T) {
	fx := newFixture(t)
	e, bbWG := newEdgeWithID(t, fx, "edge-1", nil)
	e.ipv6 = true

	_, peerPub, peerPubB64 := newWGKeyPair(t)
	addBackboneDevice(t, fx, "acme", "u1", "d-rem", 10, []string{"10.30.0.0/24", "fd00:30::/64"}, nil)
	fx.cp.mu.Lock()
	fx.cp.peers.Backbone = []api.BackbonePeer{{EdgeID: "edge-2", Endpoint: "198.51.100.2:51821", WGPublicKey: peerPubB64}}
	fx.cp.peers.Locations = map[string]string{"d-rem": "edge-2"}
	fx.cp.mu.Unlock()

	// Syncing peers without a PSK must never configure the WireGuard peer.
	if err := e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	bbWG.mu.Lock()
	nOps := len(bbWG.ops)
	bbWG.mu.Unlock()
	if nOps != 0 {
		t.Fatalf("peer configured without PSK: got %d UAPI ops", nOps)
	}

	// Installing a PSK configures public_key, preshared_key, endpoint, keepalive, replace_allowed_ips and prefixes.
	var psk [32]byte
	for i := range psk {
		psk[i] = byte(i + 1)
	}
	devs := e.deviceSnapshots()
	e.bb.mu.Lock()
	peer := e.bb.peers["edge-2"]
	allowed := e.bb.allowedIPsLocked(peer, devs)
	err := e.bb.configurePeerLocked(peer, &psk, "198.51.100.2:51821", allowed, strings.Repeat("a", 32), 1)
	e.bb.mu.Unlock()
	pskHex := hex.EncodeToString(psk[:])
	clear(psk[:])
	if err != nil {
		t.Fatal(err)
	}

	bbWG.mu.Lock()
	op := bbWG.ops[len(bbWG.ops)-1]
	bbWG.mu.Unlock()
	ip4, ip6 := addrAt(10)
	for _, want := range []string{
		"public_key=" + hex.EncodeToString(peerPub[:]) + "\n",
		"preshared_key=" + pskHex + "\n",
		"endpoint=198.51.100.2:51821\n",
		"persistent_keepalive_interval=25\n",
		"replace_allowed_ips=true\n",
		"allowed_ip=10.30.0.0/24\n",
		"allowed_ip=" + ip4.String() + "/32\n",
		"allowed_ip=fd00:30::/64\n",
		"allowed_ip=" + ip6.String() + "/128\n",
	} {
		if !strings.Contains(op, want) {
			t.Errorf("UAPI missing %q:\n%s", want, op)
		}
	}

	// Unchanged peer sync must not reconfigure the peer.
	if err := e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	bbWG.mu.Lock()
	afterUnchanged := len(bbWG.ops)
	bbWG.mu.Unlock()
	if afterUnchanged != 1 {
		t.Fatalf("unchanged sync emitted %d ops, want 1", afterUnchanged)
	}

	// Adding a second located device updates allowed IPs once.
	addBackboneDevice(t, fx, "acme", "u1", "d-rem2", 11, nil, nil)
	fx.cp.mu.Lock()
	fx.cp.peers.Locations["d-rem2"] = "edge-2"
	fx.cp.mu.Unlock()
	if err := e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	bbWG.mu.Lock()
	afterAdd := len(bbWG.ops)
	updOp := bbWG.ops[afterAdd-1]
	bbWG.mu.Unlock()
	if afterAdd != 2 {
		t.Fatalf("expected 1 allowed_ip update op, total ops = %d", afterAdd)
	}
	ip4b, _ := addrAt(11)
	if !strings.Contains(updOp, "replace_allowed_ips=true\n") || !strings.Contains(updOp, "allowed_ip="+ip4b.String()+"/32\n") {
		t.Errorf("unexpected update UAPI:\n%s", updOp)
	}

	// Peer leaving the feed is removed from WireGuard.
	fx.cp.mu.Lock()
	fx.cp.peers.Backbone = nil
	fx.cp.mu.Unlock()
	if err := e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	bbWG.mu.Lock()
	rmOp := bbWG.ops[len(bbWG.ops)-1]
	bbWG.mu.Unlock()
	if !strings.Contains(rmOp, "public_key="+hex.EncodeToString(peerPub[:])+"\nremove=true\n") {
		t.Errorf("expected peer removal UAPI, got:\n%s", rmOp)
	}
}

func TestBackboneAllowedIPsAndKernelRouteSplit(t *testing.T) {
	fx := newFixture(t)
	e, _ := newEdgeWithID(t, fx, "edge-1", nil)
	e.ipv6 = true

	var cmds []string
	e.kroutes.tunName = "wg0"
	e.kroutes.setBackboneTUN("osbb0")
	e.kroutes.ipv6 = true
	e.kroutes.runner = func(_ context.Context, args ...string) error {
		cmds = append(cmds, strings.Join(args, " "))
		return nil
	}

	_, _, peer2Pub := newWGKeyPair(t)
	addBackboneDevice(t, fx, "acme", "u1", "d-local", 2, []string{"10.10.0.0/24"}, nil)
	addBackboneDevice(t, fx, "acme", "u1", "d-unloc", 3, []string{"10.20.0.0/24"}, nil)
	addBackboneDevice(t, fx, "acme", "u1", "d-peer", 4, nil, nil)
	addBackboneDevice(t, fx, "acme", "u1", "gw-peer", 5, []string{"10.30.0.0/24", "fd00:30::/64"}, nil)

	// Mark d-local as live here before syncing locations (even if CP still reported a location).
	if err := e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantInitial := []string{
		"route replace 10.10.0.0/24 dev wg0",
		"route replace 10.20.0.0/24 dev wg0",
		"route replace 10.30.0.0/24 dev wg0",
		"-6 route replace fd00:30::/64 dev wg0",
	}
	if !slices.Equal(cmds, wantInitial) {
		t.Fatalf("initial wg0 route cmds:\n got: %v\nwant: %v", cmds, wantInitial)
	}
	e.reg.mu.Lock()
	e.reg.devices["d-local"].hasPeer = true
	// A session set up just now stays local within sessionLocateGrace, even if the feed
	// still locates the device on another Edge.
	e.reg.devices["d-local"].sessionAt = time.Now()
	e.reg.mu.Unlock()

	cmds = nil
	fx.cp.mu.Lock()
	fx.cp.peers.Backbone = []api.BackbonePeer{{EdgeID: "edge-2", Endpoint: "198.51.100.2:51821", WGPublicKey: peer2Pub}}
	fx.cp.peers.Locations = map[string]string{
		"d-local": "edge-2", // new session here (grace): stays on wg0, excluded from peer allowed IPs
		"d-peer":  "edge-2",
		"gw-peer": "edge-2",
	}
	fx.cp.mu.Unlock()

	if err := e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}

	d4v4, d4v6 := addrAt(4)
	d5v4, d5v6 := addrAt(5)

	// Verify peer allowed IPs for edge-2.
	devs := e.deviceSnapshots()
	e.bb.mu.Lock()
	gotAllowed := e.bb.allowedIPsLocked(e.bb.peers["edge-2"], devs)
	e.bb.mu.Unlock()
	wantAllowed := []netip.Prefix{
		netip.MustParsePrefix("10.30.0.0/24"),
		netip.PrefixFrom(d4v4, 32),
		netip.PrefixFrom(d5v4, 32),
		netip.MustParsePrefix("fd00:30::/64"),
		netip.PrefixFrom(d4v6, 128),
		netip.PrefixFrom(d5v6, 128),
	}
	if !slices.Equal(gotAllowed, wantAllowed) {
		t.Fatalf("allowedIPs = %v, want %v", gotAllowed, wantAllowed)
	}

	// Verify kernel routes split: d-local and d-unloc routes on wg0 (already installed before);
	// gw-peer routes and remote tunnel IPs on osbb0.
	wantCmds := []string{
		"route replace 10.30.0.0/24 dev osbb0",
		"route replace " + d4v4.String() + "/32 dev osbb0",
		"route replace " + d5v4.String() + "/32 dev osbb0",
		"-6 route replace fd00:30::/64 dev osbb0",
		"-6 route replace " + d4v6.String() + "/128 dev osbb0",
		"-6 route replace " + d5v6.String() + "/128 dev osbb0",
	}
	if !slices.Equal(cmds, wantCmds) {
		t.Fatalf("kernel route cmds:\n got: %v\nwant: %v", cmds, wantCmds)
	}

	// Unchanged sync runs zero kernel route commands.
	cmds = nil
	if err := e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(cmds) != 0 {
		t.Fatalf("unchanged sync ran kernel route cmds: %v", cmds)
	}

	// gw-peer moves onto this Edge: its routes move back to wg0 and its /32,/128 are removed from osbb0.
	cmds = nil
	e.reg.mu.Lock()
	e.reg.devices["gw-peer"].hasPeer = true
	e.reg.mu.Unlock()
	e.syncKernelRoutes(context.Background())
	wantMove := []string{
		"route replace 10.30.0.0/24 dev wg0",
		"-6 route replace fd00:30::/64 dev wg0",
		"route del " + d5v4.String() + "/32 dev osbb0",
		"-6 route del " + d5v6.String() + "/128 dev osbb0",
	}
	if !slices.Equal(cmds, wantMove) {
		t.Fatalf("move-to-local cmds:\n got: %v\nwant: %v", cmds, wantMove)
	}
}

func TestBackbonePSKHandler(t *testing.T) {
	fx := newFixture(t)
	e2, bbWG2 := newEdgeWithID(t, fx, "edge-2", nil)

	_, pub1, pub1B64 := newWGKeyPair(t)
	_, _, pub9B64 := newWGKeyPair(t)
	addBackboneDevice(t, fx, "acme", "u1", "d1", 6, []string{"10.31.0.0/24"}, nil)
	fx.cp.mu.Lock()
	fx.cp.peers.Backbone = []api.BackbonePeer{
		{EdgeID: "edge-1", Endpoint: "127.0.0.1:51821", WGPublicKey: pub1B64},
		{EdgeID: "edge-9", Endpoint: "127.0.0.1:51829", WGPublicKey: pub9B64},
	}
	fx.cp.peers.Locations = map[string]string{"d1": "edge-1"}
	fx.cp.mu.Unlock()
	if err := e2.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(e2.bb.handler())
	srv.TLS = e2.backboneTLSConfig()
	srv.StartTLS()
	defer srv.Close()

	validSID := strings.Repeat("a1", 16)

	// Direct non-PQ TLS state check on handler returns 426.
	t.Run("non-pq handler check", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/backbone/psk", strings.NewReader(`{"sessionId":"`+validSID+`","epoch":1}`))
		req.TLS = &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, CurveID: tls.X25519}
		rec := httptest.NewRecorder()
		e2.bb.handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUpgradeRequired {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusUpgradeRequired)
		}
	})

	// Classic TLS client fails handshake against hardened server.
	t.Run("non-pq tls handshake rejected", func(t *testing.T) {
		pool := x509.NewCertPool()
		pool.AddCert(fx.auth.Root.Cert)
		cert1 := issueEdgeCert(t, fx.auth, "edge-1")
		hc := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion:       tls.VersionTLS13,
					MaxVersion:       tls.VersionTLS13,
					CurvePreferences: []tls.CurveID{tls.X25519},
					Certificates:     []tls.Certificate{cert1},
					RootCAs:          pool,
				},
				DisableKeepAlives: true,
			},
			Timeout: 5 * time.Second,
		}
		resp, err := hc.Post(srv.URL+"/v1/backbone/psk", "application/json", strings.NewReader(`{"sessionId":"`+validSID+`","epoch":1}`))
		if err == nil {
			_ = resp.Body.Close()
			t.Fatalf("classic TLS succeeded with status %d", resp.StatusCode)
		}
	})

	clientFor := func(cert tls.Certificate) *http.Client {
		pool := x509.NewCertPool()
		pool.AddCert(fx.auth.Root.Cert)
		cfg := pqsession.Harden(&tls.Config{
			Certificates:     []tls.Certificate{cert},
			RootCAs:          pool,
			NextProtos:       []string{"http/1.1"},
			VerifyConnection: pki.ExpectServer(pki.ServerEdge, "edge-2"),
		})
		return &http.Client{
			Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true},
			Timeout:   5 * time.Second,
		}
	}

	cert1 := issueEdgeCert(t, fx.auth, "edge-1")
	cert0 := issueEdgeCert(t, fx.auth, "edge-0") // not in feed
	cert9 := issueEdgeCert(t, fx.auth, "edge-9") // higher ID than edge-2
	devCert := fx.deviceCert("acme", "d1")       // non-Edge identity

	cases := []struct {
		name string
		cert tls.Certificate
		body string
		want int
	}{
		{"non-edge identity", devCert, `{"sessionId":"` + validSID + `","epoch":1}`, http.StatusForbidden},
		{"edge not in feed", cert0, `{"sessionId":"` + validSID + `","epoch":1}`, http.StatusForbidden},
		{"edge with higher id", cert9, `{"sessionId":"` + validSID + `","epoch":1}`, http.StatusForbidden},
		{"empty session id", cert1, `{"sessionId":"","epoch":1}`, http.StatusBadRequest},
		{"short session id", cert1, `{"sessionId":"abcd","epoch":1}`, http.StatusBadRequest},
		{"long session id", cert1, `{"sessionId":"` + validSID + `00","epoch":1}`, http.StatusBadRequest},
		{"uppercase hex session id", cert1, `{"sessionId":"` + strings.ToUpper(validSID) + `","epoch":1}`, http.StatusBadRequest},
		{"non-hex session id", cert1, `{"sessionId":"` + strings.Repeat("g", 32) + `","epoch":1}`, http.StatusBadRequest},
		{"unknown json field", cert1, `{"sessionId":"` + validSID + `","epoch":1,"extra":1}`, http.StatusBadRequest},
		{"oversized body", cert1, `{"sessionId":"` + validSID + `","pad":"` + strings.Repeat("a", 5000) + `"}`, http.StatusBadRequest},
		{"valid request", cert1, `{"sessionId":"` + validSID + `","epoch":1}`, http.StatusNoContent},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := clientFor(tc.cert).Post(srv.URL+"/v1/backbone/psk", "application/json", strings.NewReader(tc.body))
			if err != nil {
				t.Fatalf("post: %v", err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}

	pskHex, ok := bbWG2.psk(pub1[:])
	if !ok || len(pskHex) != 64 {
		t.Fatalf("peer not configured with PSK: ok=%v len=%d", ok, len(pskHex))
	}
	bbWG2.mu.Lock()
	lastOp := bbWG2.ops[len(bbWG2.ops)-1]
	clear(bbWG2.peer)
	bbWG2.mu.Unlock()
	ip4, _ := addrAt(6)
	for _, want := range []string{
		"endpoint=127.0.0.1:51821\n",
		"persistent_keepalive_interval=25\n",
		"replace_allowed_ips=true\n",
		"allowed_ip=10.31.0.0/24\n",
		"allowed_ip=" + ip4.String() + "/32\n",
	} {
		if !strings.Contains(lastOp, want) {
			t.Errorf("configured UAPI missing %q:\n%s", want, lastOp)
		}
	}
}

func TestBackboneBothSidesDeriveSamePSK(t *testing.T) {
	fx := newFixture(t)
	var logBuf syncBuffer
	e1, bbWG1 := newEdgeWithID(t, fx, "edge-1", func(c *Config) {
		c.RotateAfter = 10 * time.Minute
		c.Logger = slog.New(slog.NewJSONHandler(&logBuf, nil))
	})
	e2, bbWG2 := newEdgeWithID(t, fx, "edge-2", func(c *Config) {
		c.RotateAfter = 10 * time.Minute
	})

	curTime := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	e1.bb.now = func() time.Time { return curTime }
	e2.bb.now = func() time.Time { return curTime }

	srv := httptest.NewUnstartedServer(e2.bb.handler())
	srv.TLS = e2.backboneTLSConfig()
	srv.StartTLS()
	defer srv.Close()

	pub1B64 := base64.StdEncoding.EncodeToString(e1.wgPub[:])
	pub2B64 := base64.StdEncoding.EncodeToString(e2.wgPub[:])

	e1.bb.update([]api.BackbonePeer{{EdgeID: "edge-2", Endpoint: srv.Listener.Addr().String(), WGPublicKey: pub2B64}}, nil)
	e2.bb.update([]api.BackbonePeer{{EdgeID: "edge-1", Endpoint: "127.0.0.1:51821", WGPublicKey: pub1B64}}, nil)

	e1.bb.exchangeDue(context.Background())

	hex1, ok1 := bbWG1.psk(e2.wgPub[:])
	hex2, ok2 := bbWG2.psk(e1.wgPub[:])
	if !ok1 || !ok2 {
		t.Fatalf("missing PSK after exchange: dialer=%v listener=%v", ok1, ok2)
	}
	b1, err1 := hex.DecodeString(hex1)
	b2, err2 := hex.DecodeString(hex2)
	if err1 != nil || err2 != nil || len(b1) != 32 || len(b2) != 32 || isZero(b1) {
		t.Fatalf("invalid derived PSKs: err1=%v err2=%v len1=%d len2=%d", err1, err2, len(b1), len(b2))
	}
	if !bytes.Equal(b1, b2) {
		t.Fatal("dialer and listener derived different PSKs")
	}
	firstPSK := append([]byte(nil), b1...)
	clear(b1)
	clear(b2)

	// Before RotateAfter, exchangeDue is a no-op.
	curTime = curTime.Add(5 * time.Minute)
	e1.bb.exchangeDue(context.Background())
	bbWG1.mu.Lock()
	opsBeforeRotate := len(bbWG1.ops)
	bbWG1.mu.Unlock()
	if opsBeforeRotate != 1 {
		t.Fatalf("unexpected rotation before RotateAfter: ops=%d", opsBeforeRotate)
	}

	// Past RotateAfter, both sides rotate to a new matching PSK (epoch 2).
	curTime = curTime.Add(6 * time.Minute)
	e1.bb.exchangeDue(context.Background())
	hex1b, _ := bbWG1.psk(e2.wgPub[:])
	hex2b, _ := bbWG2.psk(e1.wgPub[:])
	b1b, _ := hex.DecodeString(hex1b)
	b2b, _ := hex.DecodeString(hex2b)
	if !bytes.Equal(b1b, b2b) {
		t.Fatal("rotated PSKs differ between dialer and listener")
	}
	if bytes.Equal(b1b, firstPSK) {
		t.Fatal("rotated PSK did not change")
	}
	e1.bb.mu.Lock()
	ep1, sid1 := e1.bb.links["edge-2"].epoch, e1.bb.links["edge-2"].sessionID
	e1.bb.mu.Unlock()
	e2.bb.mu.Lock()
	ep2, sid2 := e2.bb.links["edge-1"].epoch, e2.bb.links["edge-1"].sessionID
	e2.bb.mu.Unlock()
	if ep1 != 2 || ep2 != 2 || sid1 != sid2 || !validSessionID(sid1) {
		t.Fatalf("after rotation: epochs=(%d,%d) sids=(%q,%q)", ep1, ep2, sid1, sid2)
	}
	// Ensure PSKs are never logged.
	if strings.Contains(logBuf.String(), hex1) || strings.Contains(logBuf.String(), hex1b) {
		t.Fatal("PSK leaked into logs")
	}
	clear(firstPSK)
	clear(b1b)
	clear(b2b)
	bbWG1.mu.Lock()
	clear(bbWG1.peer)
	bbWG1.mu.Unlock()
	bbWG2.mu.Lock()
	clear(bbWG2.peer)
	bbWG2.mu.Unlock()
}

func TestBBFilterAndMeshOutbound(t *testing.T) {
	t.Run("bbFilter inbound and outbound", func(t *testing.T) {
		fx := newFixture(t)
		e, _ := newEdgeWithID(t, fx, "edge-2", nil)

		addBackboneDevice(t, fx, "acme", "u1", "d-remote", 10, nil, nil)
		addBackboneDevice(t, fx, "acme", "u2", "d-local", 11, nil, []policy.MeshGrant{
			{RuleID: "allow-ssh", FromUsers: []string{"u1"}, Protocol: "tcp", Ports: []policy.PortRange{{From: 22}}},
		})
		addBackboneDevice(t, fx, "acme", "svc", "gw-local", 12, []string{"10.30.0.0/24"}, []policy.MeshGrant{
			{RuleID: "dev-only", Site: false, FromAll: true, Protocol: "tcp", Ports: []policy.PortRange{{From: 8081}}},
			{RuleID: "site-https", Site: true, FromUsers: []string{"u1"}, Protocol: "tcp", Ports: []policy.PortRange{{From: 443}}},
		})
		addBackboneDevice(t, fx, "acme", "u1", "d-forged", 13, nil, nil)
		addBackboneDevice(t, fx, "beta", "ub", "d-other-tenant", 14, nil, nil)
		addBackboneDevice(t, fx, "acme", "u1", "d-not-local", 15, nil, []policy.MeshGrant{
			{RuleID: "allow-all", FromAll: true},
		})

		if err := e.syncPeers(context.Background()); err != nil {
			t.Fatal(err)
		}
		e.reg.mu.Lock()
		e.reg.devices["d-local"].hasPeer = true
		e.reg.devices["gw-local"].hasPeer = true
		e.reg.devices["d-forged"].hasPeer = true
		e.reg.mu.Unlock()

		remIP, _ := addrAt(10)
		locIP, _ := addrAt(11)
		forgedIP, _ := addrAt(13)
		betaIP, _ := addrAt(14)
		notLocIP, _ := addrAt(15)

		bbFT := newFakeTUN()
		bf := newBBFilter(bbFT, e)
		t.Cleanup(func() { _ = bbFT.Close() })
		bbRD := startBBReader(bf)

		devFT := newFakeTUN()
		devF := newFilter(devFT, e)
		t.Cleanup(func() { _ = devF.Close() })
		devRD := startReader(devF)

		writeBB := func(pkt []byte) bool {
			before := bbFT.nWrites()
			if _, err := bf.Write([][]byte{pkt}, 0); err != nil {
				t.Fatal(err)
			}
			return bbFT.nWrites() > before
		}

		// Table-driven inbound checks for new flows.
		cases := []struct {
			name      string
			pkt       []byte
			wantPass  bool
			wantBlock bool // denied flow record with RuleMeshDenied written
		}{
			{
				name:     "remote to local allowed by grant",
				pkt:      ipv4(remIP.String(), locIP.String(), packet.ProtoTCP, tcpSeg(45000, 22, packet.FlagSYN)),
				wantPass: true,
			},
			{
				name:      "remote to local denied without grant",
				pkt:       ipv4(remIP.String(), locIP.String(), packet.ProtoTCP, tcpSeg(45001, 80, packet.FlagSYN)),
				wantPass:  false,
				wantBlock: true,
			},
			{
				name:     "forged source live here dropped",
				pkt:      ipv4(forgedIP.String(), locIP.String(), packet.ProtoTCP, tcpSeg(45002, 22, packet.FlagSYN)),
				wantPass: false,
			},
			{
				name:     "different tenants dropped",
				pkt:      ipv4(betaIP.String(), locIP.String(), packet.ProtoTCP, tcpSeg(45003, 22, packet.FlagSYN)),
				wantPass: false,
			},
			{
				name:     "destination not live here dropped",
				pkt:      ipv4(remIP.String(), notLocIP.String(), packet.ProtoTCP, tcpSeg(45004, 22, packet.FlagSYN)),
				wantPass: false,
			},
			{
				name:      "site destination denied by non-site grant",
				pkt:       ipv4(remIP.String(), "10.30.0.10", packet.ProtoTCP, tcpSeg(45005, 8081, packet.FlagSYN)),
				wantPass:  false,
				wantBlock: true,
			},
			{
				name:     "site destination allowed by SiteAllows",
				pkt:      ipv4(remIP.String(), "10.30.0.10", packet.ProtoTCP, tcpSeg(45006, 443, packet.FlagSYN)),
				wantPass: true,
			},
			{
				name:     "non-first fragment dropped",
				pkt:      ipv4Frag(remIP.String(), locIP.String(), packet.ProtoTCP, 8, tcpSeg(45007, 22, packet.FlagSYN)),
				wantPass: false,
			},
			{
				name:     "unknown protocol dropped",
				pkt:      ipv4(remIP.String(), locIP.String(), 47, make([]byte, 8)),
				wantPass: false,
			},
			{
				name:     "mid-stream ack without state dropped",
				pkt:      ipv4(remIP.String(), locIP.String(), packet.ProtoTCP, tcpSeg(45008, 22, packet.FlagACK)),
				wantPass: false,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e.flows.mu.Lock()
				recStart := len(e.flows.recs)
				e.flows.mu.Unlock()

				got := writeBB(tc.pkt)
				if got != tc.wantPass {
					t.Fatalf("bbFilter.Write pass = %v, want %v", got, tc.wantPass)
				}
				if tc.wantBlock {
					e.flows.mu.Lock()
					var rule, devID string
					if len(e.flows.recs) > recStart {
						rec := e.flows.recs[len(e.flows.recs)-1]
						rule, devID = rec.Decision.RuleID, rec.DeviceID
					}
					e.flows.mu.Unlock()
					if rule != RuleMeshDenied || devID != "d-remote" {
						t.Fatalf("denied flow record = (rule=%q, device=%q), want (%q, %q)", rule, devID, RuleMeshDenied, "d-remote")
					}
				}
			})
		}

		// Allowed flow from d-remote -> d-local enters device tunnel via Filter.inbound,
		// continuation ACK passes bbFilter.inbound, and reply passes bbFilter outbound.
		syn := ipv4(remIP.String(), locIP.String(), packet.ProtoTCP, tcpSeg(45000, 22, packet.FlagSYN))
		devFT.in <- syn
		if _, ok := readOne(t, devRD); !ok {
			t.Fatal("Filter.inbound dropped tracked backbone mesh SYN")
		}
		ack := ipv4(remIP.String(), locIP.String(), packet.ProtoTCP, tcpSeg(45000, 22, packet.FlagACK))
		if !writeBB(ack) {
			t.Fatal("bbFilter.inbound dropped continuation ACK of tracked mesh flow")
		}
		synAck := ipv4(locIP.String(), remIP.String(), packet.ProtoTCP, tcpSeg(22, 45000, packet.FlagSYN|packet.FlagACK))
		bbFT.in <- synAck
		if _, ok := readOne(t, bbRD); !ok {
			t.Fatal("bbFilter.Read dropped tracked mesh reply going to backbone")
		}

		// Reply arriving from backbone for a flow initiated locally passes bbFilter.inbound.
		localSyn := ipv4(locIP.String(), remIP.String(), packet.ProtoTCP, tcpSeg(46000, 443, packet.FlagSYN))
		var parsed packet.Packet
		_ = packet.Parse(localSyn, &parsed)
		e.ct.add(parsed.FlowKey(), &conn{deviceID: "d-local", proto: packet.ProtoTCP, start: time.Now(), mesh: true}, time.Now(), len(localSyn), &parsed)
		remReply := ipv4(remIP.String(), locIP.String(), packet.ProtoTCP, tcpSeg(443, 46000, packet.FlagSYN|packet.FlagACK))
		if !writeBB(remReply) {
			t.Fatal("bbFilter.inbound dropped reply of tracked mesh flow")
		}

		// Outbound packet to backbone without conntrack is dropped.
		untracked := ipv4(locIP.String(), remIP.String(), packet.ProtoTCP, tcpSeg(49999, 22, packet.FlagSYN))
		bbFT.in <- untracked
		if _, ok := readOne(t, bbRD); ok {
			t.Fatal("bbFilter.Read passed outbound packet without conntrack")
		}

		// Denied mesh flow in conntrack must not pass bbFilter outbound.
		deniedPkt := ipv4(remIP.String(), locIP.String(), packet.ProtoTCP, tcpSeg(45001, 80, packet.FlagSYN))
		bbFT.in <- deniedPkt
		if _, ok := readOne(t, bbRD); ok {
			t.Fatal("bbFilter.Read passed packet belonging to blocked conntrack entry")
		}

		// Check packet counter metrics.
		rec := httptest.NewRecorder()
		e.opsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		body := rec.Body.String()
		for _, want := range []string{
			`opensase_edge_backbone_packets_total{direction="in",action="pass"}`,
			`opensase_edge_backbone_packets_total{direction="in",action="drop"}`,
			`opensase_edge_backbone_packets_total{direction="out",action="pass"}`,
			`opensase_edge_backbone_packets_total{direction="out",action="drop"}`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("metrics missing %q:\n%s", want, body)
			}
		}
	})

	t.Run("meshOutbound target on up vs down backbone peer", func(t *testing.T) {
		fx := newFixture(t)
		e, _ := newEdgeWithID(t, fx, "edge-1", func(c *Config) {
			c.RotateAfter = 10 * time.Minute
		})
		curTime := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
		e.bb.now = func() time.Time { return curTime }

		_, _, peer2Pub := newWGKeyPair(t)
		addBackboneDevice(t, fx, "acme", "u1", "d-local", 2, nil, nil)
		addBackboneDevice(t, fx, "acme", "u2", "d-remote", 3, nil, []policy.MeshGrant{
			{RuleID: "ssh", FromUsers: []string{"u1"}, Protocol: "tcp", Ports: []policy.PortRange{{From: 22}}},
		})
		addBackboneDevice(t, fx, "acme", "svc", "gw-remote", 4, []string{"10.30.0.0/24"}, []policy.MeshGrant{
			{RuleID: "site-http", Site: true, FromUsers: []string{"u1"}, Protocol: "tcp", Ports: []policy.PortRange{{From: 80}}},
		})
		fx.cp.mu.Lock()
		fx.cp.peers.Backbone = []api.BackbonePeer{{EdgeID: "edge-2", Endpoint: "198.51.100.2:51821", WGPublicKey: peer2Pub}}
		fx.cp.peers.Locations = map[string]string{"d-remote": "edge-2", "gw-remote": "edge-2"}
		fx.cp.mu.Unlock()
		if err := e.syncPeers(context.Background()); err != nil {
			t.Fatal(err)
		}
		e.reg.mu.Lock()
		e.reg.devices["d-local"].hasPeer = true
		e.reg.mu.Unlock()

		locIP, _ := addrAt(2)
		remIP, _ := addrAt(3)

		ft := newFakeTUN()
		f := newFilter(ft, e)
		t.Cleanup(func() { _ = f.Close() })
		rd := startReader(f)
		write := func(pkt []byte) bool {
			before := ft.nWrites()
			if _, err := f.Write([][]byte{pkt}, 0); err != nil {
				t.Fatal(err)
			}
			return ft.nWrites() > before
		}

		// Peer down (no PSK yet): blocked even with a valid grant.
		if write(ipv4(locIP.String(), remIP.String(), packet.ProtoTCP, tcpSeg(47000, 22, packet.FlagSYN))) {
			t.Fatal("flow to device on down backbone peer passed")
		}
		readOne(t, rd)
		if write(ipv4(locIP.String(), "10.30.0.5", packet.ProtoTCP, tcpSeg(47001, 80, packet.FlagSYN))) {
			t.Fatal("flow to site on down backbone peer passed")
		}
		readOne(t, rd)

		// Bring peer up with a fresh PSK.
		var psk [32]byte
		psk[0] = 7
		e.bb.mu.Lock()
		err := e.bb.configurePeerLocked(e.bb.peers["edge-2"], &psk, "198.51.100.2:51821", nil, strings.Repeat("b", 32), 1)
		e.bb.mu.Unlock()
		clear(psk[:])
		if err != nil {
			t.Fatal(err)
		}

		// Allowed with grant on up peer.
		if !write(ipv4(locIP.String(), remIP.String(), packet.ProtoTCP, tcpSeg(47002, 22, packet.FlagSYN))) {
			t.Fatal("granted flow to device on up backbone peer dropped")
		}
		if !write(ipv4(locIP.String(), "10.30.0.5", packet.ProtoTCP, tcpSeg(47003, 80, packet.FlagSYN))) {
			t.Fatal("granted flow to site on up backbone peer dropped")
		}
		// Ungranted port still blocked.
		if write(ipv4(locIP.String(), remIP.String(), packet.ProtoTCP, tcpSeg(47004, 80, packet.FlagSYN))) {
			t.Fatal("ungranted port to remote device passed")
		}
		readOne(t, rd)

		// Peer expires past 2x RotateAfter: blocked again.
		curTime = curTime.Add(21 * time.Minute)
		if write(ipv4(locIP.String(), remIP.String(), packet.ProtoTCP, tcpSeg(47005, 22, packet.FlagSYN))) {
			t.Fatal("flow to device on expired backbone peer passed")
		}
		readOne(t, rd)
	})
}

func TestBackboneMetricsAndHandshakes(t *testing.T) {
	fx := newFixture(t)
	e, bbWG := newEdgeWithID(t, fx, "edge-1", func(c *Config) {
		c.RotateAfter = 10 * time.Minute
	})
	curTime := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	e.bb.now = func() time.Time { return curTime }

	_, pub2, pub2B64 := newWGKeyPair(t)
	_, pub3, pub3B64 := newWGKeyPair(t)
	e.bb.update([]api.BackbonePeer{
		{EdgeID: "edge-2", Endpoint: "198.51.100.2:51821", WGPublicKey: pub2B64},
		{EdgeID: "edge-3", Endpoint: "198.51.100.3:51821", WGPublicKey: pub3B64},
	}, nil)

	scrape := func() string {
		rec := httptest.NewRecorder()
		e.opsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		return rec.Body.String()
	}

	// Two peers in feed, zero up.
	if m := scrape(); !strings.Contains(m, "opensase_edge_backbone_peers 2\n") || !strings.Contains(m, "opensase_edge_backbone_peers_up 0\n") {
		t.Fatalf("initial metrics:\n%s", m)
	}

	// Establish PSK for edge-2 and edge-3.
	var psk [32]byte
	psk[0] = 9
	e.bb.mu.Lock()
	_ = e.bb.configurePeerLocked(e.bb.peers["edge-2"], &psk, "198.51.100.2:51821", nil, strings.Repeat("c", 32), 1)
	_ = e.bb.configurePeerLocked(e.bb.peers["edge-3"], &psk, "198.51.100.3:51821", nil, strings.Repeat("d", 32), 1)
	e.bb.mu.Unlock()
	clear(psk[:])

	// Without UAPI get output, falls back to PSK age < 2x RotateAfter -> both up.
	if m := scrape(); !strings.Contains(m, "opensase_edge_backbone_peers_up 2\n") {
		t.Fatalf("expected 2 peers up (PSK age fallback):\n%s", m)
	}

	// With UAPI get output: edge-2 has fresh handshake (1m ago), edge-3 has stale handshake (5m ago) -> 1 up.
	freshSec := curTime.Add(-time.Minute).Unix()
	staleSec := curTime.Add(-5 * time.Minute).Unix()
	bbWG.mu.Lock()
	bbWG.uapi = "private_key=" + strings.Repeat("aa", 32) + "\n" +
		"public_key=" + hex.EncodeToString(pub2[:]) + "\n" +
		"last_handshake_time_sec=" + strconv.FormatInt(freshSec, 10) + "\n" +
		"public_key=" + hex.EncodeToString(pub3[:]) + "\n" +
		"last_handshake_time_sec=" + strconv.FormatInt(staleSec, 10) + "\n"
	bbWG.mu.Unlock()

	if m := scrape(); !strings.Contains(m, "opensase_edge_backbone_peers_up 1\n") {
		t.Fatalf("expected 1 peer up (fresh handshake only):\n%s", m)
	}
}

func TestBackbonePrivateEdgeScope(t *testing.T) {
	fx := newFixture(t)
	e, _ := newEdgeWithID(t, fx, "edge-priv", func(c *Config) {
		c.TenantID = "acme"
	})
	_, _, pubPub := newWGKeyPair(t)
	_, _, pubAcme := newWGKeyPair(t)
	_, _, pubBeta := newWGKeyPair(t)

	addBackboneDevice(t, fx, "acme", "u1", "d-acme", 10, nil, nil)
	addBackboneDevice(t, fx, "beta", "ub", "d-beta", 11, nil, nil)
	fx.cp.mu.Lock()
	fx.cp.peers.Backbone = []api.BackbonePeer{
		{EdgeID: "edge-public", Endpoint: "198.51.100.1:51821", WGPublicKey: pubPub},
		{EdgeID: "edge-acme", Endpoint: "198.51.100.2:51821", WGPublicKey: pubAcme, TenantID: "acme"},
		{EdgeID: "edge-beta", Endpoint: "198.51.100.3:51821", WGPublicKey: pubBeta, TenantID: "beta"},
	}
	fx.cp.peers.Locations = map[string]string{
		"d-acme": "edge-acme",
		"d-beta": "edge-beta",
	}
	fx.cp.mu.Unlock()

	if err := e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.bb.mu.Lock()
	_, hasPub := e.bb.peers["edge-public"]
	_, hasAcme := e.bb.peers["edge-acme"]
	_, hasBeta := e.bb.peers["edge-beta"]
	_, hasBetaLoc := e.bb.locations["d-beta"]
	e.bb.mu.Unlock()
	if !hasPub || !hasAcme || hasBeta || hasBetaLoc {
		t.Fatalf("private edge scope: pub=%v acme=%v beta=%v betaLoc=%v", hasPub, hasAcme, hasBeta, hasBetaLoc)
	}
}

func TestMarkIdle(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	pub := func(b byte) [32]byte { var k [32]byte; k[0] = b; return k }
	tests := []struct {
		name      string
		sessionAt time.Time
		handshake time.Time // zero: no handshake yet
		hasPeer   bool
		wantIdle  bool
	}{
		{"recent handshake", now.Add(-time.Hour), now.Add(-30 * time.Second), true, false},
		{"old handshake", now.Add(-time.Hour), now.Add(-sessionIdleAfter - time.Second), true, true},
		{"new session, no handshake yet", now.Add(-10 * time.Second), time.Time{}, true, false},
		{"old session, never a handshake", now.Add(-time.Hour), time.Time{}, true, true},
		{"rotation after an old handshake", now.Add(-5 * time.Second), now.Add(-time.Hour), true, false},
		{"no peer", now.Add(-time.Hour), time.Time{}, false, false},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRegistry()
			d := &device{id: "d", tenantID: "t", wgPub: pub(byte(i + 1)), hasPeer: tc.hasPeer, sessionAt: tc.sessionAt}
			r.devices["d"] = d
			hs := map[[32]byte]time.Time{}
			if !tc.handshake.IsZero() {
				hs[d.wgPub] = tc.handshake
			}
			markIdle(r, hs, now)
			if d.idle != tc.wantIdle {
				t.Fatalf("idle = %v, want %v", d.idle, tc.wantIdle)
			}
			if got := d.liveLocked(); got != (tc.hasPeer && !tc.wantIdle) {
				t.Fatalf("liveLocked = %v", got)
			}
		})
	}
}

func TestMarkElsewhereAndHandshakes(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	r := newRegistry()
	mk := func(id string, sessionAt time.Time, hs time.Time) *device {
		d := &device{id: id, tenantID: "t", hasPeer: true, sessionAt: sessionAt, lastHandshake: hs}
		r.devices[id] = d
		return d
	}
	moved := mk("moved", now.Add(-time.Hour), now.Add(-30*time.Second))
	fresh := mk("fresh", now.Add(-5*time.Second), now.Add(-2*time.Second))
	here := mk("here", now.Add(-time.Hour), now.Add(-10*time.Second))
	markElsewhere(r, map[string]string{"moved": "edge-2", "fresh": "edge-2"}, now)
	if !moved.elsewhere || moved.liveLocked() {
		t.Fatalf("moved: elsewhere=%v live=%v, want located elsewhere and not live", moved.elsewhere, moved.liveLocked())
	}
	if !moved.reportedLocked() {
		t.Fatal("moved: still reported so its handshake keeps competing")
	}
	if fresh.elsewhere || !fresh.liveLocked() {
		t.Fatal("fresh: a session set up within the grace stays local")
	}
	if here.elsewhere || !here.liveLocked() {
		t.Fatal("here: not located elsewhere, stays local")
	}
	e := &Edge{reg: r}
	got := e.liveHandshakes()
	want := map[string]int64{"moved": moved.lastHandshake.Unix(), "fresh": fresh.lastHandshake.Unix(), "here": here.lastHandshake.Unix()}
	if !maps.Equal(got, want) {
		t.Fatalf("liveHandshakes = %v, want %v", got, want)
	}
	// The feed no longer locates it elsewhere: local again.
	markElsewhere(r, nil, now)
	if moved.elsewhere || !moved.liveLocked() {
		t.Fatal("moved: back to local when the feed drops the location")
	}
}
