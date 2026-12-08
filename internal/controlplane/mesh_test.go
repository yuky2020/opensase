package controlplane

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/store"
	"github.com/yuky2020/opensase/pkg/tunneladdr"
)

type meshClock struct {
	mu  sync.Mutex
	now time.Time
}

func newMeshClock() *meshClock {
	return &meshClock{now: time.Now().UTC().Truncate(time.Second)}
}

func (c *meshClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *meshClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func meshTestKey(seed byte) string {
	var raw [32]byte
	raw[0] = seed
	for i := 1; i < len(raw); i++ {
		raw[i] = byte(i)
	}
	return base64.StdEncoding.EncodeToString(raw[:])
}

func meshEnrollDevice(t *testing.T, e *env, tenantID, userID, deviceName string, posture *api.Posture) (api.EnrollResponse, *http.Client, tls.Certificate) {
	t.Helper()
	var pk api.ProvisioningKey
	_ = json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/"+tenantID+"/provisioning-keys", api.ProvisioningKeyRequest{
		UserID:  userID,
		MaxUses: 1,
	}, http.StatusCreated), &pk)

	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	if err != nil {
		t.Fatal(err)
	}
	csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	resp, body := e.do(e.admin, "POST", "/v1/enroll", api.EnrollRequest{
		ProvisioningKey: pk.Key,
		DeviceName:      deviceName,
		Platform:        "linux",
		CSRPEM:          string(csr),
		Posture:         posture,
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enroll %s: %d %s", deviceName, resp.StatusCode, body)
	}
	var er api.EnrollResponse
	if err := json.Unmarshal(body, &er); err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair([]byte(er.CertificatePEM), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
	if err != nil {
		t.Fatal(err)
	}
	return er, e.client(&cert), cert
}

func TestMeshCandidates(t *testing.T) {
	clk := newMeshClock()
	e := newEnvCfg(t, func(c *Config) { c.Now = clk.Now })
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "acme", Name: "Acme"}, http.StatusCreated)
	e.adminDo("POST", "/v1/admin/tenants/acme/users", api.AdminUser{ID: "u1", Email: "u1@acme"}, http.StatusCreated)
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", examplePolicy(), http.StatusNoContent)

	validKey := meshTestKey(1)
	erOK, devOK, _ := meshEnrollDevice(t, e, "acme", "u1", "dev-ok", nil)

	t.Run("valid LAN set stored canonical and deduplicated", func(t *testing.T) {
		req := api.MeshCandidatesRequest{
			WGPublicKey: validKey,
			MeshPort:    51821,
			Candidates: []api.MeshCandidate{
				{Addr: "192.168.1.10:51821", Kind: api.MeshCandidateLAN},
				{Addr: "[fd00:0000::10]:51821", Kind: api.MeshCandidateLAN},
				{Addr: "[::ffff:192.168.1.10]:51821", Kind: api.MeshCandidateLAN}, // duplicate after unmap
				{Addr: "[::ffff:10.0.0.5]:51821", Kind: api.MeshCandidateLAN},
				{Addr: "[fd00::10]:51821", Kind: api.MeshCandidateLAN}, // duplicate after canonicalization
			},
		}
		resp, body := e.do(devOK, "POST", "/v1/mesh/candidates", req, nil)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("POST /v1/mesh/candidates: %d %s", resp.StatusCode, body)
		}
		entries, err := e.s.cfg.Store.ListMeshCandidates(context.Background(), "acme", clk.Now())
		if err != nil {
			t.Fatalf("ListMeshCandidates: %v", err)
		}
		if len(entries) != 1 {
			t.Fatalf("got %d entries, want 1: %+v", len(entries), entries)
		}
		got := entries[0]
		wantCands := []api.MeshCandidate{
			{Addr: "192.168.1.10:51821", Kind: api.MeshCandidateLAN},
			{Addr: "[fd00::10]:51821", Kind: api.MeshCandidateLAN},
			{Addr: "10.0.0.5:51821", Kind: api.MeshCandidateLAN},
		}
		if got.DeviceID != erOK.DeviceID || got.TenantID != "acme" || got.WGPublicKey != validKey || got.MeshPort != 51821 {
			t.Fatalf("stored entry metadata mismatch: %+v", got)
		}
		if !slices.Equal(got.Candidates, wantCands) {
			t.Fatalf("stored candidates = %+v, want %+v", got.Candidates, wantCands)
		}
		if !got.UpdatedAt.Equal(clk.Now()) || !got.ExpiresAt.Equal(clk.Now().Add(5*time.Minute)) {
			t.Fatalf("stored times updated=%v expires=%v, want %v / %v", got.UpdatedAt, got.ExpiresAt, clk.Now(), clk.Now().Add(5*time.Minute))
		}
	})

	t.Run("boundary ports accepted", func(t *testing.T) {
		for _, port := range []uint16{1, 65534} {
			resp, body := e.do(devOK, "POST", "/v1/mesh/candidates", api.MeshCandidatesRequest{
				WGPublicKey: validKey,
				MeshPort:    port,
			}, nil)
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("port %d: %d %s", port, resp.StatusCode, body)
			}
		}
	})

	t.Run("key of another device rejected with 409", func(t *testing.T) {
		_, devDup, _ := meshEnrollDevice(t, e, "acme", "u1", "dev-dup", nil)
		resp, body := e.do(devDup, "POST", "/v1/mesh/candidates", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821}, nil)
		if resp.StatusCode != http.StatusConflict {
			t.Fatalf("status %d, want 409: %s", resp.StatusCode, body)
		}
		resp, body = e.do(devDup, "POST", "/v1/mesh/candidates", api.MeshCandidatesRequest{WGPublicKey: meshTestKey(77), MeshPort: 51821}, nil)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("own key: status %d, want 204: %s", resp.StatusCode, body)
		}
	})

	t.Run("invalid requests rejected with 400", func(t *testing.T) {
		erBad, devBad, _ := meshEnrollDevice(t, e, "acme", "u1", "dev-bad", nil)

		tooMany := make([]api.MeshCandidate, api.MaxMeshCandidates+1)
		for i := range tooMany {
			tooMany[i] = api.MeshCandidate{
				Addr: "192.168.1." + strconv.Itoa(10+i) + ":51821",
				Kind: api.MeshCandidateLAN,
			}
		}
		zeroKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
		shortKey := base64.StdEncoding.EncodeToString(make([]byte, 31))
		longKey := base64.StdEncoding.EncodeToString(make([]byte, 33))

		tests := []struct {
			name string
			req  api.MeshCandidatesRequest
		}{
			{"empty key", api.MeshCandidatesRequest{WGPublicKey: "", MeshPort: 51821}},
			{"bad base64 key", api.MeshCandidatesRequest{WGPublicKey: "not-valid-base64!", MeshPort: 51821}},
			{"short key", api.MeshCandidatesRequest{WGPublicKey: shortKey, MeshPort: 51821}},
			{"long key", api.MeshCandidatesRequest{WGPublicKey: longKey, MeshPort: 51821}},
			{"key with newline", api.MeshCandidatesRequest{WGPublicKey: validKey + "\n", MeshPort: 51821}},
			{"zero key", api.MeshCandidatesRequest{WGPublicKey: zeroKey, MeshPort: 51821}},
			{"port 0", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 0}},
			{"port 65535", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 65535}},
			{"too many candidates", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: tooMany}},
			{"public kind", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "198.51.100.10:51821", Kind: api.MeshCandidatePublic}}}},
			{"empty kind", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "192.168.1.10:51821", Kind: ""}}}},
			{"unparseable addr", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "not-an-addr", Kind: api.MeshCandidateLAN}}}},
			{"port mismatch", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "192.168.1.10:51822", Kind: api.MeshCandidateLAN}}}},
			{"ipv4 loopback", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "127.0.0.1:51821", Kind: api.MeshCandidateLAN}}}},
			{"ipv6 loopback", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "[::1]:51821", Kind: api.MeshCandidateLAN}}}},
			{"ipv4-mapped loopback", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "[::ffff:127.0.0.1]:51821", Kind: api.MeshCandidateLAN}}}},
			{"ipv4 unspecified", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "0.0.0.0:51821", Kind: api.MeshCandidateLAN}}}},
			{"ipv6 unspecified", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "[::]:51821", Kind: api.MeshCandidateLAN}}}},
			{"ipv4 link-local", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "169.254.1.1:51821", Kind: api.MeshCandidateLAN}}}},
			{"ipv6 link-local", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "[fe80::1]:51821", Kind: api.MeshCandidateLAN}}}},
			{"ipv4 multicast", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "224.0.0.1:51821", Kind: api.MeshCandidateLAN}}}},
			{"ipv6 multicast", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "[ff02::1]:51821", Kind: api.MeshCandidateLAN}}}},
			{"tunnel prefix v4", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "100.64.0.2:51821", Kind: api.MeshCandidateLAN}}}},
			{"tunnel prefix v6", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "[fd7a:5a5e::2]:51821", Kind: api.MeshCandidateLAN}}}},
			{"synthetic prefix", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "100.96.0.10:51821", Kind: api.MeshCandidateLAN}}}},
			{"ipv4-mapped tunnel prefix", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "[::ffff:100.64.0.2]:51821", Kind: api.MeshCandidateLAN}}}},
			{"public address as lan", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "198.51.100.10:51821", Kind: api.MeshCandidateLAN}}}},
			{"global ipv6 as lan", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "[2001:db8::10]:51821", Kind: api.MeshCandidateLAN}}}},
			{"zoned ipv6", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "[fd00::1%eth0]:51821", Kind: api.MeshCandidateLAN}}}},
			{"zoned ipv4-mapped", api.MeshCandidatesRequest{WGPublicKey: validKey, MeshPort: 51821, Candidates: []api.MeshCandidate{{Addr: "[::ffff:192.168.1.10%eth0]:51821", Kind: api.MeshCandidateLAN}}}},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				clk.Advance(time.Minute)
				resp, body := e.do(devBad, "POST", "/v1/mesh/candidates", tc.req, nil)
				if resp.StatusCode != http.StatusBadRequest {
					t.Fatalf("status %d, want 400: %s", resp.StatusCode, body)
				}
			})
		}
		entries, err := e.s.cfg.Store.ListMeshCandidates(context.Background(), "acme", clk.Now().Add(-time.Hour))
		if err != nil {
			t.Fatalf("ListMeshCandidates: %v", err)
		}
		for _, entry := range entries {
			if entry.DeviceID == erBad.DeviceID {
				t.Fatalf("invalid request stored a row for %s: %+v", erBad.DeviceID, entry)
			}
		}
	})

	t.Run("revoked device gets 403", func(t *testing.T) {
		erRev, devRev, _ := meshEnrollDevice(t, e, "acme", "u1", "dev-rev", nil)
		e.adminDo("POST", "/v1/admin/tenants/acme/devices/"+erRev.DeviceID+"/revoke", nil, http.StatusNoContent)
		if resp, body := e.do(devRev, "POST", "/v1/mesh/candidates", api.MeshCandidatesRequest{
			WGPublicKey: validKey,
			MeshPort:    51821,
		}, nil); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("revoked device candidates: %d, want 403: %s", resp.StatusCode, body)
		}
		if resp, body := e.do(devRev, "GET", "/v1/mesh/peers", nil, nil); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("revoked device peers: %d, want 403: %s", resp.StatusCode, body)
		}
	})

	t.Run("rate limit 429 after 30 calls", func(t *testing.T) {
		_, devLim, _ := meshEnrollDevice(t, e, "acme", "u1", "dev-lim", nil)
		req := api.MeshCandidatesRequest{
			WGPublicKey: validKey,
			MeshPort:    51821,
			Candidates:  []api.MeshCandidate{{Addr: "192.168.1.50:51821", Kind: api.MeshCandidateLAN}},
		}
		for i := range 30 {
			resp, body := e.do(devLim, "POST", "/v1/mesh/candidates", req, nil)
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("call %d: %d %s", i+1, resp.StatusCode, body)
			}
		}
		if resp, body := e.do(devLim, "POST", "/v1/mesh/candidates", req, nil); resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("31st candidates call: %d, want 429: %s", resp.StatusCode, body)
		}
		// Shared per-device mesh bucket also limits GET /v1/mesh/peers.
		if resp, body := e.do(devLim, "GET", "/v1/mesh/peers", nil, nil); resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("peers call while limited: %d, want 429: %s", resp.StatusCode, body)
		}
		// After one minute window resets.
		clk.Advance(time.Minute)
		if resp, body := e.do(devLim, "POST", "/v1/mesh/candidates", req, nil); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("after window reset: %d %s", resp.StatusCode, body)
		}
	})
}

func TestMeshPeers(t *testing.T) {
	clk := newMeshClock()
	e := newEnvCfg(t, func(c *Config) { c.Now = clk.Now })

	// Set up tenant acme with three users and tenant beta with one user.
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "acme", Name: "Acme"}, http.StatusCreated)
	e.adminDo("POST", "/v1/admin/tenants/acme/users", api.AdminUser{ID: "u1", Email: "u1@acme"}, http.StatusCreated)
	e.adminDo("POST", "/v1/admin/tenants/acme/users", api.AdminUser{ID: "u2", Email: "u2@acme"}, http.StatusCreated)
	e.adminDo("POST", "/v1/admin/tenants/acme/users", api.AdminUser{ID: "u3", Email: "u3@acme"}, http.StatusCreated)

	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "beta", Name: "Beta"}, http.StatusCreated)
	e.adminDo("POST", "/v1/admin/tenants/beta/users", api.AdminUser{ID: "ub", Email: "ub@beta"}, http.StatusCreated)

	// Start with directLinks false on acme, true on beta.
	acmePol := examplePolicy()
	acmePol.Posture = api.PosturePolicy{
		Require:  []string{"diskEncryption"},
		Restrict: true,
	}
	acmePol.Mesh = api.MeshPolicy{
		DirectLinks: false,
		Rules: []api.MeshRule{
			{ID: "u1-to-u2", From: api.MeshSelector{Users: []string{"u1"}}, To: api.MeshSelector{Users: []string{"u2"}}},
		},
	}
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", acmePol, http.StatusNoContent)

	betaPol := examplePolicy()
	betaPol.Mesh = api.MeshPolicy{
		DirectLinks: true,
		Rules: []api.MeshRule{
			{ID: "beta-all", From: api.MeshSelector{All: true}, To: api.MeshSelector{All: true}},
		},
	}
	e.adminDo("PUT", "/v1/admin/tenants/beta/policy", betaPol, http.StatusNoContent)

	compliant := &api.Posture{OS: "linux", OSVersion: "6.8", ClientVersion: "1.0", DiskEncrypted: boolPtr(true)}
	nonCompliant := &api.Posture{OS: "linux", OSVersion: "6.8", ClientVersion: "1.0", DiskEncrypted: boolPtr(false)}

	er1, dev1, cert1 := meshEnrollDevice(t, e, "acme", "u1", "laptop-a", compliant)
	er2, dev2, cert2 := meshEnrollDevice(t, e, "acme", "u2", "desktop-b", compliant)
	_, dev3, _ := meshEnrollDevice(t, e, "acme", "u3", "tablet-c", compliant)
	_, _, _ = meshEnrollDevice(t, e, "acme", "u2", "no-cand", compliant)
	_, devRestr, _ := meshEnrollDevice(t, e, "acme", "u2", "restricted-b", nonCompliant)
	_, devBeta, _ := meshEnrollDevice(t, e, "beta", "ub", "beta-dev", nil)

	key1, key2, key3, keyRestr, keyBeta := meshTestKey(1), meshTestKey(2), meshTestKey(3), meshTestKey(4), meshTestKey(5)

	postCands := func(c *http.Client, key string, port uint16, lan string) {
		t.Helper()
		resp, body := e.do(c, "POST", "/v1/mesh/candidates", api.MeshCandidatesRequest{
			WGPublicKey: key,
			MeshPort:    port,
			Candidates:  []api.MeshCandidate{{Addr: lan, Kind: api.MeshCandidateLAN}},
		}, nil)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("POST /v1/mesh/candidates: %d %s", resp.StatusCode, body)
		}
	}
	postCands(dev1, key1, 51821, "192.168.1.11:51821")
	postCands(dev2, key2, 51822, "192.168.1.12:51822")
	postCands(dev3, key3, 51823, "192.168.1.13:51823")
	postCands(devRestr, keyRestr, 51824, "192.168.1.14:51824")
	postCands(devBeta, keyBeta, 51825, "192.168.1.15:51825")

	getPeers := func(c *http.Client) (api.MeshPeersResponse, string) {
		t.Helper()
		resp, body := e.do(c, "GET", "/v1/mesh/peers", nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /v1/mesh/peers: %d %s", resp.StatusCode, body)
		}
		var out api.MeshPeersResponse
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("unmarshal peers: %v (%s)", err, body)
		}
		return out, string(body)
	}

	t.Run("directLinks false gives empty non-null peers", func(t *testing.T) {
		got, raw := getPeers(dev1)
		if got.PollAfterSeconds != 60 || len(got.Peers) != 0 {
			t.Fatalf("got %+v, want empty with pollAfterSeconds 60", got)
		}
		if !strings.Contains(raw, `"peers":[]`) {
			t.Fatalf("expected JSON peers:[], got %s", raw)
		}
	})

	// Enable directLinks on acme and report an Edge-observed endpoint for dev2.
	acmePol.Mesh.DirectLinks = true
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", acmePol, http.StatusNoContent)

	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-1"}, http.StatusCreated)
	ec := e.edgeCert()
	edge := e.client(&ec)
	if resp, body := e.do(edge, "POST", "/v1/edge/sessions", EdgeSessions{
		DeviceIDs: []string{er2.DeviceID},
		Endpoints: map[string]string{er2.DeviceID: "198.51.100.20:41234"},
	}, nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /v1/edge/sessions: %d %s", resp.StatusCode, body)
	}

	stDev1, err := e.s.cfg.Store.GetDevice(context.Background(), er1.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	stDev2, err := e.s.cfg.Store.GetDevice(context.Background(), er2.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	ip4Dev1, ip6Dev1 := tunneladdr.AddrAt(stDev1.TunnelOffset)
	ip4Dev2, ip6Dev2 := tunneladdr.AddrAt(stDev2.TunnelOffset)

	t.Run("policy direction, fields, public endpoint, isolation, posture restriction", func(t *testing.T) {
		tests := []struct {
			name      string
			client    *http.Client
			wantPeers []api.MeshPeer
		}{
			{
				name:   "caller u1 sees allowed u2 peer with Edge public endpoint",
				client: dev1,
				wantPeers: []api.MeshPeer{
					{
						DeviceID:    er2.DeviceID,
						UserID:      "u2",
						DNSName:     "desktop-b.u2",
						TunnelIPv4:  ip4Dev2.String(),
						TunnelIPv6:  ip6Dev2.String(),
						WGPublicKey: key2,
						MeshPort:    51822,
						CertSerial:  cert2.Leaf.SerialNumber.String(),
						Candidates: []api.MeshCandidate{
							{Addr: "192.168.1.12:51822", Kind: api.MeshCandidateLAN},
							{Addr: "198.51.100.20:51822", Kind: api.MeshCandidatePublic},
						},
					},
				},
			},
			{
				name:   "reverse direction u2 sees u1 peer",
				client: dev2,
				wantPeers: []api.MeshPeer{
					{
						DeviceID:    er1.DeviceID,
						UserID:      "u1",
						DNSName:     "laptop-a.u1",
						TunnelIPv4:  ip4Dev1.String(),
						TunnelIPv6:  ip6Dev1.String(),
						WGPublicKey: key1,
						MeshPort:    51821,
						CertSerial:  cert1.Leaf.SerialNumber.String(),
						Candidates: []api.MeshCandidate{
							{Addr: "192.168.1.11:51821", Kind: api.MeshCandidateLAN},
						},
					},
				},
			},
			{
				name:      "user with no matching rule sees empty list",
				client:    dev3,
				wantPeers: []api.MeshPeer{},
			},
			{
				name:      "posture-restricted caller sees empty list",
				client:    devRestr,
				wantPeers: []api.MeshPeer{},
			},
			{
				name:      "other tenant never sees acme peers or itself",
				client:    devBeta,
				wantPeers: []api.MeshPeer{},
			},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				got, raw := getPeers(tc.client)
				if got.PollAfterSeconds != 60 {
					t.Fatalf("pollAfterSeconds = %d, want 60", got.PollAfterSeconds)
				}
				if len(tc.wantPeers) == 0 && !strings.Contains(raw, `"peers":[]`) {
					t.Fatalf("expected non-null empty peers [], got %s", raw)
				}
				if len(got.Peers) != len(tc.wantPeers) {
					t.Fatalf("got %d peers (%+v), want %d (%+v)", len(got.Peers), got.Peers, len(tc.wantPeers), tc.wantPeers)
				}
				for i, want := range tc.wantPeers {
					p := got.Peers[i]
					if p.DeviceID != want.DeviceID || p.UserID != want.UserID || p.DNSName != want.DNSName ||
						p.TunnelIPv4 != want.TunnelIPv4 || p.TunnelIPv6 != want.TunnelIPv6 ||
						p.WGPublicKey != want.WGPublicKey || p.MeshPort != want.MeshPort ||
						p.CertSerial != want.CertSerial || !slices.Equal(p.Candidates, want.Candidates) {
						t.Fatalf("peer[%d] = %+v, want %+v", i, p, want)
					}
				}
			})
		}
	})

	t.Run("multiple peers sorted by deviceId and IPv6 public endpoint", func(t *testing.T) {
		er2b, dev2b, _ := meshEnrollDevice(t, e, "acme", "u2", "workstation-b", compliant)
		postCands(dev2b, meshTestKey(6), 51826, "192.168.1.16:51826")
		if resp, body := e.do(edge, "POST", "/v1/edge/sessions", EdgeSessions{
			DeviceIDs: []string{er2.DeviceID, er2b.DeviceID},
			Endpoints: map[string]string{
				er2.DeviceID:  "198.51.100.20:41234",
				er2b.DeviceID: "[2001:db8::2b]:41235",
			},
		}, nil); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("POST /v1/edge/sessions: %d %s", resp.StatusCode, body)
		}
		got, _ := getPeers(dev1)
		if len(got.Peers) != 2 {
			t.Fatalf("got %d peers, want 2: %+v", len(got.Peers), got.Peers)
		}
		wantIDs := []string{er2.DeviceID, er2b.DeviceID}
		slices.Sort(wantIDs)
		if got.Peers[0].DeviceID != wantIDs[0] || got.Peers[1].DeviceID != wantIDs[1] {
			t.Fatalf("peers not sorted by DeviceID: got [%s, %s], want %v", got.Peers[0].DeviceID, got.Peers[1].DeviceID, wantIDs)
		}
		for _, peer := range got.Peers {
			if peer.DeviceID == er2b.DeviceID {
				want := []api.MeshCandidate{
					{Addr: "192.168.1.16:51826", Kind: api.MeshCandidateLAN},
					{Addr: "[2001:db8::2b]:51826", Kind: api.MeshCandidatePublic},
				}
				if !slices.Equal(peer.Candidates, want) {
					t.Fatalf("IPv6 public candidate = %+v, want %+v", peer.Candidates, want)
				}
			}
		}
	})

	t.Run("expired candidates row not listed and singletonJobs prunes it", func(t *testing.T) {
		clk.Advance(3 * time.Minute)
		// Stale Edge session (> edgeSessionTTL = 2m) no longer yields a public candidate,
		// while dev2's mesh_candidates row (5m TTL) is still active.
		gotMid, _ := getPeers(dev1)
		for _, peer := range gotMid.Peers {
			if peer.DeviceID == er2.DeviceID {
				for _, c := range peer.Candidates {
					if c.Kind == api.MeshCandidatePublic {
						t.Fatalf("stale edge endpoint still emitted as public candidate: %+v", peer.Candidates)
					}
				}
			}
		}

		// Advance past 5m TTL so all registered candidate rows expire.
		clk.Advance(3 * time.Minute)
		gotExp, rawExp := getPeers(dev1)
		if len(gotExp.Peers) != 0 || !strings.Contains(rawExp, `"peers":[]`) {
			t.Fatalf("expected empty peers after expiry, got %+v (%s)", gotExp, rawExp)
		}

		e.s.singletonJobs(context.Background())
		remaining, err := e.s.cfg.Store.ListMeshCandidates(context.Background(), "acme", clk.Now().Add(-time.Hour))
		if err != nil {
			t.Fatalf("ListMeshCandidates: %v", err)
		}
		if len(remaining) != 0 {
			t.Fatalf("singletonJobs left %d expired mesh candidate rows", len(remaining))
		}
	})
}

func TestSnapshotMeshDirectLinks(t *testing.T) {
	e := newEnv(t)
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "acme", Name: "Acme"}, http.StatusCreated)
	e.adminDo("POST", "/v1/admin/tenants/acme/users", api.AdminUser{ID: "u1", Email: "u1@acme"}, http.StatusCreated)

	tp := examplePolicy()
	tp.Posture = api.PosturePolicy{
		Require:  []string{"diskEncryption"},
		Restrict: true,
	}
	tp.Mesh = api.MeshPolicy{
		DirectLinks: false,
		Rules:       []api.MeshRule{{ID: "all", From: api.MeshSelector{All: true}, To: api.MeshSelector{All: true}}},
	}
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", tp, http.StatusNoContent)

	compliant := &api.Posture{OS: "linux", OSVersion: "6.8", ClientVersion: "1.0", DiskEncrypted: boolPtr(true)}
	_, dev, _ := meshEnrollDevice(t, e, "acme", "u1", "laptop", compliant)

	fetchSnap := func() *policy.Snapshot {
		t.Helper()
		resp, body := e.do(dev, "GET", "/v1/snapshot", nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /v1/snapshot: %d %s", resp.StatusCode, body)
		}
		var envl policy.Envelope
		if err := json.Unmarshal(body, &envl); err != nil {
			t.Fatal(err)
		}
		snap, err := policy.Verify(&envl, e.keys)
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}

	if snap := fetchSnap(); snap.MeshDirectLinks {
		t.Fatal("MeshDirectLinks = true when policy directLinks is false")
	}

	tp.Mesh.DirectLinks = true
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", tp, http.StatusNoContent)
	if snap := fetchSnap(); !snap.MeshDirectLinks || len(snap.MeshInbound) == 0 {
		t.Fatalf("compliant snapshot: MeshDirectLinks=%v MeshInbound=%d, want true and non-empty", snap.MeshDirectLinks, len(snap.MeshInbound))
	}

	// Noncompliant posture under Restrict forces MeshDirectLinks false and drops MeshInbound.
	resp, body := e.do(dev, "POST", "/v1/posture", api.Posture{
		OS:            "linux",
		OSVersion:     "6.8",
		ClientVersion: "1.0",
		DiskEncrypted: boolPtr(false),
	}, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /v1/posture: %d %s", resp.StatusCode, body)
	}
	if snap := fetchSnap(); snap.MeshDirectLinks || len(snap.MeshInbound) != 0 {
		t.Fatalf("restricted snapshot: MeshDirectLinks=%v MeshInbound=%d, want false and 0", snap.MeshDirectLinks, len(snap.MeshInbound))
	}
}

func TestFlowsDeviceMeshWhere(t *testing.T) {
	e := newEnv(t)
	key := e.setupTenant(1)
	er, cert := e.enroll(key)
	dev := e.client(&cert)

	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-1"}, http.StatusCreated)
	ec := e.edgeCert()
	edge := e.client(&ec)
	if resp, body := e.do(edge, "POST", "/v1/edge/sessions", EdgeSessions{DeviceIDs: []string{er.DeviceID}}, nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /v1/edge/sessions: %d %s", resp.StatusCode, body)
	}

	tests := []struct {
		name      string
		client    *http.Client
		sendWhere string
		wantWhere string
		port      uint16
	}{
		{"device keeps device-mesh", dev, "device-mesh", "device-mesh", 10001},
		{"device keeps device", dev, "device", "device", 10002},
		{"device empty becomes device", dev, "", "device", 10003},
		{"device spoofed edge becomes device", dev, "edge", "device", 10004},
		{"device spoofed cloud becomes device", dev, "cloud", "device", 10005},
		{"edge always becomes edge", edge, "device-mesh", "edge", 10006},
	}

	for _, tc := range tests {
		resp, body := e.do(tc.client, "POST", "/v1/flows", api.FlowBatch{
			Records: []api.FlowRecord{
				{
					Start:    time.Now(),
					DeviceID: er.DeviceID,
					Where:    tc.sendWhere,
					Flow:     policy.Flow{Protocol: "tcp", DstIP: "100.64.0.9", DstPort: tc.port},
				},
			},
		}, nil)
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("%s: POST /v1/flows %d %s", tc.name, resp.StatusCode, body)
		}
	}

	byPort := map[uint16]api.FlowRecord{}
	for _, rec := range e.flows() {
		byPort[rec.Flow.DstPort] = rec
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec, ok := byPort[tc.port]
			if !ok {
				t.Fatalf("flow record for port %d not stored", tc.port)
			}
			if rec.Where != tc.wantWhere {
				t.Fatalf("Where = %q, want %q", rec.Where, tc.wantWhere)
			}
			if rec.DeviceID != er.DeviceID {
				t.Fatalf("DeviceID = %q, want %q", rec.DeviceID, er.DeviceID)
			}
		})
	}
}

func TestMeshEndpointsRequireDeviceMTLS(t *testing.T) {
	e := newEnv(t)
	key := e.setupTenant(1)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-1"}, http.StatusCreated)
	ec := e.edgeCert()
	edge := e.client(&ec)

	_, oldCert := e.enroll(key)
	superseded := e.client(&oldCert)
	k2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if resp, body := e.do(superseded, "POST", "/v1/renew", api.RenewRequest{CSRPEM: newCSR(t, k2)}, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("renew: %d %s", resp.StatusCode, body)
	}

	validBody := api.MeshCandidatesRequest{
		WGPublicKey: meshTestKey(9),
		MeshPort:    51821,
	}

	tests := []struct {
		name   string
		client *http.Client
		method string
		path   string
		body   any
		want   int
	}{
		{"candidates without cert", e.admin, "POST", "/v1/mesh/candidates", validBody, http.StatusUnauthorized},
		{"peers without cert", e.admin, "GET", "/v1/mesh/peers", nil, http.StatusUnauthorized},
		{"candidates with edge cert", edge, "POST", "/v1/mesh/candidates", validBody, http.StatusForbidden},
		{"peers with edge cert", edge, "GET", "/v1/mesh/peers", nil, http.StatusForbidden},
		{"candidates with superseded cert", superseded, "POST", "/v1/mesh/candidates", validBody, http.StatusForbidden},
		{"peers with superseded cert", superseded, "GET", "/v1/mesh/peers", nil, http.StatusForbidden},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := e.do(tc.client, tc.method, tc.path, tc.body, nil)
			if resp.StatusCode != tc.want {
				t.Fatalf("%s %s: status %d, want %d: %s", tc.method, tc.path, resp.StatusCode, tc.want, body)
			}
		})
	}
}

func TestMeshPairAllowed(t *testing.T) {
	d1 := store.Device{ID: "d1", UserID: "u1"}
	d2 := store.Device{ID: "d2", UserID: "u2"}
	d3 := store.Device{ID: "d3", UserID: "u3"}

	tests := []struct {
		name  string
		rules []api.MeshRule
		a, b  store.Device
		want  bool
	}{
		{
			name:  "no rules",
			rules: nil,
			a:     d1,
			b:     d2,
			want:  false,
		},
		{
			name:  "all to all",
			rules: []api.MeshRule{{ID: "all", From: api.MeshSelector{All: true}, To: api.MeshSelector{All: true}}},
			a:     d1,
			b:     d3,
			want:  true,
		},
		{
			name:  "user rule forward",
			rules: []api.MeshRule{{ID: "r1", From: api.MeshSelector{Users: []string{"u1"}}, To: api.MeshSelector{Users: []string{"u2"}}}},
			a:     d1,
			b:     d2,
			want:  true,
		},
		{
			name:  "user rule reverse",
			rules: []api.MeshRule{{ID: "r1", From: api.MeshSelector{Users: []string{"u1"}}, To: api.MeshSelector{Users: []string{"u2"}}}},
			a:     d2,
			b:     d1,
			want:  true,
		},
		{
			name:  "device rule match",
			rules: []api.MeshRule{{ID: "r2", From: api.MeshSelector{Devices: []string{"d1"}}, To: api.MeshSelector{Devices: []string{"d3"}}}},
			a:     d3,
			b:     d1,
			want:  true,
		},
		{
			name:  "unmatched pair",
			rules: []api.MeshRule{{ID: "r1", From: api.MeshSelector{Users: []string{"u1"}}, To: api.MeshSelector{Users: []string{"u2"}}}},
			a:     d1,
			b:     d3,
			want:  false,
		},
		{
			name:  "to site rule ignored for direct links",
			rules: []api.MeshRule{{ID: "to-rome", From: api.MeshSelector{All: true}, To: api.MeshSelector{Sites: []string{"rome"}}}},
			a:     d1,
			b:     d2,
			want:  false,
		},
		{
			name:  "from site rule ignored for direct links",
			rules: []api.MeshRule{{ID: "from-rome", From: api.MeshSelector{Sites: []string{"rome"}}, To: api.MeshSelector{All: true}}},
			a:     d1,
			b:     d2,
			want:  false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := meshPairAllowed(tc.rules, tc.a, tc.b); got != tc.want {
				t.Fatalf("meshPairAllowed = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMeshInboundSites(t *testing.T) {
	rome := store.Site{ID: "site-rome", Name: "rome", Mode: api.SiteModeRouted, Connectors: []string{"gw-rome-1", "gw-rome-2"}}
	milan := store.Site{ID: "site-milan", Name: "milan", Mode: api.SiteModeRouted, Connectors: []string{"gw-milan"}}
	empty := store.Site{ID: "site-empty", Name: "empty", Mode: api.SiteModeRouted}
	natSite := store.Site{ID: "site-nat", Name: "nat-branch", Mode: api.SiteModeNAT, Connectors: []string{"gw-nat"}}
	sites := []store.Site{rome, milan, empty, natSite}

	gwRome := store.Device{ID: "gw-rome-1", UserID: "svc"}
	gwMilan := store.Device{ID: "gw-milan", UserID: "svc"}
	normal := store.Device{ID: "dev-1", UserID: "u1"}

	tests := []struct {
		name   string
		rules  []api.MeshRule
		device store.Device
		want   []policy.MeshGrant
	}{
		{
			name: "to sites gives connector site grant",
			rules: []api.MeshRule{{
				ID: "to-rome", From: api.MeshSelector{All: true}, To: api.MeshSelector{Sites: []string{"rome"}},
				Protocol: "tcp", Ports: []policy.PortRange{{From: 8081}},
			}},
			device: gwRome,
			want: []policy.MeshGrant{{
				RuleID: "to-rome", Site: true, FromAll: true, Protocol: "tcp", Ports: []policy.PortRange{{From: 8081}},
			}},
		},
		{
			name: "to sites by ID gives connector site grant",
			rules: []api.MeshRule{{
				ID: "to-rome-id", From: api.MeshSelector{Users: []string{"u1"}}, To: api.MeshSelector{Sites: []string{"site-rome"}},
			}},
			device: gwRome,
			want: []policy.MeshGrant{{
				RuleID: "to-rome-id", Site: true, FromUsers: []string{"u1"},
			}},
		},
		{
			name: "to sites gives normal device nothing",
			rules: []api.MeshRule{{
				ID: "to-rome", From: api.MeshSelector{All: true}, To: api.MeshSelector{Sites: []string{"rome"}},
			}},
			device: normal,
			want:   nil,
		},
		{
			name: "to all gives connector only non-site grant",
			rules: []api.MeshRule{{
				ID: "all-to-all", From: api.MeshSelector{All: true}, To: api.MeshSelector{All: true},
			}},
			device: gwRome,
			want: []policy.MeshGrant{{
				RuleID: "all-to-all", Site: false, FromAll: true,
			}},
		},
		{
			name: "to all and sites gives connector both non-site and site grants",
			rules: []api.MeshRule{{
				ID: "both", From: api.MeshSelector{All: true}, To: api.MeshSelector{All: true, Sites: []string{"rome"}},
				Protocol: "tcp", Ports: []policy.PortRange{{From: 443}},
			}},
			device: gwRome,
			want: []policy.MeshGrant{
				{RuleID: "both", Site: false, FromAll: true, Protocol: "tcp", Ports: []policy.PortRange{{From: 443}}},
				{RuleID: "both", Site: true, FromAll: true, Protocol: "tcp", Ports: []policy.PortRange{{From: 443}}},
			},
		},
		{
			name: "from sites expands connector IDs into FromDevices",
			rules: []api.MeshRule{{
				ID: "rome-to-milan", From: api.MeshSelector{Sites: []string{"rome"}}, To: api.MeshSelector{Sites: []string{"milan"}},
				Protocol: "tcp", Ports: []policy.PortRange{{From: 443}},
			}},
			device: gwMilan,
			want: []policy.MeshGrant{{
				RuleID: "rome-to-milan", Site: true, FromDevices: []string{"gw-rome-1", "gw-rome-2"},
				Protocol: "tcp", Ports: []policy.PortRange{{From: 443}},
			}},
		},
		{
			name: "from sites merged with FromDevices without duplicates",
			rules: []api.MeshRule{{
				ID:   "mixed-from",
				From: api.MeshSelector{Devices: []string{"dev-1", "gw-rome-1"}, Sites: []string{"rome"}},
				To:   api.MeshSelector{Devices: []string{"dev-1"}},
			}},
			device: normal,
			want: []policy.MeshGrant{{
				RuleID: "mixed-from", Site: false, FromDevices: []string{"dev-1", "gw-rome-1", "gw-rome-2"},
			}},
		},
		{
			name: "from only sites with no connectors produces no grant",
			rules: []api.MeshRule{{
				ID: "empty-from", From: api.MeshSelector{Sites: []string{"empty"}}, To: api.MeshSelector{Sites: []string{"milan"}},
			}},
			device: gwMilan,
			want:   nil,
		},
		{
			name: "nat site produces no grant",
			rules: []api.MeshRule{{
				ID: "to-nat", From: api.MeshSelector{All: true}, To: api.MeshSelector{Sites: []string{"nat-branch"}},
			}},
			device: store.Device{ID: "gw-nat", UserID: "svc"},
			want:   nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := meshInbound(api.MeshPolicy{Rules: tc.rules}, tc.device, sites)
			if len(got) != len(tc.want) {
				t.Fatalf("meshInbound() = %+v, want %+v", got, tc.want)
			}
			for i := range tc.want {
				g, w := got[i], tc.want[i]
				if g.RuleID != w.RuleID || g.Site != w.Site || g.FromAll != w.FromAll ||
					!slices.Equal(g.FromUsers, w.FromUsers) || !slices.Equal(g.FromDevices, w.FromDevices) ||
					g.Protocol != w.Protocol || !slices.Equal(g.Ports, w.Ports) {
					t.Errorf("grant[%d] = %+v, want %+v", i, g, w)
				}
			}
		})
	}
}

func TestMeshSitePolicyValidationAndSnapshots(t *testing.T) {
	e := newEnv(t)
	key := e.setupTenant(10)
	e.adminDo("POST", "/v1/admin/edges", api.AdminEdge{ID: "edge-1"}, http.StatusCreated)
	ec := e.edgeCert()
	edge := e.client(&ec)

	// Second tenant with its own routed site: acme must not reference it.
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "beta", Name: "Beta"}, http.StatusCreated)
	e.adminDo("POST", "/v1/admin/tenants/beta/sites", api.Site{
		Name: "paris", Mode: api.SiteModeRouted, Subnets: []string{"10.70.0.0/24"},
	}, http.StatusCreated)

	var rome, milan api.Site
	if err := json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/sites", api.Site{
		Name: "rome", Mode: api.SiteModeRouted, Subnets: []string{"10.40.0.0/24"},
	}, http.StatusCreated), &rome); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/sites", api.Site{
		Name: "milan", Mode: api.SiteModeRouted, Subnets: []string{"10.41.0.0/24"},
	}, http.StatusCreated), &milan); err != nil {
		t.Fatal(err)
	}
	e.adminDo("POST", "/v1/admin/tenants/acme/sites", api.Site{
		Name: "nat-office", Mode: api.SiteModeNAT, Subnets: []string{"10.42.0.0/24"},
	}, http.StatusCreated)

	tooManySites := make([]string, maxMeshSelectorSites+1)
	for i := range tooManySites {
		tooManySites[i] = "rome"
	}

	fieldOf := func(b []byte) string {
		var eb errorBody
		_ = json.Unmarshal(b, &eb)
		return eb.Field
	}

	t.Run("invalid site mesh rules rejected with 400", func(t *testing.T) {
		tests := []struct {
			name      string
			rule      api.MeshRule
			wantField string
		}{
			{
				name:      "empty from selector",
				rule:      api.MeshRule{ID: "r1", To: api.MeshSelector{Sites: []string{"rome"}}},
				wantField: "mesh.rules[0].from",
			},
			{
				name:      "empty to selector",
				rule:      api.MeshRule{ID: "r1", From: api.MeshSelector{All: true}},
				wantField: "mesh.rules[0].to",
			},
			{
				name:      "empty site name in to",
				rule:      api.MeshRule{ID: "r1", From: api.MeshSelector{All: true}, To: api.MeshSelector{Sites: []string{" "}}},
				wantField: "mesh.rules[0].to.sites",
			},
			{
				name:      "too many sites in to",
				rule:      api.MeshRule{ID: "r1", From: api.MeshSelector{All: true}, To: api.MeshSelector{Sites: tooManySites}},
				wantField: "mesh.rules[0].to.sites",
			},
			{
				name:      "unknown site in to",
				rule:      api.MeshRule{ID: "r1", From: api.MeshSelector{All: true}, To: api.MeshSelector{Sites: []string{"ghost"}}},
				wantField: "mesh.rules[0].to.sites",
			},
			{
				name:      "unknown site in from",
				rule:      api.MeshRule{ID: "r1", From: api.MeshSelector{Sites: []string{"ghost"}}, To: api.MeshSelector{All: true}},
				wantField: "mesh.rules[0].from.sites",
			},
			{
				name:      "nat site in to",
				rule:      api.MeshRule{ID: "r1", From: api.MeshSelector{All: true}, To: api.MeshSelector{Sites: []string{"nat-office"}}},
				wantField: "mesh.rules[0].to.sites",
			},
			{
				name:      "nat site in from",
				rule:      api.MeshRule{ID: "r1", From: api.MeshSelector{Sites: []string{"nat-office"}}, To: api.MeshSelector{All: true}},
				wantField: "mesh.rules[0].from.sites",
			},
			{
				name:      "other tenant site in to",
				rule:      api.MeshRule{ID: "r1", From: api.MeshSelector{All: true}, To: api.MeshSelector{Sites: []string{"paris"}}},
				wantField: "mesh.rules[0].to.sites",
			},
			{
				name:      "bad protocol on site-only from rule",
				rule:      api.MeshRule{ID: "r1", From: api.MeshSelector{Sites: []string{"rome"}}, To: api.MeshSelector{Sites: []string{"milan"}}, Protocol: "sctp"},
				wantField: "meshInbound[0].protocol",
			},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				tp := examplePolicy()
				tp.Mesh = api.MeshPolicy{Rules: []api.MeshRule{tc.rule}}
				body := e.adminDo("PUT", "/v1/admin/tenants/acme/policy", tp, http.StatusBadRequest)
				if got := fieldOf(body); got != tc.wantField {
					t.Fatalf("field = %q, want %q (%s)", got, tc.wantField, body)
				}
			})
		}
	})

	// Enroll a normal device and connectors for rome and milan.
	code, devID, _ := e.enrollSite(key, "")
	if code != http.StatusOK {
		t.Fatalf("enroll normal: %d", code)
	}
	code, gwRome, _ := e.enrollSite(key, "rome")
	if code != http.StatusOK {
		t.Fatalf("enroll rome: %d", code)
	}
	code, gwMilan, _ := e.enrollSite(key, milan.ID)
	if code != http.StatusOK {
		t.Fatalf("enroll milan: %d", code)
	}

	peerSnap := func(dev string) *policy.Snapshot {
		t.Helper()
		for _, d := range e.peers(edge).Devices {
			if d.DeviceID == dev {
				snap, err := policy.Verify(&d.Snapshot, e.keys)
				if err != nil {
					t.Fatalf("verify snapshot for %s: %v", dev, err)
				}
				return snap
			}
		}
		t.Fatalf("device %s not in /v1/edge/peers", dev)
		return nil
	}

	// Valid policy naming sites by name and ID compiles grants into connector snapshots.
	tp := examplePolicy()
	tp.Mesh = api.MeshPolicy{
		Rules: []api.MeshRule{
			{ID: "to-rome", From: api.MeshSelector{All: true}, To: api.MeshSelector{Sites: []string{"rome"}}, Protocol: "tcp", Ports: []policy.PortRange{{From: 8081}}},
			{ID: "rome-to-milan", From: api.MeshSelector{Sites: []string{rome.ID}}, To: api.MeshSelector{Sites: []string{"milan"}}, Protocol: "tcp", Ports: []policy.PortRange{{From: 443}}},
		},
	}
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", tp, http.StatusNoContent)

	if snap := peerSnap(devID); len(snap.MeshInbound) != 0 {
		t.Fatalf("normal device got site grants: %+v", snap.MeshInbound)
	}
	romeSnap := peerSnap(gwRome)
	if len(romeSnap.MeshInbound) != 1 || romeSnap.MeshInbound[0].RuleID != "to-rome" || !romeSnap.MeshInbound[0].Site || !romeSnap.MeshInbound[0].FromAll {
		t.Fatalf("rome connector grants = %+v", romeSnap.MeshInbound)
	}
	milanSnap := peerSnap(gwMilan)
	if len(milanSnap.MeshInbound) != 1 || milanSnap.MeshInbound[0].RuleID != "rome-to-milan" || !milanSnap.MeshInbound[0].Site || !slices.Equal(milanSnap.MeshInbound[0].FromDevices, []string{gwRome}) {
		t.Fatalf("milan connector grants = %+v", milanSnap.MeshInbound)
	}

	// Snapshot freshness: every site write updates the connector snapshot version in /v1/edge/peers.
	prevVer := romeSnap.Version
	assertBumped := func(label string, wantGrant bool) {
		t.Helper()
		snap := peerSnap(gwRome)
		if snap.Version <= prevVer {
			t.Fatalf("%s: connector snapshot version did not increase (%d <= %d)", label, snap.Version, prevVer)
		}
		prevVer = snap.Version
		hasGrant := len(snap.MeshInbound) == 1 && snap.MeshInbound[0].Site && snap.MeshInbound[0].RuleID == "to-rome"
		if hasGrant != wantGrant {
			t.Fatalf("%s: has site grant = %v, want %v (grants=%+v)", label, hasGrant, wantGrant, snap.MeshInbound)
		}
	}

	// Update subnets.
	e.adminDo("PUT", "/v1/admin/tenants/acme/sites/"+rome.ID, api.Site{
		Name: "rome", Mode: api.SiteModeRouted, Subnets: []string{"10.40.0.0/24", "10.43.0.0/24"}, Connectors: []string{gwRome},
	}, http.StatusOK)
	assertBumped("update subnets", true)

	// Update mappings.
	e.adminDo("PUT", "/v1/admin/tenants/acme/sites/"+rome.ID, api.Site{
		Name: "rome", Mode: api.SiteModeRouted, Subnets: []string{"10.40.0.0/24"},
		Mappings:   []api.SiteMapping{{Subnet: "10.40.0.0/24", MappedTo: "10.201.40.0/24"}},
		Connectors: []string{gwRome},
	}, http.StatusOK)
	assertBumped("update mappings", true)

	// Remove connector from site.
	e.adminDo("PUT", "/v1/admin/tenants/acme/sites/"+rome.ID, api.Site{
		Name: "rome", Mode: api.SiteModeRouted, Subnets: []string{"10.40.0.0/24"}, Connectors: []string{},
	}, http.StatusOK)
	assertBumped("remove connector", false)

	// Re-add connector and switch site mode to nat (strips site grant).
	e.adminDo("PUT", "/v1/admin/tenants/acme/sites/"+rome.ID, api.Site{
		Name: "rome", Mode: api.SiteModeRouted, Subnets: []string{"10.40.0.0/24"}, Connectors: []string{gwRome},
	}, http.StatusOK)
	assertBumped("re-add connector", true)

	e.adminDo("PUT", "/v1/admin/tenants/acme/sites/"+rome.ID, api.Site{
		Name: "rome", Mode: api.SiteModeNAT, Subnets: []string{"10.40.0.0/24"}, Connectors: []string{gwRome},
	}, http.StatusOK)
	assertBumped("switch mode to nat", false)

	// Delete site and recreate it with the connector: snapshot updates on both delete and create.
	e.adminDo("DELETE", "/v1/admin/tenants/acme/sites/"+rome.ID, nil, http.StatusNoContent)
	assertBumped("delete site", false)

	e.adminDo("POST", "/v1/admin/tenants/acme/sites", api.Site{
		Name: "rome", Mode: api.SiteModeRouted, Subnets: []string{"10.40.0.0/24"}, Connectors: []string{gwRome},
	}, http.StatusCreated)
	assertBumped("create site with connector", true)
}
