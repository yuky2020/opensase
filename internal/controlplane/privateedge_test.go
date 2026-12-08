package controlplane

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/policy"
)

// edgeClientID returns a client presenting an edge certificate for id.
func (e *env) edgeClientID(id string) *http.Client {
	e.t.Helper()
	auth, err := pki.OpenAuthority(e.dir)
	if err != nil {
		e.t.Fatal(err)
	}
	c, k, err := auth.Root.IssueServerCert(pki.ServerCertOptions{Kind: pki.KindEdge, ID: id, DNSNames: []string{"x"}})
	if err != nil {
		e.t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(append(c, auth.Root.CertPEM()...), k)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.client(&cert)
}

func edgeIDs(es []api.EdgeInfo) []string {
	out := []string{}
	for _, e := range es {
		out = append(out, e.ID)
	}
	return out
}

// TestPrivateEdgeScope checks ADR-0014: a Private Edge sees, decides for and reports only its
// tenant, and only the tenant's devices and connectors are told about it.
func TestPrivateEdgeScope(t *testing.T) {
	e := newEnvCfg(t, func(c *Config) {
		c.Edges = []api.EdgeInfo{
			{ID: "pub", SessionURL: "https://pub:8443", BrokerAddr: "pub:8444"},
			{ID: "priv-acme", SessionURL: "https://pa:8443", BrokerAddr: "pa:8444"},
			{ID: "priv-beta", SessionURL: "https://pb:8443", BrokerAddr: "pb:8444"},
		}
	})
	acmeKey := e.setupTenant(1)
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "beta", Name: "Beta"}, 201)
	e.adminDo("POST", "/v1/admin/tenants/beta/users", api.AdminUser{ID: "b1", Email: "b1@beta"}, 201)
	e.adminDo("PUT", "/v1/admin/tenants/beta/policy", examplePolicy(), 204)
	var pk api.ProvisioningKey
	_ = json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/beta/provisioning-keys", api.ProvisioningKeyRequest{UserID: "b1", MaxUses: 1}, 201), &pk)

	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "pub"}, 201)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "priv-acme", TenantID: "acme"}, 201)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "priv-beta", TenantID: "beta"}, 201)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "priv-x", TenantID: "ghost"}, 404)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "priv-y", TenantID: "../x"}, 400)

	da, _ := e.enroll(acmeKey)
	db, _ := e.enroll(pk.Key)
	if got := edgeIDs(da.Edges); !slices.Equal(got, []string{"pub", "priv-acme"}) {
		t.Fatalf("acme device edges %v", got)
	}
	if got := edgeIDs(db.Edges); !slices.Equal(got, []string{"pub", "priv-beta"}) {
		t.Fatalf("beta device edges %v", got)
	}

	ca := e.createConnector("acme", "c1", "dc")
	_, ccert := e.enrollConnector(ca.ProvisioningKey)
	if code, _, cfg := e.connectorConfig(e.client(&ccert), nil, ""); code != 200 || !slices.Equal(edgeIDs(cfg.Edges), []string{"pub", "priv-acme"}) {
		t.Fatalf("connector config %d %v", code, edgeIDs(cfg.Edges))
	}

	pub, pa, pb := e.edgeClientID("pub"), e.edgeClientID("priv-acme"), e.edgeClientID("priv-beta")
	devs := func(p api.EdgePeers) (ids []string) {
		for _, d := range p.Devices {
			ids = append(ids, d.TenantID)
		}
		for _, c := range p.Connectors {
			ids = append(ids, "conn:"+c.TenantID)
		}
		slices.Sort(ids)
		return ids
	}
	for _, tc := range []struct {
		name string
		c    *http.Client
		want []string
	}{
		{"public edge", pub, []string{"acme", "beta", "conn:acme"}},
		{"acme private edge", pa, []string{"acme", "conn:acme"}},
		{"beta private edge", pb, []string{"beta"}},
	} {
		if got := devs(e.peers(tc.c)); !slices.Equal(got, tc.want) {
			t.Errorf("%s peers %v want %v", tc.name, got, tc.want)
		}
	}

	// A Private Edge reporting another tenant's device gets no session for it, so it can
	// neither decide nor report flows for it.
	for _, c := range []*http.Client{pa, pb, pub} {
		if resp, _ := e.do(c, "POST", "/v1/edge/sessions", EdgeSessions{DeviceIDs: []string{da.DeviceID, db.DeviceID}}, nil); resp.StatusCode != 204 {
			t.Fatalf("report %d", resp.StatusCode)
		}
	}
	ask := api.DecideRequest{Flow: policy.Flow{Protocol: "tcp", DstIP: "203.0.113.5", DstPort: 443}}
	for _, tc := range []struct {
		name   string
		c      *http.Client
		device string
		want   int
	}{
		{"own tenant", pa, da.DeviceID, 200},
		{"other tenant", pa, db.DeviceID, 403},
		{"beta edge, acme device", pb, da.DeviceID, 403},
		{"public edge", pub, db.DeviceID, 200},
	} {
		if resp, body := e.do(tc.c, "POST", "/v1/decide?device="+tc.device, ask, nil); resp.StatusCode != tc.want {
			t.Errorf("%s: %d want %d: %s", tc.name, resp.StatusCode, tc.want, body)
		}
	}

	var edges []AdminEdge
	_ = json.Unmarshal(e.adminDo("GET", "/v1/admin/edges", nil, 200), &edges)
	tenants := map[string]string{}
	for _, ed := range edges {
		tenants[ed.ID] = ed.TenantID
	}
	if len(edges) != 3 || tenants["pub"] != "" || tenants["priv-acme"] != "acme" || tenants["priv-beta"] != "beta" {
		t.Fatalf("admin edges %+v", edges)
	}
}

// TestEnrollRateLimit checks ST-05: failed enroll attempts from one source are capped with
// 429; successful enrollments do not count.
func TestEnrollRateLimit(t *testing.T) {
	e := newEnvCfg(t, func(c *Config) { c.EnrollRate = 5 })
	key := e.setupTenant(10)
	for range 7 {
		e.enroll(key) // 7 successes > the limit of 5: not throttled
	}
	codes := map[int]int{}
	for range 8 {
		resp, _ := e.do(e.admin, "POST", "/v1/enroll", api.EnrollRequest{ProvisioningKey: "osk_wrong", DeviceName: "x", Platform: "linux"}, nil)
		codes[resp.StatusCode]++
		if resp.StatusCode == http.StatusTooManyRequests && resp.Header.Get("Retry-After") == "" {
			t.Fatal("429 without Retry-After")
		}
	}
	if codes[http.StatusTooManyRequests] != 3 {
		t.Fatalf("codes %v, want 5 refusals then 3x 429", codes)
	}
	// Connector enroll shares the budget.
	if resp, _ := e.do(e.admin, "POST", "/v1/connector/enroll", api.ConnectorEnrollRequest{ProvisioningKey: "osc_wrong"}, nil); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("connector enroll: %d", resp.StatusCode)
	}
}

// TestEdgePeersBackbone checks ADR-0050: GET /v1/edge/peers returns Backbone peers and
// Locations scoped to the requesting Edge, excluding itself, non-backbone, unregistered,
// revoked, cross-tenant private Edges and session reports older than 5 minutes.
func TestEdgePeersBackbone(t *testing.T) {
	var clockMu sync.Mutex
	now := time.Now().UTC().Truncate(time.Second)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		defer clockMu.Unlock()
		now = now.Add(d)
	}

	e := newEnvCfg(t, func(c *Config) {
		c.Now = getNow
		// Intentionally unsorted to verify Backbone is sorted by EdgeID.
		c.Edges = []api.EdgeInfo{
			{ID: "edge-2", SessionURL: "https://e2:8443", WGEndpoint: "e2:51820", WGPublicKey: "wg-2", BackboneEndpoint: "edge2:51821"},
			{ID: "priv-b", SessionURL: "https://pb:8443", WGEndpoint: "pb:51820", WGPublicKey: "wg-privb", BackboneEndpoint: "privb:51821"},
			{ID: "edge-no-bb", SessionURL: "https://nobb:8443", WGEndpoint: "nobb:51820", WGPublicKey: "wg-nobb"},
			{ID: "edge-unreg", SessionURL: "https://unreg:8443", WGEndpoint: "unreg:51820", WGPublicKey: "wg-unreg", BackboneEndpoint: "unreg:51821"},
			{ID: "edge-revoked", SessionURL: "https://rev:8443", WGEndpoint: "rev:51820", WGPublicKey: "wg-rev", BackboneEndpoint: "rev:51821"},
			{ID: "priv-a2", SessionURL: "https://pa2:8443", WGEndpoint: "pa2:51820", WGPublicKey: "wg-priva2", BackboneEndpoint: "priva2:51821"},
			{ID: "priv-a1", SessionURL: "https://pa1:8443", WGEndpoint: "pa1:51820", WGPublicKey: "wg-priva1", BackboneEndpoint: "priva1:51821"},
			{ID: "edge-1", SessionURL: "https://e1:8443", WGEndpoint: "e1:51820", WGPublicKey: "wg-1", BackboneEndpoint: "edge1:51821"},
		}
	})

	acmeKey := e.setupTenant(3)
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "beta", Name: "Beta"}, 201)
	e.adminDo("POST", "/v1/admin/tenants/beta/users", api.AdminUser{ID: "b1", Email: "b1@beta"}, 201)
	e.adminDo("PUT", "/v1/admin/tenants/beta/policy", examplePolicy(), 204)
	var betaPK api.ProvisioningKey
	_ = json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/beta/provisioning-keys", api.ProvisioningKeyRequest{UserID: "b1", MaxUses: 1}, 201), &betaPK)

	d1, _ := e.enroll(acmeKey)
	d2, _ := e.enroll(acmeKey)
	d3, _ := e.enroll(acmeKey)
	dBeta, _ := e.enroll(betaPK.Key)

	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-1"}, 201)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-2"}, 201)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-no-bb"}, 201)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-revoked"}, 201)
	e.adminDo("POST", "/v1/admin/edges/edge-revoked/revoke", nil, 204)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "priv-a1", TenantID: "acme"}, 201)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "priv-a2", TenantID: "acme"}, 201)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "priv-b", TenantID: "beta"}, 201)

	e1 := e.edgeClientID("edge-1")
	e2 := e.edgeClientID("edge-2")
	eNoBB := e.edgeClientID("edge-no-bb")
	privA1 := e.edgeClientID("priv-a1")
	privB := e.edgeClientID("priv-b")

	bpEdge1 := api.BackbonePeer{EdgeID: "edge-1", Endpoint: "edge1:51821", WGPublicKey: "wg-1"}
	bpEdge2 := api.BackbonePeer{EdgeID: "edge-2", Endpoint: "edge2:51821", WGPublicKey: "wg-2"}
	bpPrivA1 := api.BackbonePeer{EdgeID: "priv-a1", Endpoint: "priva1:51821", WGPublicKey: "wg-priva1", TenantID: "acme"}
	bpPrivA2 := api.BackbonePeer{EdgeID: "priv-a2", Endpoint: "priva2:51821", WGPublicKey: "wg-priva2", TenantID: "acme"}
	bpPrivB := api.BackbonePeer{EdgeID: "priv-b", Endpoint: "privb:51821", WGPublicKey: "wg-privb", TenantID: "beta"}

	report := func(c *http.Client, ids ...string) {
		t.Helper()
		if resp, body := e.do(c, "POST", "/v1/edge/sessions", EdgeSessions{DeviceIDs: ids}, nil); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("report sessions: %d %s", resp.StatusCode, body)
		}
	}
	report(e1, d1.DeviceID)
	report(e2, d2.DeviceID)
	report(eNoBB, d3.DeviceID)
	report(privB, dBeta.DeviceID)

	tests := []struct {
		name     string
		client   *http.Client
		wantBB   []api.BackbonePeer
		wantLocs map[string]string
	}{
		{
			name:     "public edge-1 sees public and all private backbone edges",
			client:   e1,
			wantBB:   []api.BackbonePeer{bpEdge2, bpPrivA1, bpPrivA2, bpPrivB},
			wantLocs: map[string]string{d2.DeviceID: "edge-2", dBeta.DeviceID: "priv-b"},
		},
		{
			name:     "public edge-2 omits own session and non-backbone edge",
			client:   e2,
			wantBB:   []api.BackbonePeer{bpEdge1, bpPrivA1, bpPrivA2, bpPrivB},
			wantLocs: map[string]string{d1.DeviceID: "edge-1", dBeta.DeviceID: "priv-b"},
		},
		{
			name:     "private edge tenant A sees public and own tenant private only",
			client:   privA1,
			wantBB:   []api.BackbonePeer{bpEdge1, bpEdge2, bpPrivA2},
			wantLocs: map[string]string{d1.DeviceID: "edge-1", d2.DeviceID: "edge-2"},
		},
		{
			name:     "private edge tenant B does not see tenant A private edges",
			client:   privB,
			wantBB:   []api.BackbonePeer{bpEdge1, bpEdge2},
			wantLocs: nil,
		},
		{
			name:     "edge without backboneEndpoint gets neither backbone nor locations",
			client:   eNoBB,
			wantBB:   nil,
			wantLocs: nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := e.peers(tc.client)
			if !reflect.DeepEqual(p.Backbone, tc.wantBB) {
				t.Errorf("Backbone = %+v, want %+v", p.Backbone, tc.wantBB)
			}
			if !reflect.DeepEqual(p.Locations, tc.wantLocs) {
				t.Errorf("Locations = %+v, want %+v", p.Locations, tc.wantLocs)
			}
		})
	}

	// Most recent session wins: moving d2 to edge-1 omits it for edge-1 and maps it for edge-2.
	advance(10 * time.Second)
	report(e1, d2.DeviceID)
	if got, want := e.peers(e1).Locations, map[string]string{dBeta.DeviceID: "priv-b"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after move, edge-1 Locations = %+v, want %+v", got, want)
	}
	if got, want := e.peers(e2).Locations, map[string]string{d1.DeviceID: "edge-1", d2.DeviceID: "edge-1", dBeta.DeviceID: "priv-b"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after move, edge-2 Locations = %+v, want %+v", got, want)
	}

	// At exactly 1 minute (backboneLocationWindow), t0 reports are still included; 1 second
	// later they are omitted.
	advance(50 * time.Second)
	if got := e.peers(e2).Locations[d1.DeviceID]; got != "edge-1" {
		t.Fatalf("at 1m boundary, d1 location = %q, want edge-1", got)
	}
	advance(1 * time.Second)
	if got, want := e.peers(e2).Locations, map[string]string{d2.DeviceID: "edge-1"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after 1m01s, edge-2 Locations = %+v, want %+v", got, want)
	}
	advance(10 * time.Second)
	if got := e.peers(e2).Locations; len(got) != 0 {
		t.Fatalf("after all reports expired, edge-2 Locations = %+v, want empty", got)
	}

	// Revoking a backbone Edge removes it from Backbone and drops its device locations.
	report(e2, d2.DeviceID)
	if got := e.peers(e1).Locations[d2.DeviceID]; got != "edge-2" {
		t.Fatalf("before revoke, d2 location = %q, want edge-2", got)
	}
	e.adminDo("POST", "/v1/admin/edges/edge-2/revoke", nil, 204)
	p := e.peers(e1)
	if want := []api.BackbonePeer{bpPrivA1, bpPrivA2, bpPrivB}; !reflect.DeepEqual(p.Backbone, want) {
		t.Fatalf("after revoke, Backbone = %+v, want %+v", p.Backbone, want)
	}
	if len(p.Locations) != 0 {
		t.Fatalf("after revoke, Locations = %+v, want empty", p.Locations)
	}
}
