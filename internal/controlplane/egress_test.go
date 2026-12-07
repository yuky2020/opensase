package controlplane

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"reflect"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
)

func TestEdgeEgressAdminAndPeers(t *testing.T) {
	e := newEnvCfg(t, func(cfg *Config) {
		cfg.Edges = []api.EdgeInfo{
			{ID: "edge-us", Region: "us-east", Priority: 20, SessionURL: "https://edge-us:8443", WGEndpoint: "edge-us:51820"},
			{ID: "edge-eu", Region: "eu-west", Priority: 10, SessionURL: "https://edge-eu:8443", WGEndpoint: "edge-eu:51820"},
			{ID: "edge-priv-acme", Region: "eu-central", Priority: 5, SessionURL: "https://priv-a:8443", WGEndpoint: "priv-a:51820"},
			{ID: "edge-priv-beta", Region: "ap-south", Priority: 5, SessionURL: "https://priv-b:8443", WGEndpoint: "priv-b:51820"},
			{ID: "edge-revoked", Region: "eu-north", Priority: 1, SessionURL: "https://rev:8443", WGEndpoint: "rev:51820"},
		}
	})
	e.setupTenant(1)
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "beta", Name: "Beta"}, 201)

	e.adminDo("POST", "/v1/admin/edges", api.AdminEdge{ID: "edge-eu"}, 201)
	e.adminDo("POST", "/v1/admin/edges", api.AdminEdge{ID: "edge-us"}, 201)
	e.adminDo("POST", "/v1/admin/edges", api.AdminEdge{ID: "edge-priv-acme", TenantID: "acme"}, 201)
	e.adminDo("POST", "/v1/admin/edges", api.AdminEdge{ID: "edge-priv-beta", TenantID: "beta"}, 201)
	e.adminDo("POST", "/v1/admin/edges", api.AdminEdge{ID: "edge-revoked"}, 201)
	e.adminDo("POST", "/v1/admin/edges/edge-revoked/revoke", nil, 204)

	auth, err := pki.OpenAuthority(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	edgeClient := func(id string) *http.Client {
		t.Helper()
		c, k, err := auth.Root.IssueServerCert(pki.ServerCertOptions{Kind: pki.KindEdge, ID: id, DNSNames: []string{"x"}})
		if err != nil {
			t.Fatal(err)
		}
		cert, err := tls.X509KeyPair(append(c, auth.Root.CertPEM()...), k)
		if err != nil {
			t.Fatal(err)
		}
		return e.client(&cert)
	}

	mint := func(tenant, role string) api.AdminTokenCreated {
		t.Helper()
		var c api.AdminTokenCreated
		raw := e.adminDo("POST", "/v1/admin/tenants/"+tenant+"/admin-tokens", api.AdminTokenRequest{Name: tenant + "-" + role, Role: role}, 201)
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatalf("unmarshal token: %v", err)
		}
		return c
	}
	viewerCred := mint("acme", api.TenantRoleViewer)
	editorCred := mint("acme", api.TenantRolePolicyEditor)
	adminCred := mint("acme", api.TenantRoleAdmin)
	betaAdminCred := mint("beta", api.TenantRoleAdmin)

	as := func(tok, method, path string, body any) (int, []byte) {
		t.Helper()
		resp, b := e.do(e.admin, method, path, body, map[string]string{"Authorization": "Bearer " + tok})
		return resp.StatusCode, b
	}

	t.Run("validation table", func(t *testing.T) {
		cases := []struct {
			name   string
			edge   string
			req    api.EdgeEgress
			status int
		}{
			{
				name:   "unknown edge",
				edge:   "edge-ghost",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{"198.51.100.10"}}}},
				status: http.StatusNotFound,
			},
			{
				name:   "revoked edge",
				edge:   "edge-revoked",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{"198.51.100.10"}}}},
				status: http.StatusConflict,
			},
			{
				name:   "unknown tenant",
				edge:   "edge-eu",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "ghost", Addresses: []string{"198.51.100.10"}}}},
				status: http.StatusBadRequest,
			},
			{
				name: "duplicate tenant",
				edge: "edge-eu",
				req: api.EdgeEgress{Assignments: []api.EgressAssignment{
					{TenantID: "acme", Addresses: []string{"198.51.100.10"}},
					{TenantID: "acme", Addresses: []string{"198.51.100.11"}},
				}},
				status: http.StatusBadRequest,
			},
			{
				name:   "private edge wrong tenant",
				edge:   "edge-priv-acme",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "beta", Addresses: []string{"198.51.100.10"}}}},
				status: http.StatusBadRequest,
			},
			{
				name:   "zero addresses",
				edge:   "edge-eu",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{}}}},
				status: http.StatusBadRequest,
			},
			{
				name:   "three addresses",
				edge:   "edge-eu",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{"198.51.100.1", "2001:db8::1", "198.51.100.2"}}}},
				status: http.StatusBadRequest,
			},
			{
				name:   "two IPv4 addresses",
				edge:   "edge-eu",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{"198.51.100.1", "198.51.100.2"}}}},
				status: http.StatusBadRequest,
			},
			{
				name:   "two IPv6 addresses",
				edge:   "edge-eu",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{"2001:db8::1", "2001:db8::2"}}}},
				status: http.StatusBadRequest,
			},
			{
				name:   "invalid IP",
				edge:   "edge-eu",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{"not-an-ip"}}}},
				status: http.StatusBadRequest,
			},
			{
				name:   "IPv4 loopback",
				edge:   "edge-eu",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{"127.0.0.1"}}}},
				status: http.StatusBadRequest,
			},
			{
				name:   "IPv6 loopback",
				edge:   "edge-eu",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{"::1"}}}},
				status: http.StatusBadRequest,
			},
			{
				name:   "IPv4 link-local",
				edge:   "edge-eu",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{"169.254.1.1"}}}},
				status: http.StatusBadRequest,
			},
			{
				name:   "IPv6 link-local",
				edge:   "edge-eu",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{"fe80::1"}}}},
				status: http.StatusBadRequest,
			},
			{
				name:   "IPv4 multicast",
				edge:   "edge-eu",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{"224.0.0.1"}}}},
				status: http.StatusBadRequest,
			},
			{
				name:   "IPv6 multicast",
				edge:   "edge-eu",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{"ff02::1"}}}},
				status: http.StatusBadRequest,
			},
			{
				name:   "IPv4 unspecified",
				edge:   "edge-eu",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{"0.0.0.0"}}}},
				status: http.StatusBadRequest,
			},
			{
				name:   "IPv6 unspecified",
				edge:   "edge-eu",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{"::"}}}},
				status: http.StatusBadRequest,
			},
			{
				name:   "IPv4-mapped IPv6",
				edge:   "edge-eu",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{"::ffff:198.51.100.10"}}}},
				status: http.StatusBadRequest,
			},
			{
				name:   "zoned IPv6",
				edge:   "edge-eu",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{"2001:db8::1%eth0"}}}},
				status: http.StatusBadRequest,
			},
			{
				name: "duplicate address across tenants",
				edge: "edge-eu",
				req: api.EdgeEgress{Assignments: []api.EgressAssignment{
					{TenantID: "acme", Addresses: []string{"198.51.100.10"}},
					{TenantID: "beta", Addresses: []string{"198.51.100.10"}},
				}},
				status: http.StatusBadRequest,
			},
			{
				name:   "RFC 1918 private allowed",
				edge:   "edge-eu",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{"10.20.30.40"}}}},
				status: http.StatusOK,
			},
			{
				name:   "private edge own tenant allowed",
				edge:   "edge-priv-acme",
				req:    api.EdgeEgress{Assignments: []api.EgressAssignment{{TenantID: "acme", Addresses: []string{"192.168.50.10"}}}},
				status: http.StatusOK,
			},
			{
				name: "dual-stack public addresses canonicalised",
				edge: "edge-eu",
				req: api.EdgeEgress{Assignments: []api.EgressAssignment{
					{TenantID: "beta", Addresses: []string{"198.51.100.11"}},
					{TenantID: "acme", Addresses: []string{"198.51.100.10", "2001:0db8::0010"}},
				}},
				status: http.StatusOK,
			},
		}
		for _, tc := range cases {
			code, b := as(testToken, http.MethodPut, "/v1/admin/edges/"+tc.edge+"/egress", tc.req)
			if code != tc.status {
				t.Errorf("%s: got %d want %d: %s", tc.name, code, tc.status, b)
			}
		}

		// Verify GET returns canonicalised sorted assignments.
		var got api.EdgeEgress
		if err := json.Unmarshal(e.adminDo("GET", "/v1/admin/edges/edge-eu/egress", nil, 200), &got); err != nil {
			t.Fatal(err)
		}
		want := api.EdgeEgress{
			Assignments: []api.EgressAssignment{
				{TenantID: "acme", Addresses: []string{"198.51.100.10", "2001:db8::10"}},
				{TenantID: "beta", Addresses: []string{"198.51.100.11"}},
			},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("GET edge-eu egress = %+v, want %+v", got, want)
		}

		// GET on unknown edge returns 404.
		e.adminDo("GET", "/v1/admin/edges/edge-ghost/egress", nil, 404)
	})

	t.Run("super-admin only and audited", func(t *testing.T) {
		roleTokens := []struct {
			name string
			tok  string
		}{
			{"viewer", viewerCred.Token},
			{"policy-editor", editorCred.Token},
			{"tenant admin", adminCred.Token},
		}
		for _, rt := range roleTokens {
			for _, method := range []string{http.MethodGet, http.MethodPut} {
				var body any
				if method == http.MethodPut {
					body = api.EdgeEgress{Assignments: []api.EgressAssignment{}}
				}
				code, b := as(rt.tok, method, "/v1/admin/edges/edge-eu/egress", body)
				if code != http.StatusForbidden {
					t.Errorf("%s %s /edges/edge-eu/egress: got %d want 403: %s", rt.name, method, code, b)
				}
			}
		}

		var entries []api.AuditEntry
		if err := json.Unmarshal(e.adminDo("GET", "/v1/admin/audit?limit=100", nil, 200), &entries); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, entry := range entries {
			if entry.Actor == "super" && entry.Method == http.MethodPut && entry.Path == "/v1/admin/edges/edge-eu/egress" && entry.Status == http.StatusOK {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing super-admin PUT edge egress audit entry in %+v", entries)
		}
	})

	t.Run("tenant view", func(t *testing.T) {
		wantAcme := api.TenantEgress{
			Edges: []api.TenantEdgeEgress{
				{EdgeID: "edge-priv-acme", Region: "eu-central", Addresses: []string{"192.168.50.10"}},
				{EdgeID: "edge-eu", Region: "eu-west", Addresses: []string{"198.51.100.10", "2001:db8::10"}},
				{EdgeID: "edge-us", Region: "us-east", Addresses: []string{}},
			},
		}
		for _, tc := range []struct {
			name string
			tok  string
		}{
			{"super", testToken},
			{"admin", adminCred.Token},
			{"policy-editor", editorCred.Token},
			{"viewer", viewerCred.Token},
		} {
			code, b := as(tc.tok, http.MethodGet, "/v1/admin/tenants/acme/egress", nil)
			if code != http.StatusOK {
				t.Fatalf("%s GET tenant egress: got %d want 200: %s", tc.name, code, b)
			}
			var got api.TenantEgress
			if err := json.Unmarshal(b, &got); err != nil {
				t.Fatalf("%s unmarshal tenant egress: %v", tc.name, err)
			}
			if !reflect.DeepEqual(got, wantAcme) {
				t.Fatalf("%s tenant egress = %+v, want %+v", tc.name, got, wantAcme)
			}
		}

		// Cross-tenant and unknown tenant both return 404.
		if code, b := as(betaAdminCred.Token, http.MethodGet, "/v1/admin/tenants/acme/egress", nil); code != http.StatusNotFound {
			t.Fatalf("beta admin reading acme egress: got %d want 404: %s", code, b)
		}
		e.adminDo("GET", "/v1/admin/tenants/ghost/egress", nil, 404)
	})

	t.Run("peers contain egress map", func(t *testing.T) {
		eu := edgeClient("edge-eu")
		resp, body := e.do(eu, http.MethodGet, "/v1/edge/peers", nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("edge-eu /v1/edge/peers: %d %s", resp.StatusCode, body)
		}
		var peers api.EdgePeers
		if err := json.Unmarshal(body, &peers); err != nil {
			t.Fatal(err)
		}
		want := map[string][]string{
			"acme": {"198.51.100.10", "2001:db8::10"},
			"beta": {"198.51.100.11"},
		}
		if !reflect.DeepEqual(peers.Egress, want) {
			t.Fatalf("edge-eu peers.Egress = %+v, want %+v", peers.Egress, want)
		}

		priv := edgeClient("edge-priv-acme")
		resp, body = e.do(priv, http.MethodGet, "/v1/edge/peers", nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("edge-priv-acme /v1/edge/peers: %d %s", resp.StatusCode, body)
		}
		var privPeers api.EdgePeers
		if err := json.Unmarshal(body, &privPeers); err != nil {
			t.Fatal(err)
		}
		wantPriv := map[string][]string{
			"acme": {"192.168.50.10"},
		}
		if !reflect.DeepEqual(privPeers.Egress, wantPriv) {
			t.Fatalf("edge-priv-acme peers.Egress = %+v, want %+v", privPeers.Egress, wantPriv)
		}
	})

	t.Run("missing addresses round trip", func(t *testing.T) {
		eu := edgeClient("edge-eu")
		resp, body := e.do(eu, http.MethodPost, "/v1/edge/sessions", api.EdgeSessions{
			DeviceIDs:     []string{},
			EgressMissing: []string{"2001:0db8::0010", "198.51.100.10", "198.51.100.10", "garbage"},
		}, nil)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("POST /v1/edge/sessions: %d %s", resp.StatusCode, body)
		}

		var got api.EdgeEgress
		if err := json.Unmarshal(e.adminDo("GET", "/v1/admin/edges/edge-eu/egress", nil, 200), &got); err != nil {
			t.Fatal(err)
		}
		wantMissing := []string{"198.51.100.10", "2001:db8::10"}
		if !reflect.DeepEqual(got.Missing, wantMissing) {
			t.Fatalf("GET missing = %+v, want %+v", got.Missing, wantMissing)
		}

		// Subsequent report with empty EgressMissing clears the missing list.
		resp, body = e.do(eu, http.MethodPost, "/v1/edge/sessions", api.EdgeSessions{DeviceIDs: []string{}}, nil)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("POST /v1/edge/sessions clear: %d %s", resp.StatusCode, body)
		}
		got = api.EdgeEgress{}
		if err := json.Unmarshal(e.adminDo("GET", "/v1/admin/edges/edge-eu/egress", nil, 200), &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Missing) != 0 {
			t.Fatalf("GET missing after clear = %+v, want empty", got.Missing)
		}
	})
}
