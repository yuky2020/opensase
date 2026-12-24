package controlplane

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/policy"
)

func (e *env) createIsolationNode(name string, edges ...string) api.AdminIsolationNodeCreated {
	e.t.Helper()
	var c api.AdminIsolationNodeCreated
	if err := json.Unmarshal(e.adminDo("POST", "/v1/admin/isolation-nodes", api.AdminIsolationNodeRequest{Name: name, Edges: edges}, 201), &c); err != nil {
		e.t.Fatal(err)
	}
	return c
}

// enrollIsolationNode enrolls with a fresh P-256 key and returns the response and client cert.
func (e *env) enrollIsolationNode(key string) (api.IsolationEnrollResponse, tls.Certificate) {
	e.t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	resp, b := e.do(e.admin, "POST", "/v1/isolation/enroll", api.IsolationEnrollRequest{ProvisioningKey: key, CSR: []byte(newCSR(e.t, k))}, nil)
	if resp.StatusCode != 200 {
		e.t.Fatalf("isolation enroll: %d %s", resp.StatusCode, b)
	}
	var er api.IsolationEnrollResponse
	if err := json.Unmarshal(b, &er); err != nil {
		e.t.Fatal(err)
	}
	return er, keyPair(e.t, string(er.Cert), k)
}

func (e *env) isolationNodes() []api.AdminIsolationNode {
	e.t.Helper()
	var list []api.AdminIsolationNode
	if err := json.Unmarshal(e.adminDo("GET", "/v1/admin/isolation-nodes", nil, 200), &list); err != nil {
		e.t.Fatal(err)
	}
	return list
}

func (e *env) mintTenantToken(tenant, role string) string {
	e.t.Helper()
	var c api.AdminTokenCreated
	if err := json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/"+tenant+"/admin-tokens", api.AdminTokenRequest{Name: tenant + "-" + role, Role: role}, 201), &c); err != nil {
		e.t.Fatal(err)
	}
	return c.Token
}

func isolatePolicy() api.TenantPolicy {
	tp := examplePolicy()
	tp.Web = policy.WebPolicy{Inspect: true, Rules: []policy.WebRule{{ID: "sketchy", Domains: []string{"*.sketchy.example"}, Action: policy.ActionIsolate}}}
	return tp
}

func TestIsolationNodeAdmin(t *testing.T) {
	e := newEnvCfg(t, brokerEdgesCfg)
	e.setupTenant(1)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-1"}, 201)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-3"}, 201)

	// Tenant admins never see or create deployment infrastructure.
	tok := e.mintTenantToken("acme", api.TenantRoleAdmin)
	for _, tc := range []struct{ method, path string }{
		{"POST", "/v1/admin/isolation-nodes"},
		{"GET", "/v1/admin/isolation-nodes"},
		{"POST", "/v1/admin/isolation-nodes/x/revoke"},
	} {
		if resp, b := e.do(e.admin, tc.method, tc.path, api.AdminIsolationNodeRequest{Name: "n", Edges: []string{"edge-1"}}, map[string]string{"Authorization": "Bearer " + tok}); resp.StatusCode != 403 {
			t.Errorf("tenant admin %s %s: %d %s", tc.method, tc.path, resp.StatusCode, b)
		}
	}
	for _, bad := range []api.AdminIsolationNodeRequest{
		{Edges: []string{"edge-1"}},              // no name
		{Name: "n"},                              // no edges
		{Name: "n", Edges: []string{"ghost"}},    // unknown edge
		{Name: "n", Edges: []string{"Bad Edge"}}, // invalid ID
	} {
		e.adminDo("POST", "/v1/admin/isolation-nodes", bad, 400)
	}

	created := e.createIsolationNode("n1", "edge-1")
	n := created.Node
	if n.ID == "" || n.Name != "n1" || !slices.Equal(n.Edges, []string{"edge-1"}) || n.Enrolled || n.Revoked || !strings.HasPrefix(created.ProvisioningKey, isolationKeyPrefix) {
		t.Fatalf("created %+v", created)
	}
	if list := e.isolationNodes(); len(list) != 1 || list[0].ID != n.ID || list[0].Enrolled {
		t.Fatalf("list %+v", list)
	}

	// Enrollment: bad requests, then the key works once.
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, tc := range []struct {
		name string
		req  api.IsolationEnrollRequest
		want int
	}{
		{"missing key", api.IsolationEnrollRequest{CSR: []byte(newCSR(t, k))}, 400},
		{"connector key prefix", api.IsolationEnrollRequest{ProvisioningKey: connectorKeyPrefix + "AAAA", CSR: []byte(newCSR(t, k))}, 400},
		{"bad CSR", api.IsolationEnrollRequest{ProvisioningKey: created.ProvisioningKey, CSR: []byte("nope")}, 400},
		{"unknown key", api.IsolationEnrollRequest{ProvisioningKey: isolationKeyPrefix + "AAAA", CSR: []byte(newCSR(t, k))}, 403},
	} {
		if resp, b := e.do(e.admin, "POST", "/v1/isolation/enroll", tc.req, nil); resp.StatusCode != tc.want {
			t.Errorf("%s: %d want %d: %s", tc.name, resp.StatusCode, tc.want, b)
		}
	}
	er, cert := e.enrollIsolationNode(created.ProvisioningKey)
	if er.NodeID != n.ID || len(cert.Leaf.URIs) != 1 || cert.Leaf.URIs[0].String() != pki.IsolationNodeURI(n.ID).String() {
		t.Fatalf("enroll %+v URIs %v", er, cert.Leaf.URIs)
	}
	if blk, _ := pem.Decode(er.CABundle); blk == nil {
		t.Fatalf("CA bundle %q", er.CABundle)
	}
	if resp, _ := e.do(e.admin, "POST", "/v1/isolation/enroll", api.IsolationEnrollRequest{ProvisioningKey: created.ProvisioningKey, CSR: []byte(newCSR(t, k))}, nil); resp.StatusCode != 403 {
		t.Fatalf("reused key: %d", resp.StatusCode)
	}
	node := e.client(&cert)

	// Config: only its Edges, with their broker address; ETag.
	resp, b := e.do(node, "GET", "/v1/isolation/config", nil, nil)
	var cfg api.IsolationNodeConfig
	_ = json.Unmarshal(b, &cfg)
	if resp.StatusCode != 200 || cfg.NodeID != n.ID || len(cfg.Edges) != 1 || cfg.Edges[0] != (api.IsolationEdge{EdgeID: "edge-1", Addr: "edge:8444"}) {
		t.Fatalf("config %d %+v", resp.StatusCode, cfg)
	}
	tag := resp.Header.Get("ETag")
	if resp, _ := e.do(node, "GET", "/v1/isolation/config", nil, map[string]string{"If-None-Match": tag}); resp.StatusCode != 304 {
		t.Fatalf("If-None-Match: %d", resp.StatusCode)
	}
	// Devices and Edges cannot use node routes.
	if resp, _ := e.do(e.client(ptr(e.edgeCert())), "GET", "/v1/isolation/config", nil, nil); resp.StatusCode != 403 {
		t.Fatalf("edge on node route: %d", resp.StatusCode)
	}

	// Edge peers: edge-1 gets the enrolled node with its serial, edge-3 does not.
	p1 := e.peers(e.edgeClientID("edge-1"))
	if len(p1.IsolationNodes) != 1 || p1.IsolationNodes[0].NodeID != n.ID || p1.IsolationNodes[0].CertSerial != cert.Leaf.SerialNumber.String() {
		t.Fatalf("edge-1 peers %+v", p1.IsolationNodes)
	}
	if p3 := e.peers(e.edgeClientID("edge-3")); len(p3.IsolationNodes) != 0 {
		t.Fatalf("edge-3 peers %+v", p3.IsolationNodes)
	}

	// Renew needs a new key; the old cert still works once for a retried renewal.
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	resp, b = e.do(node, "POST", "/v1/isolation/renew", api.RenewRequest{CSRPEM: newCSR(t, k2)}, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("renew: %d %s", resp.StatusCode, b)
	}
	var rr api.RenewResponse
	_ = json.Unmarshal(b, &rr)
	renewed := keyPair(t, rr.CertificatePEM, k2)
	if renewed.Leaf.URIs[0].String() != pki.IsolationNodeURI(n.ID).String() {
		t.Fatalf("renewed URI %v", renewed.Leaf.URIs)
	}
	if p := e.peers(e.edgeClientID("edge-1")); p.IsolationNodes[0].CertSerial != renewed.Leaf.SerialNumber.String() {
		t.Fatalf("peers after renew %+v", p.IsolationNodes)
	}

	// Revoke: audited, gone from peers, node routes refused.
	e.adminDo("POST", "/v1/admin/isolation-nodes/"+n.ID+"/revoke", nil, 204)
	e.adminDo("POST", "/v1/admin/isolation-nodes/ghost/revoke", nil, 404)
	if p := e.peers(e.edgeClientID("edge-1")); len(p.IsolationNodes) != 0 {
		t.Fatalf("revoked node still in peers %+v", p.IsolationNodes)
	}
	k3, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if resp, _ := e.do(e.client(&renewed), "POST", "/v1/isolation/renew", api.RenewRequest{CSRPEM: newCSR(t, k3)}, nil); resp.StatusCode != 403 {
		t.Fatalf("revoked renew: %d", resp.StatusCode)
	}
	if resp, _ := e.do(e.client(&renewed), "GET", "/v1/isolation/config", nil, nil); resp.StatusCode != 403 {
		t.Fatalf("revoked config: %d", resp.StatusCode)
	}
	var audit []api.AuditEntry
	_ = json.Unmarshal(e.adminDo("GET", "/v1/admin/audit", nil, 200), &audit)
	found := false
	for _, a := range audit {
		if strings.Contains(a.Path, "/isolation-nodes/"+n.ID+"/revoke") {
			found = true
		}
	}
	if !found {
		t.Fatalf("revoke not audited")
	}
	if list := e.isolationNodes(); len(list) != 1 || !list[0].Revoked {
		t.Fatalf("list after revoke %+v", list)
	}
}

func ptr[T any](v T) *T { return &v }

func TestIsolatePolicyNeedsNode(t *testing.T) {
	e := newEnvCfg(t, brokerEdgesCfg)
	e.setupTenant(1)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-1"}, 201)
	b := e.adminDo("PUT", "/v1/admin/tenants/acme/policy", isolatePolicy(), 400)
	if !strings.Contains(string(b), "isolate requires an isolation node") {
		t.Fatalf("no node: %s", b)
	}
	n := e.createIsolationNode("n1", "edge-1")
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", isolatePolicy(), 204)
	// Revoking the last node does not break the stored policy, but a new PUT is refused.
	e.adminDo("POST", "/v1/admin/isolation-nodes/"+n.Node.ID+"/revoke", nil, 204)
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", isolatePolicy(), 400)
}

func TestIsolateDowngradeForOldClients(t *testing.T) {
	e := newEnvCfg(t, brokerEdgesCfg)
	key := e.setupTenant(10)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-1"}, 201)
	file := filepath.Join(t.TempDir(), "categories.tar.gz")
	if err := os.WriteFile(file, testCategoryArchive(t), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.s.loadCategoryFile(file); err != nil {
		t.Fatal(err)
	}
	e.createIsolationNode("n1", "edge-1")
	tp := isolatePolicy()
	tp.Web.CategoryRules = []policy.CategoryRule{{Category: "gambling", Action: policy.ActionIsolate}}
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", tp, 204)

	for _, tc := range []struct {
		version   string // "" = no posture report
		downgrade bool
	}{
		{"", true},
		{"1.0.3", true},
		{"1.1.0-rc.1", true},
		{"1.1.0-rc.2", false},
		{"garbage", true},
		{"1.1.0", false},
		{"v1.2.0", false},
		{"1.2.0-rc.1", false},
	} {
		_, cert := e.enroll(key)
		dev := e.client(&cert)
		if tc.version != "" {
			if resp, b := e.do(dev, "POST", "/v1/posture", api.Posture{OS: "android", OSVersion: "15", ClientVersion: tc.version}, nil); resp.StatusCode != 204 {
				t.Fatalf("%q posture: %d %s", tc.version, resp.StatusCode, b)
			}
		}
		snap := fetchVerifiedSnapshot(t, e, dev)
		wantRule, wantCats := policy.ActionIsolate, 1
		if tc.downgrade {
			wantRule, wantCats = policy.ActionBlock, 0
		}
		if len(snap.Web.Rules) != 1 || snap.Web.Rules[0].Action != wantRule || len(snap.Web.CategoryRules) != wantCats {
			t.Errorf("%q: rules %+v categoryRules %+v", tc.version, snap.Web.Rules, snap.Web.CategoryRules)
		}
		if got := slices.Contains(snap.Categories, "gambling"); got != tc.downgrade {
			t.Errorf("%q: categories %v", tc.version, snap.Categories)
		}
	}
	// The tenant policy itself is untouched.
	var stored api.TenantPolicy
	_ = json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/acme/policy", nil, 200), &stored)
	if stored.Web.Rules[0].Action != policy.ActionIsolate || len(stored.Web.CategoryRules) != 1 || slices.Contains(stored.Categories, "gambling") {
		t.Fatalf("stored policy changed: %+v", stored.Web)
	}
}

func TestIsolationStatus(t *testing.T) {
	e := newEnvCfg(t, brokerEdgesCfg)
	key := e.setupTenant(3)
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "beta", Name: "Beta"}, 201)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-1"}, 201)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-3", TenantID: "beta"}, 201) // private Edge of beta
	n := e.createIsolationNode("n1", "edge-1")
	_, cert := e.enrollIsolationNode(n.ProvisioningKey)
	_ = cert

	status := func(tenant string) api.IsolationStatus {
		t.Helper()
		var st api.IsolationStatus
		_ = json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/"+tenant+"/isolation", nil, 200), &st)
		return st
	}
	// Two devices: one old client, one current.
	for _, v := range []string{"1.0.3", "1.1.0"} {
		_, c := e.enroll(key)
		if resp, b := e.do(e.client(&c), "POST", "/v1/posture", api.Posture{OS: "android", OSVersion: "15", ClientVersion: v}, nil); resp.StatusCode != 204 {
			t.Fatalf("posture: %d %s", resp.StatusCode, b)
		}
	}
	if st := status("acme"); st.Available || st.Sessions != 0 || st.OldClients != 1 {
		t.Fatalf("before report %+v", st)
	}
	// A tenant viewer can read the status.
	viewer := e.mintTenantToken("acme", api.TenantRoleViewer)
	if resp, _ := e.do(e.admin, "GET", "/v1/admin/tenants/acme/isolation", nil, map[string]string{"Authorization": "Bearer " + viewer}); resp.StatusCode != 200 {
		t.Fatalf("viewer: %d", resp.StatusCode)
	}

	report := func(edge string, reps []api.EdgeIsolationReport) {
		t.Helper()
		resp, b := e.do(e.edgeClientID(edge), "POST", "/v1/edge/sessions", api.EdgeSessions{Isolation: reps}, nil)
		if resp.StatusCode != 204 {
			t.Fatalf("sessions: %d %s", resp.StatusCode, b)
		}
	}
	report("edge-1", []api.EdgeIsolationReport{
		{NodeID: n.Node.ID, Slots: 2, InUse: 2, Version: "1.1.0", ChromiumVersion: "140.0", PerTenant: map[string]int{"acme": 1, "beta": 1}},
		{NodeID: "not-assigned", Slots: 9, InUse: 9}, // dropped: not this Edge's node
	})
	// beta's private Edge cannot speak for other tenants or for nodes not assigned to it.
	report("edge-3", []api.EdgeIsolationReport{{NodeID: n.Node.ID, Slots: 5, InUse: 5, PerTenant: map[string]int{"acme": 7}}})

	if st := status("acme"); !st.Available || st.Sessions != 1 || st.OldClients != 1 || st.SafeCopies {
		t.Fatalf("acme %+v", st)
	}
	// beta has no Edge reporting a node (edge-3's report was dropped); edge-1 is shared and
	// serves every tenant, so beta sees it too.
	if st := status("beta"); !st.Available || st.Sessions != 1 {
		t.Fatalf("beta %+v", st)
	}
	report("edge-1", []api.EdgeIsolationReport{{NodeID: n.Node.ID, Slots: 2, Convert: true}})
	if st := status("acme"); !st.SafeCopies {
		t.Fatalf("node with a converter: %+v", st)
	}
	report("edge-1", []api.EdgeIsolationReport{{NodeID: n.Node.ID, Slots: 2, InUse: 2, Version: "1.1.0", ChromiumVersion: "140.0", PerTenant: map[string]int{"acme": 1, "beta": 1}}})
	list := e.isolationNodes()
	if len(list) != 1 || list[0].Slots != 2 || list[0].InUse != 2 || list[0].Version != "1.1.0" || list[0].ChromiumVersion != "140.0" ||
		!slices.Equal(list[0].EdgesConnected, []string{"edge-1"}) || list[0].LastSeen.IsZero() || !list[0].Enrolled {
		t.Fatalf("node list %+v", list)
	}
	_ = http.StatusOK
}
