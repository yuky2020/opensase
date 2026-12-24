package controlplane

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/policy"
)

// setupTenant creates tenant acme, user u1, the example policy and returns a provisioning
// key with n uses.
func (e *env) setupTenant(n int) string {
	e.t.Helper()
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "acme", Name: "Acme"}, 201)
	e.adminDo("POST", "/v1/admin/tenants/acme/users", api.AdminUser{ID: "u1", Email: "u1@acme"}, 201)
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", examplePolicy(), 204)
	var pk api.ProvisioningKey
	_ = json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/provisioning-keys", api.ProvisioningKeyRequest{UserID: "u1", MaxUses: n}, 201), &pk)
	return pk.Key
}

func newCSR(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func keyPair(t *testing.T, certPEM string, k *ecdsa.PrivateKey) tls.Certificate {
	t.Helper()
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	c, err := tls.X509KeyPair([]byte(certPEM), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRenew(t *testing.T) {
	e := newEnv(t)
	er, oldCert := e.enroll(e.setupTenant(1))
	old := e.client(&oldCert)

	// The same key is refused: renewal must rotate the device key.
	oldKey := oldCert.PrivateKey.(*ecdsa.PrivateKey)
	if resp, _ := e.do(old, "POST", "/v1/renew", api.RenewRequest{CSRPEM: newCSR(t, oldKey)}, nil); resp.StatusCode != 400 {
		t.Fatalf("same key: %d", resp.StatusCode)
	}
	if resp, _ := e.do(old, "POST", "/v1/renew", api.RenewRequest{CSRPEM: "nope"}, nil); resp.StatusCode != 400 {
		t.Fatalf("bad CSR: %d", resp.StatusCode)
	}
	if resp, _ := e.do(e.admin, "POST", "/v1/renew", api.RenewRequest{}, nil); resp.StatusCode != 401 {
		t.Fatalf("no cert: %d", resp.StatusCode)
	}

	renew := func(c *http.Client, want int) (tls.Certificate, *x509.Certificate) {
		t.Helper()
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		resp, body := e.do(c, "POST", "/v1/renew", api.RenewRequest{CSRPEM: newCSR(t, k)}, nil)
		if resp.StatusCode != want {
			t.Fatalf("renew: %d want %d: %s", resp.StatusCode, want, body)
		}
		if want != 200 {
			return tls.Certificate{}, nil
		}
		var rr api.RenewResponse
		if err := json.Unmarshal(body, &rr); err != nil {
			t.Fatal(err)
		}
		cert := keyPair(t, rr.CertificatePEM, k)
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM([]byte(rr.CAPEM))
		if _, err := cert.Leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
			t.Fatalf("renewed cert vs CAPEM: %v", err)
		}
		return cert, cert.Leaf
	}

	lostCert, _ := renew(old, 200) // response "lost": the device keeps using the old cert
	if resp, _ := e.do(old, "GET", "/v1/snapshot", nil, nil); resp.StatusCode != 403 {
		t.Fatalf("superseded cert on a device route: %d", resp.StatusCode)
	}
	newCert, leaf := renew(old, 200) // retry with the old cert succeeds
	if id, err := pki.ParseURI(leaf.URIs[0].String()); err != nil || id.DeviceID != er.DeviceID || id.TenantID != "acme" {
		t.Fatalf("renewed identity %+v %v", id, err)
	}
	if d := time.Until(leaf.NotAfter); d < 23*time.Hour || d > 25*time.Hour {
		t.Fatalf("renewed validity %v", d)
	}
	if resp, _ := e.do(e.client(&lostCert), "GET", "/v1/snapshot", nil, nil); resp.StatusCode != 403 {
		t.Fatalf("undelivered cert accepted: %d", resp.StatusCode)
	}
	cur := e.client(&newCert)
	if resp, _ := e.do(cur, "GET", "/v1/snapshot", nil, nil); resp.StatusCode != 200 {
		t.Fatalf("renewed cert: %d", resp.StatusCode)
	}
	// The renewed cert is in use, so the superseded one can no longer renew (ST-02).
	renew(old, 403)
	// Renewing with the newest cert moves "previous" forward: the first cert is now dead.
	newest, _ := renew(cur, 200)
	renew(old, 403)
	e.adminDo("POST", "/v1/admin/tenants/acme/devices/"+er.DeviceID+"/revoke", nil, 204)
	renew(e.client(&newest), 403)
	renew(cur, 403)
}

func TestEdgeRegistryAndSessionScope(t *testing.T) {
	e := newEnv(t)
	key := e.setupTenant(2)
	d1, c1 := e.enroll(key)
	d2, _ := e.enroll(key)
	auth, err := pki.OpenAuthority(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	edgeClient := func(id string) *http.Client {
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
	e1, e2 := edgeClient("edge-1"), edgeClient("edge-2")
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-1"}, 201)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-2"}, 201)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "../x"}, 400)
	if resp, _ := e.do(e1, "POST", "/v1/edge/sessions", EdgeSessions{DeviceIDs: []string{d1.DeviceID}}, nil); resp.StatusCode != 204 {
		t.Fatalf("report: %d", resp.StatusCode)
	}
	ask := api.DecideRequest{Flow: policy.Flow{Protocol: "tcp", DstIP: "203.0.113.5", DstPort: 443}}
	tests := []struct {
		name   string
		c      *http.Client
		device string
		want   int
	}{
		{"own session", e1, d1.DeviceID, 200},
		{"device without session on this edge", e1, d2.DeviceID, 403},
		{"session on another edge", e2, d1.DeviceID, 403},
		{"unknown device", e1, "ghost", 403},
	}
	for _, tc := range tests {
		if resp, body := e.do(tc.c, "POST", "/v1/decide?device="+tc.device, ask, nil); resp.StatusCode != tc.want {
			t.Errorf("%s: %d want %d: %s", tc.name, resp.StatusCode, tc.want, body)
		}
	}
	// Flows: only records of devices with a live session on the posting edge are stored.
	before := len(e.flows())
	recs := []api.FlowRecord{{Start: time.Now(), DeviceID: d1.DeviceID}, {Start: time.Now(), DeviceID: d2.DeviceID}}
	if resp, _ := e.do(e2, "POST", "/v1/flows", api.FlowBatch{Records: recs}, nil); resp.StatusCode != 202 {
		t.Fatal(resp.StatusCode)
	}
	if resp, _ := e.do(e1, "POST", "/v1/flows", api.FlowBatch{Records: recs}, nil); resp.StatusCode != 202 {
		t.Fatal(resp.StatusCode)
	}
	got := e.flows()
	if len(got) != before+1 || got[0].DeviceID != d1.DeviceID || got[0].Where != "edge" {
		t.Fatalf("edge flows %+v", got[:len(got)-before])
	}
	// A device that left: records of its last connections are still stored for a while, but
	// the edge no longer decides for it.
	report := func(age time.Duration) {
		t.Helper()
		if err := e.s.cfg.Store.ReportEdgeSessions(t.Context(), "edge-1", []string{d1.DeviceID}, time.Now().Add(-age), time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		age  time.Duration
		want int
	}{{edgeFlowGrace - time.Minute, 1}, {edgeFlowGrace + time.Minute, 0}} {
		report(tc.age)
		before := len(e.flows())
		if resp, _ := e.do(e1, "POST", "/v1/flows", api.FlowBatch{Records: recs[:1]}, nil); resp.StatusCode != 202 {
			t.Fatal(resp.StatusCode)
		}
		if n := len(e.flows()) - before; n != tc.want {
			t.Errorf("session %v ago: %d records stored, want %d", tc.age, n, tc.want)
		}
		if resp, _ := e.do(e1, "POST", "/v1/decide?device="+d1.DeviceID, ask, nil); resp.StatusCode != 403 {
			t.Errorf("session %v ago: decide %d, want 403", tc.age, resp.StatusCode)
		}
	}
	report(0)

	// An edge records the remote browser's requests as "isolation" (ADR-0059); any other
	// claim, such as "device" or "cloud", is stored as "edge".
	for _, tc := range []struct{ sent, want string }{{"isolation", "isolation"}, {"device", "edge"}, {"cloud", "edge"}, {"", "edge"}} {
		rec := api.FlowRecord{Start: time.Now(), DeviceID: d1.DeviceID, Where: tc.sent}
		if resp, _ := e.do(e1, "POST", "/v1/flows", api.FlowBatch{Records: []api.FlowRecord{rec}}, nil); resp.StatusCode != 202 {
			t.Fatal(resp.StatusCode)
		}
		if got := e.flows(); got[0].Where != tc.want {
			t.Errorf("edge record with where %q stored as %q, want %q", tc.sent, got[0].Where, tc.want)
		}
	}

	// Only an Edge says where a flow left the network (ADR-0060): a device's claim is dropped.
	for _, tc := range []struct {
		name         string
		c            *http.Client
		egress, rule string
	}{{"edge", e1, "connector:c1", "fwd"}, {"device", e.client(&c1), "", ""}} {
		rec := api.FlowRecord{Start: time.Now(), DeviceID: d1.DeviceID, Egress: "connector:c1", ForwardRule: "fwd"}
		if resp, _ := e.do(tc.c, "POST", "/v1/flows", api.FlowBatch{Records: []api.FlowRecord{rec}}, nil); resp.StatusCode != 202 {
			t.Fatal(resp.StatusCode)
		}
		if got := e.flows()[0]; got.Egress != tc.egress || got.ForwardRule != tc.rule {
			t.Errorf("%s: exit stored as %q %q, want %q %q", tc.name, got.Egress, got.ForwardRule, tc.egress, tc.rule)
		}
	}

	// Only an Edge reads MCP messages (ADR-0069), and only on the web path.
	long := strings.Repeat("t", 1000)
	for _, tc := range []struct {
		name, layer string
		c           *http.Client
		want        *api.FlowMCP
	}{
		{"edge", "web", e1, &api.FlowMCP{Server: "code", Method: "tools/call", Tool: long[:128], WouldBlock: true}},
		{"edge, other layer", "tenant", e1, nil},
		{"device", "web", e.client(&c1), nil},
	} {
		rec := api.FlowRecord{Start: time.Now(), DeviceID: d1.DeviceID, Decision: policy.Decision{Layer: tc.layer},
			MCP: &api.FlowMCP{Server: "co\nde", Method: "tools/call", Tool: long, WouldBlock: true}}
		if resp, _ := e.do(tc.c, "POST", "/v1/flows", api.FlowBatch{Records: []api.FlowRecord{rec}}, nil); resp.StatusCode != 202 {
			t.Fatal(resp.StatusCode)
		}
		if got := e.flows()[0].MCP; !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: MCP stored as %+v, want %+v", tc.name, got, tc.want)
		}
	}

	// Files of isolated sites (ADR-0073): only from an Edge, on records of the remote browser,
	// and only known values.
	sum := strings.Repeat("ab", 32)
	good := api.FlowFile{SHA256: sum, Size: 5, Type: "pdf", Outcome: "delivered"}
	for _, tc := range []struct {
		name, where string
		c           *http.Client
		sent        api.FlowFile
		want        *api.FlowFile
	}{
		{"edge", "isolation", e1, good, &good},
		{"edge, not isolated", "edge", e1, good, nil},
		{"device", "isolation", e.client(&c1), good, nil},
		{"unknown outcome", "isolation", e1, api.FlowFile{Outcome: "in\nvoice.pdf"}, nil},
		{"unknown values", "isolation", e1, api.FlowFile{SHA256: "invoice.pdf", Size: -1, Type: "exe", Outcome: "failed"}, &api.FlowFile{Outcome: "failed"}},
	} {
		rec := api.FlowRecord{Start: time.Now(), DeviceID: d1.DeviceID, Where: tc.where, Decision: policy.Decision{Layer: "web"}, File: &tc.sent}
		if resp, _ := e.do(tc.c, "POST", "/v1/flows", api.FlowBatch{Records: []api.FlowRecord{rec}}, nil); resp.StatusCode != 202 {
			t.Fatal(resp.StatusCode)
		}
		if got := e.flows()[0].File; !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: file stored as %+v, want %+v", tc.name, got, tc.want)
		}
	}

	// Revoked edge: every edge route is refused.
	e.adminDo("POST", "/v1/admin/edges/edge-1/revoke", nil, 204)
	e.adminDo("POST", "/v1/admin/edges/nope/revoke", nil, 404)
	for _, path := range []string{"/v1/edge/peers"} {
		if resp, _ := e.do(e1, "GET", path, nil, nil); resp.StatusCode != 403 {
			t.Fatalf("revoked edge %s: %d", path, resp.StatusCode)
		}
	}
	if resp, _ := e.do(e1, "POST", "/v1/decide?device="+d1.DeviceID, ask, nil); resp.StatusCode != 403 {
		t.Fatalf("revoked edge decide: %d", resp.StatusCode)
	}
	var edges []AdminEdge
	_ = json.Unmarshal(e.adminDo("GET", "/v1/admin/edges", nil, 200), &edges)
	if len(edges) != 2 || !edges[0].Revoked || edges[1].Revoked {
		t.Fatalf("edges %+v", edges)
	}
}

func (e *env) flows() []api.FlowRecord {
	e.t.Helper()
	var fb api.FlowBatch
	_ = json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/acme/flows?limit=10000", nil, 200), &fb)
	return fb.Records
}

func TestLongPollCap(t *testing.T) {
	e := newEnv(t)
	_, cert := e.enroll(e.setupTenant(1))
	dev := e.client(&cert)
	resp, _ := e.do(dev, "GET", "/v1/snapshot", nil, nil)
	tag := resp.Header.Get("ETag")
	poll := func() int {
		req, _ := http.NewRequest("GET", e.srv.URL+"/v1/snapshot?wait=3", nil)
		req.Header.Set("If-None-Match", tag)
		r, err := dev.Do(req)
		if err != nil {
			return 0
		}
		r.Body.Close()
		return r.StatusCode
	}
	var wg sync.WaitGroup
	codes := make(chan int, maxLongPollsPerDev)
	for range maxLongPollsPerDev {
		wg.Add(1)
		go func() { defer wg.Done(); codes <- poll() }()
	}
	waitUntil(t, func() bool {
		e.s.polls.mu.Lock()
		defer e.s.polls.mu.Unlock()
		return len(e.s.polls.n) == 1 && e.s.polls.n[firstKey(e.s.polls.n)] == maxLongPollsPerDev
	})
	if got := poll(); got != http.StatusTooManyRequests {
		t.Fatalf("third long-poll: %d", got)
	}
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != http.StatusNotModified {
			t.Fatalf("capped long-poll returned %d", c)
		}
	}
	if got := poll(); got != http.StatusNotModified { // slots released
		t.Fatalf("after release: %d", got)
	}
}

func firstKey(m map[string]int) string {
	for k := range m {
		return k
	}
	return ""
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestFlowRateLimit(t *testing.T) {
	e := newEnv(t)
	_, cert := e.enroll(e.setupTenant(1))
	dev := e.client(&cert)
	recs := make([]api.FlowRecord, 1200)
	for i := range recs {
		recs[i] = api.FlowRecord{Start: time.Now(), Flow: policy.Flow{Protocol: "tcp", DstIP: "9.9.9.9", DstPort: 443}}
	}
	if resp, _ := e.do(dev, "POST", "/v1/flows", api.FlowBatch{Records: recs}, nil); resp.StatusCode != 202 {
		t.Fatal(resp.StatusCode)
	}
	if resp, _ := e.do(dev, "POST", "/v1/flows", api.FlowBatch{Records: recs[:10]}, nil); resp.StatusCode != 202 {
		t.Fatal(resp.StatusCode)
	}
	if n := len(e.flows()); n != DefaultFlowRate {
		t.Fatalf("stored %d records, want %d", n, DefaultFlowRate)
	}
}

func TestRateLimiterWindow(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newRateLimiter(10, time.Minute, func() time.Time { return now })
	tests := []struct {
		advance time.Duration
		key     string
		n, want int
	}{
		{0, "a", 6, 6},
		{0, "a", 6, 4},
		{0, "a", 1, 0},
		{0, "b", 3, 3},
		{59 * time.Second, "a", 1, 0},
		{time.Second, "a", 12, 10}, // new window
	}
	for i, tc := range tests {
		now = now.Add(tc.advance)
		if got := l.take(tc.key, tc.n); got != tc.want {
			t.Errorf("step %d: got %d want %d", i, got, tc.want)
		}
	}
	now = now.Add(2 * time.Minute)
	l.prune()
	if len(l.m) != 0 {
		t.Fatal("prune kept expired windows")
	}
}

func TestSanitizeFlow(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	long := strings.Repeat("a", 1000)
	tests := []struct {
		name       string
		in         api.FlowRecord
		start, end time.Time
	}{
		{"in range", api.FlowRecord{Start: now.Add(-time.Hour), End: now}, now.Add(-time.Hour), now},
		{"ancient", api.FlowRecord{Start: time.Unix(0, 0)}, now.Add(-flowPast), time.Time{}},
		{"future", api.FlowRecord{Start: now.Add(time.Hour), End: now.Add(2 * time.Hour)}, now.Add(flowFuture), now.Add(flowFuture)},
		{"end before start", api.FlowRecord{Start: now, End: now.Add(-time.Hour)}, now, now},
	}
	for _, tc := range tests {
		got := sanitizeFlow(tc.in, now)
		if !got.Start.Equal(tc.start) || !got.End.Equal(tc.end) {
			t.Errorf("%s: start %v end %v", tc.name, got.Start, got.End)
		}
	}
	got := sanitizeFlow(api.FlowRecord{Start: now, BytesIn: 1 << 62, BytesOut: 5, Flow: policy.Flow{Domain: long, App: long}, Decision: policy.Decision{RuleID: long}}, now)
	if got.BytesIn != maxFlowBytes || got.BytesOut != 5 || len(got.Flow.Domain) != maxDomainLen || len(got.Flow.App) != maxStringLen || len(got.Decision.RuleID) != maxRuleIDLen {
		t.Fatalf("bounds: %d %d %d %d", got.BytesIn, len(got.Flow.Domain), len(got.Flow.App), len(got.Decision.RuleID))
	}
}

func TestEdgeSessionsEndpoints(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	since := time.Now().Add(-time.Minute)

	tests := []struct {
		name     string
		inList   bool
		endpoint string
		want     string
	}{
		{"valid ipv4", true, "198.51.100.10:51820", "198.51.100.10:51820"},
		{"valid ipv6 canonicalized", true, "[2001:0db8:0000:0000::1]:51821", "[2001:db8::1]:51821"},
		{"valid ipv4-mapped ipv6 unmapped", true, "[::ffff:198.51.100.20]:51820", "198.51.100.20:51820"},
		{"valid private ipv4", true, "10.20.0.5:51820", "10.20.0.5:51820"},
		{"not in DeviceIDs dropped", false, "198.51.100.11:51820", ""},
		{"ipv4 loopback dropped", true, "127.0.0.1:51820", ""},
		{"ipv6 loopback dropped", true, "[::1]:51820", ""},
		{"ipv4-mapped loopback dropped", true, "[::ffff:127.0.0.1]:51820", ""},
		{"ipv4 unspecified dropped", true, "0.0.0.0:51820", ""},
		{"ipv6 unspecified dropped", true, "[::]:51820", ""},
		{"ipv4 link-local dropped", true, "169.254.1.1:51820", ""},
		{"ipv6 link-local dropped", true, "[fe80::1]:51820", ""},
		{"ipv6 zone dropped", true, "[2001:db8::1%eth0]:51820", ""},
		{"ipv4 multicast dropped", true, "224.0.0.1:51820", ""},
		{"ipv6 multicast dropped", true, "[ff02::1]:51820", ""},
		{"port 0 dropped", true, "198.51.100.12:0", ""},
		{"ipv6 port 0 dropped", true, "[2001:db8::2]:0", ""},
		{"garbage dropped", true, "not-an-endpoint", ""},
		{"empty dropped", true, "", ""},
		{"missing port dropped", true, "198.51.100.13", ""},
	}

	key := e.setupTenant(len(tests) + 2)
	otherDev, _ := e.enroll(key)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-1"}, 201)
	ec := e.edgeCert()
	edge := e.client(&ec)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dev, _ := e.enroll(key)
			ids := []string{dev.DeviceID}
			if !tc.inList {
				// Pre-create a session row without an endpoint so a missing DeviceIDs filter
				// would update it.
				if resp, body := e.do(edge, "POST", "/v1/edge/sessions", EdgeSessions{
					DeviceIDs: []string{dev.DeviceID},
				}, nil); resp.StatusCode != http.StatusNoContent {
					t.Fatalf("seed session: %d %s", resp.StatusCode, body)
				}
				ids = []string{otherDev.DeviceID}
			}
			if resp, body := e.do(edge, "POST", "/v1/edge/sessions", EdgeSessions{
				DeviceIDs: ids,
				Endpoints: map[string]string{dev.DeviceID: tc.endpoint},
			}, nil); resp.StatusCode != http.StatusNoContent {
				t.Fatalf("edge sessions: %d %s", resp.StatusCode, body)
			}
			got, err := e.s.cfg.Store.DeviceEndpoint(ctx, dev.DeviceID, since)
			if err != nil {
				t.Fatalf("DeviceEndpoint: %v", err)
			}
			if got != tc.want {
				t.Fatalf("DeviceEndpoint() = %q, want %q", got, tc.want)
			}
		})
	}

	t.Run("private edge tenant scope", func(t *testing.T) {
		dAcme, _ := e.enroll(key)
		e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "beta", Name: "Beta"}, 201)
		e.adminDo("POST", "/v1/admin/tenants/beta/users", api.AdminUser{ID: "u2", Email: "u2@beta"}, 201)
		e.adminDo("PUT", "/v1/admin/tenants/beta/policy", examplePolicy(), 204)
		var pkBeta api.ProvisioningKey
		_ = json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/beta/provisioning-keys", api.ProvisioningKeyRequest{UserID: "u2", MaxUses: 1}, 201), &pkBeta)
		dBeta, _ := e.enroll(pkBeta.Key)

		auth, err := pki.OpenAuthority(e.dir)
		if err != nil {
			t.Fatal(err)
		}
		c, k, err := auth.Root.IssueServerCert(pki.ServerCertOptions{Kind: pki.KindEdge, ID: "edge-priv", DNSNames: []string{"x"}})
		if err != nil {
			t.Fatal(err)
		}
		cert, err := tls.X509KeyPair(append(c, auth.Root.CertPEM()...), k)
		if err != nil {
			t.Fatal(err)
		}
		privEdge := e.client(&cert)
		e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-priv", TenantID: "acme"}, 201)

		if resp, body := e.do(privEdge, "POST", "/v1/edge/sessions", EdgeSessions{
			DeviceIDs: []string{dAcme.DeviceID, dBeta.DeviceID},
			Endpoints: map[string]string{
				dAcme.DeviceID: "198.51.100.50:51820",
				dBeta.DeviceID: "198.51.100.60:51820",
			},
		}, nil); resp.StatusCode != http.StatusNoContent {
			t.Fatalf("private edge sessions: %d %s", resp.StatusCode, body)
		}
		if got, err := e.s.cfg.Store.DeviceEndpoint(ctx, dAcme.DeviceID, since); err != nil || got != "198.51.100.50:51820" {
			t.Fatalf("own tenant device endpoint = %q err=%v, want 198.51.100.50:51820", got, err)
		}
		if got, err := e.s.cfg.Store.DeviceEndpoint(ctx, dBeta.DeviceID, since); err != nil || got != "" {
			t.Fatalf("other tenant device endpoint = %q err=%v, want empty", got, err)
		}
	})

	t.Run("caps considered entries at maxSessionIDs", func(t *testing.T) {
		n := maxSessionIDs + 5
		ids := make([]string, n)
		eps := make(map[string]string, n)
		for i := range n {
			id := "d-" + strconv.Itoa(i)
			ids[i] = id
			eps[id] = "198.51.100.1:51820"
		}
		got := filterEdgeEndpoints(ids, eps)
		if len(got) != maxSessionIDs {
			t.Fatalf("len(filterEdgeEndpoints) = %d, want %d", len(got), maxSessionIDs)
		}
	})
}

func TestEdgeIPSStatus(t *testing.T) {
	e := newEnv(t)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-1"}, 201)
	ec := e.edgeCert()
	edge := e.client(&ec)

	status := func() api.EdgeStatus {
		t.Helper()
		var st api.AdminStatus
		if err := json.Unmarshal(e.adminDo("GET", "/v1/admin/status", nil, 200), &st); err != nil {
			t.Fatal(err)
		}
		if len(st.Edges) != 1 {
			t.Fatalf("edges = %+v, want 1", st.Edges)
		}
		return st.Edges[0]
	}

	if resp, body := e.do(edge, "POST", "/v1/edge/sessions", EdgeSessions{IPS: "up"}, nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("report up: %d %s", resp.StatusCode, body)
	}
	if got := status(); !got.Reporting || got.IPS != "up" {
		t.Fatalf("status after up = %+v, want reporting=true ips=up", got)
	}

	if resp, body := e.do(edge, "POST", "/v1/edge/sessions", EdgeSessions{IPS: "down"}, nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("report down: %d %s", resp.StatusCode, body)
	}
	if got := status(); got.IPS != "down" {
		t.Fatalf("status after down = %+v, want ips=down", got)
	}

	// Untrusted values are sanitized to empty.
	if resp, body := e.do(edge, "POST", "/v1/edge/sessions", EdgeSessions{IPS: "bogus"}, nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("report bogus: %d %s", resp.StatusCode, body)
	}
	if got := status(); got.IPS != "" {
		t.Fatalf("status after bogus = %+v, want empty ips", got)
	}
	if stored, err := e.s.cfg.Store.EdgeIPSSince(context.Background(), e.s.now().Add(-time.Minute)); err != nil || stored["edge-1"] != "" {
		t.Fatalf("stored ips after bogus = %v (%v), want empty", stored, err)
	}
}

func TestFilterHandshakes(t *testing.T) {
	now := time.Now().Unix()
	got := filterHandshakes([]string{"d1", "d2", "d3"}, map[string]int64{
		"d1":    now - 30,
		"d2":    0,          // never
		"d3":    now + 3600, // in the future
		"ghost": now,        // not reported
	})
	if !maps.Equal(got, map[string]int64{"d1": now - 30}) {
		t.Fatalf("filterHandshakes = %v", got)
	}
	if filterHandshakes([]string{"d1"}, nil) != nil {
		t.Fatal("nil map must give nil")
	}
}

func TestLimitKey(t *testing.T) {
	for remote, want := range map[string]string{
		"203.0.113.7:4000":            "203.0.113.7",
		"[::ffff:203.0.113.7]:4000":   "203.0.113.7",
		"[2001:db8:1:2:3:4:5:6]:4000": "2001:db8:1:2::/64",
		"[2001:db8:1:2:ffff::1]:4000": "2001:db8:1:2::/64",
		"[2001:db8:1:3::1]:4000":      "2001:db8:1:3::/64",
		"[fe80::1%eth0]:4000":         "fe80::/64",
	} {
		if got := limitKey(remote); got != want {
			t.Errorf("limitKey(%q) = %q, want %q", remote, got, want)
		}
	}
}

// TestAdminAuthRateLimit checks ADR-0062: after AdminAuthRate refused credentials from one
// source, every admin request from it gets 429 with Retry-After, the right token included,
// until the window ends. Requests without any credential are not counted.
func TestAdminAuthRateLimit(t *testing.T) {
	var mu sync.Mutex
	now := time.Now()
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	e := newEnvCfg(t, func(c *Config) { c.AdminAuthRate = 3; c.Now = clock })
	get := func(hdr map[string]string) int {
		resp, _ := e.do(e.admin, "GET", "/v1/admin/tenants", nil, hdr)
		if resp.StatusCode == http.StatusTooManyRequests && resp.Header.Get("Retry-After") == "" {
			t.Fatal("429 without Retry-After")
		}
		return resp.StatusCode
	}
	good := map[string]string{"Authorization": "Bearer " + testToken}
	bad := map[string]string{"Authorization": "Bearer wrong-token-0000000000"}
	for range 10 {
		if c := get(nil); c != http.StatusUnauthorized {
			t.Fatalf("no credential: %d, want 401 (not counted)", c)
		}
	}
	if c := get(good); c != http.StatusOK {
		t.Fatalf("right token: %d", c)
	}
	for i := range 3 {
		if c := get(bad); c != http.StatusUnauthorized {
			t.Fatalf("wrong token %d: %d, want 401", i, c)
		}
	}
	if c := get(bad); c != http.StatusTooManyRequests {
		t.Fatalf("wrong token over the limit: %d, want 429", c)
	}
	if c := get(good); c != http.StatusTooManyRequests {
		t.Fatalf("right token over the limit: %d, want 429 (a guess must not be confirmable)", c)
	}
	mu.Lock()
	now = now.Add(time.Minute)
	mu.Unlock()
	if c := get(good); c != http.StatusOK {
		t.Fatalf("right token after the window: %d", c)
	}
}

// TestSignInStartLimit: one source cannot start sign-ins without end, and other sources are
// not affected.
func TestSignInStartLimit(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	l := newRateLimiter(3, time.Minute, func() time.Time { return now })
	s := &Server{signInLimit: l, log: slog.New(slog.DiscardHandler)}
	h := s.limitSignInStart(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusFound) }))
	get := func(remote string) int {
		r := httptest.NewRequest(http.MethodGet, "/v1/auth/oidc/acme/login", nil)
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := range 3 {
		if c := get(fmt.Sprintf("[2001:db8::%d]:1", i+1)); c != http.StatusFound {
			t.Fatalf("start %d: %d", i, c)
		}
	}
	if c := get("[2001:db8::99]:1"); c != http.StatusTooManyRequests {
		t.Fatalf("same /64 over the limit: %d", c)
	}
	if c := get("192.0.2.1:1"); c != http.StatusFound {
		t.Fatalf("other source: %d", c)
	}
	now = now.Add(time.Minute)
	if c := get("[2001:db8::99]:1"); c != http.StatusFound {
		t.Fatalf("next window: %d", c)
	}
}

func TestRateLimiterReserve(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := newRateLimiter(2, time.Minute, func() time.Time { return now })
	r1, ok1 := l.reserve("a")
	_, ok2 := l.reserve("a")
	if _, ok := l.reserve("a"); !ok1 || !ok2 || ok {
		t.Fatal("want exactly two reservations")
	}
	r1()
	r3, ok := l.reserve("a")
	if !ok {
		t.Fatal("released unit not available")
	}
	// A release after the window ended does not add room to the next one.
	now = now.Add(time.Minute)
	l.reserve("a")
	r3()
	l.reserve("a")
	if _, ok := l.reserve("a"); ok {
		t.Fatal("late release counted in the new window")
	}
	if !l.first("log") || l.first("log") {
		t.Fatal("first must be true once per window")
	}
}
