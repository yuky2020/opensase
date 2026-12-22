package controlplane

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/store"
)

// A tenant row without a CA (a create that was interrupted) must not make enrolment wait for
// its own database connection.
func TestEnrollCreatesMissingTenantCA(t *testing.T) {
	e := newEnv(t)
	ctx, st := context.Background(), e.s.cfg.Store
	if err := st.CreateTenant(ctx, store.Tenant{ID: "acme", Name: "Acme"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUser(ctx, store.User{ID: "u1", TenantID: "acme", Email: "u1@acme", Name: "U"}); err != nil {
		t.Fatal(err)
	}
	const key = provisioningKeyPrefix + "one-key"
	h := sha256.Sum256([]byte(key))
	if err := st.CreateProvisioningKey(ctx, store.ProvisioningKey{Hash: h[:], TenantID: "acme", UserID: "u1", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if er, _ := e.enroll(key); er.TenantID != "acme" {
		t.Fatalf("enrolled into %q", er.TenantID)
	}
	if d := time.Since(began); d > 10*time.Second {
		t.Fatalf("enrolment took %v", d)
	}
}

// The deadline of a route must be adjustable behind the audit middleware.
func TestStatusWriterUnwraps(t *testing.T) {
	got := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		got <- http.NewResponseController(&statusWriter{ResponseWriter: w}).SetWriteDeadline(time.Now().Add(time.Minute))
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL) //nolint:noctx // test server
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if err := <-got; err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
}

func TestSlowExportDelaysOnlyItself(t *testing.T) {
	release := make(chan struct{})
	free := sync.OnceFunc(func() { close(release) })
	got := make(chan string, 8)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		got <- r.URL.Path
		if r.URL.Path == "/slow" {
			<-release
		}
	}))
	defer ts.Close()
	defer free()
	e := newEnv(t)
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	e.s.exportRootCAs = pool
	e.s.exportGuard = func(netip.Addr) error { return nil }
	ctx := context.Background()
	for _, name := range []string{"slow", "fast"} {
		if err := e.s.cfg.Store.CreateTenant(ctx, store.Tenant{ID: name, Name: name}); err != nil {
			t.Fatal(err)
		}
		if err := e.s.cfg.Store.CreateExportDestination(ctx, store.ExportDestination{
			ID: "exp_" + name, TenantID: name, Name: "SIEM", Kind: api.ExportKindWebhook,
			Streams: []string{api.ExportStreamFlows}, Enabled: true, URL: ts.URL + "/" + name,
			CreatedAt: time.Now(), UpdatedAt: time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
	}
	flow := func(tenant string) {
		t.Helper()
		if err := e.s.cfg.Store.InsertFlows(ctx, tenant, []api.FlowRecord{{Start: time.Now(), Where: "edge", DeviceID: "d1",
			Flow: policy.Flow{Protocol: "tcp", DstIP: "1.1.1.1", DstPort: 443}}}); err != nil {
			t.Fatal(err)
		}
	}
	next := func() string {
		t.Helper()
		select {
		case p := <-got:
			return p
		case <-time.After(10 * time.Second):
			t.Fatal("no delivery")
			return ""
		}
	}
	var wg sync.WaitGroup
	flow("slow")
	e.s.shipAll(ctx, &wg)
	if p := next(); p != "/slow" {
		t.Fatalf("first delivery %q", p)
	}
	// The slow destination still holds its request: the other tenant is served, and the slow
	// one is not started twice.
	flow("fast")
	e.s.shipAll(ctx, &wg)
	if p := next(); p != "/fast" {
		t.Fatalf("delivery while the other destination hangs: %q", p)
	}
	free()
	wg.Wait()
	if len(got) != 0 {
		t.Fatalf("extra delivery to %q", <-got)
	}
}

func TestExportSlots(t *testing.T) {
	e := newExportShipper()
	if !e.start("a1", "a") || !e.start("a2", "a") {
		t.Fatal("a tenant must get its slots")
	}
	if e.start("a1", "a") || e.start("a3", "a") {
		t.Fatal("same destination twice, or a third one of one tenant")
	}
	if !e.start("b1", "b") {
		t.Fatal("another tenant must get a slot")
	}
	e.done("a1")
	if !e.start("a3", "a") {
		t.Fatal("a finished destination must give its slot back")
	}
}

func TestExperienceBoundedMemory(t *testing.T) {
	g := expGroups{}
	const n = 200_000
	at := time.Unix(1_800_000_000, 0).UTC()
	for i := range n {
		r := store.ExperienceRow{DeviceID: "d1"}
		r.EdgeID, r.At, r.LossPct = "edge-1", at.Add(time.Duration(i)*time.Second), 2
		r.RTTms = float64(i%1000) + 1
		g.add(r)
	}
	if kept := len(g[expGroupKey{"d1", "edge-1"}].rtt.v); kept > expMaxValues {
		t.Fatalf("kept %d values", kept)
	}
	s := g.summaries()
	if len(s) != 1 || s[0].Samples != n || s[0].LossPct != 2 || !s[0].Last.Equal(at.Add((n-1)*time.Second)) || s[0].DNSp50 != 0 {
		t.Fatalf("summary %+v", s)
	}
	if math.Abs(s[0].RTTp50-500) > 25 || math.Abs(s[0].RTTp95-950) > 25 {
		t.Fatalf("percentiles p50 %v p95 %v, want about 500 and 950", s[0].RTTp50, s[0].RTTp95)
	}
}
