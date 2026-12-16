package controlplane

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/categories"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/store"
)

var riskNow = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func zipOf(t *testing.T, body string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, _ := zw.Create("domain-names.txt")
	_, _ = w.Write([]byte(body))
	_ = zw.Close()
	return b.Bytes()
}

func gzOf(body string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(body))
	_ = w.Close()
	return b.Bytes()
}

// riskSource serves NRD zips for the given days (others 404) and a CrUX list.
type riskSource struct {
	srv      *httptest.Server
	nrdHits  atomic.Int32
	cruxHits atomic.Int32
}

func newRiskSource(t *testing.T, days map[string]string, crux string) *riskSource {
	t.Helper()
	rs := &riskSource{}
	rs.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/nrd/"):
			rs.nrdHits.Add(1)
			for day, body := range days {
				if r.URL.Path == "/nrd/"+nrdFile(day)+"/nrd" {
					_, _ = w.Write(zipOf(t, body))
					return
				}
			}
			http.NotFound(w, r)
		case r.URL.Path == "/crux.csv.gz":
			rs.cruxHits.Add(1)
			if crux == "" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(gzOf(crux))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(rs.srv.Close)
	return rs
}

func riskEnv(t *testing.T, src *riskSource) *env {
	t.Helper()
	e := newEnvCfg(t, func(c *Config) {
		c.ListClient = src.srv.Client()
		c.NRDURL = src.srv.URL + "/nrd/{file}/nrd"
		c.PopularURL = src.srv.URL + "/crux.csv.gz"
		c.ControlURL = "https://cp.corp.example:9443"
	})
	e.s.now = func() time.Time { return riskNow }
	file := filepath.Join(t.TempDir(), "categories.tar.gz")
	if err := os.WriteFile(file, testCategoryArchive(t), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.s.loadCategoryFile(file); err != nil {
		t.Fatal(err)
	}
	return e
}

func edgeDB(t *testing.T, e *env) *categories.DB {
	t.Helper()
	st := e.s.edgeCats.Load()
	if st == nil {
		t.Fatal("no categories served")
	}
	return st.db
}

func TestRiskListsBuild(t *testing.T) {
	src := newRiskSource(t, map[string]string{
		"2026-12-14": "fresh-phish.com\n",
		"2026-12-13": "new-shop.net\n",
	}, "origin,rank\nhttps://www.popular.example,1000\n")
	e := riskEnv(t, src)
	ctx := context.Background()
	// A tenant custom list: its domains must not count as known.
	e.s.lists.entries["t-acme-mine"] = &listEntry{cat: mustCat(t, "t-acme-mine", "custom.example"), fetched: riskNow}
	if err := e.s.downloadRiskLists(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.reloadRisk(ctx); err != nil {
		t.Fatal(err)
	}
	db := edgeDB(t, e)
	for host, want := range map[string]string{
		"www.fresh-phish.com": "newly-registered",
		"new-shop.net":        "newly-registered",
	} {
		if got, ok := db.Lookup(host, []string{"newly-registered"}); !ok || got != want {
			t.Errorf("%s: %q %v", host, got, ok)
		}
	}
	for host, want := range map[string]bool{
		"api.popular.example": false, // popular, subdomain
		"casino.example":      false, // in UT1
		"school.example":      false, // UT1 allow list counts as known
		"fresh-phish.com":     false, // newly registered is known (as newly registered)
		"www.microsoft.com":   false, // built-in infrastructure list
		"custom.example":      true,  // tenant lists are not shared knowledge
		"random-site.test":    true,
	} {
		if _, ok := db.Lookup(host, []string{"unknown"}); ok != want {
			t.Errorf("unknown(%s) = %v, want %v", host, ok, want)
		}
	}
	days, _ := e.s.cfg.Store.RiskListDays(ctx, riskNRD)
	if !slices.Equal(days, []string{"2026-12-13", "2026-12-14"}) {
		t.Errorf("stored NRD days %v", days)
	}
	// A second run downloads nothing new: stored days are skipped, 404 days retried.
	before := src.nrdHits.Load()
	if err := e.s.downloadRiskLists(ctx); err != nil {
		t.Fatal(err)
	}
	if got := src.nrdHits.Load() - before; got != nrdFreeDays-2 {
		t.Errorf("second run fetched %d NRD days, want %d", got, nrdFreeDays-2)
	}
	if src.cruxHits.Load() != 1 {
		t.Errorf("CrUX fetched %d times, want 1 (weekly)", src.cruxHits.Load())
	}
}

func mustCat(t *testing.T, name string, domains ...string) *categories.Category {
	t.Helper()
	c, err := categories.NewCategory(name, name, "black", domains)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestRiskListsNoPopular: without the popular list there is no "unknown" category (it would
// match almost every site); newly-registered is still served.
func TestRiskListsNoPopular(t *testing.T) {
	src := newRiskSource(t, map[string]string{"2026-12-14": "fresh-phish.com\n"}, "")
	e := riskEnv(t, src)
	ctx := context.Background()
	if err := e.s.downloadRiskLists(ctx); err == nil {
		t.Error("missing popular list not reported")
	}
	if _, err := e.s.reloadRisk(ctx); err != nil {
		t.Fatal(err)
	}
	db := edgeDB(t, e)
	if _, ok := db.Get("unknown"); ok {
		t.Error("unknown served without the popular list")
	}
	if _, ok := db.Lookup("fresh-phish.com", []string{"newly-registered"}); !ok {
		t.Error("newly-registered not served")
	}
}

// TestRiskListsWindow: NRD days older than 30 days are pruned and not served.
func TestRiskListsWindow(t *testing.T) {
	src := newRiskSource(t, nil, "origin,rank\nhttps://www.popular.example,1000\n")
	e := riskEnv(t, src)
	ctx := context.Background()
	st := e.s.cfg.Store
	for day, d := range map[string]string{"2026-11-10": "old.example", "2026-11-20": "recent.example"} {
		if err := st.PutRiskList(ctx, store.RiskList{Name: riskNRD, Day: day, Hashes: categories.HashDomains([]string{d}), FetchedAt: riskNow}); err != nil {
			t.Fatal(err)
		}
	}
	_ = e.s.downloadRiskLists(ctx)
	if _, err := e.s.reloadRisk(ctx); err != nil {
		t.Fatal(err)
	}
	days, _ := st.RiskListDays(ctx, riskNRD)
	if slices.Contains(days, "2026-11-10") || !slices.Contains(days, "2026-11-20") {
		t.Errorf("days after prune %v", days)
	}
	db := edgeDB(t, e)
	if _, ok := db.Lookup("old.example", []string{"newly-registered"}); ok {
		t.Error("expired day served")
	}
	if _, ok := db.Lookup("recent.example", []string{"newly-registered"}); !ok {
		t.Error("day inside the window not served")
	}
}

// TestRiskListsReplicasAgree: the served version depends only on the Store, so replicas that
// read the same Store serve the same data (same ETag).
func TestRiskListsReplicasAgree(t *testing.T) {
	src := newRiskSource(t, map[string]string{"2026-12-14": "fresh-phish.com\n"}, "origin,rank\nhttps://www.popular.example,1000\n")
	e := riskEnv(t, src)
	ctx := context.Background()
	if err := e.s.downloadRiskLists(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.reloadRisk(ctx); err != nil {
		t.Fatal(err)
	}
	v1 := e.s.edgeCats.Load().version
	e.s.risk = newRiskState() // a fresh replica on the same Store
	changed, err := e.s.reloadRisk(ctx)
	if err != nil || !changed {
		t.Fatalf("reload: %v %v", changed, err)
	}
	if v2 := e.s.edgeCats.Load().version; v2 != v1 {
		t.Errorf("versions differ: %s vs %s", v1, v2)
	}
	if changed, _ := e.s.reloadRisk(ctx); changed {
		t.Error("unchanged Store reported as changed")
	}
}

// TestRiskListsPublicOnly: the default client refuses non-public addresses for these URLs too.
func TestRiskListsPublicOnly(t *testing.T) {
	src := newRiskSource(t, map[string]string{"2026-12-14": "fresh-phish.com\n"}, "origin,rank\nhttps://www.popular.example,1000\n")
	e := riskEnv(t, src)
	e.s.listClient = publicListClient()
	if err := e.s.downloadRiskLists(context.Background()); err == nil || !strings.Contains(err.Error(), "non-public") {
		t.Fatalf("err %v", err)
	}
	if days, _ := e.s.cfg.Store.RiskListDays(context.Background(), riskNRD); len(days) != 0 {
		t.Errorf("stored %v", days)
	}
}

func TestValidateRiskCategories(t *testing.T) {
	src := newRiskSource(t, nil, "")
	e := riskEnv(t, src)
	e.setupTenant(1)
	tp := examplePolicy()
	tp.Categories = []string{"gambling", "newly-registered", "unknown"}
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", tp, 204)
	tp.Categories = []string{"isolate-me"}
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", tp, 400)
}

// TestSnapshotUnknownExemptHosts: when a tenant blocks "unknown", the snapshot's DNS allow
// domains carry the Control Plane, Edge and identity provider hosts (not the stored policy).
func TestSnapshotUnknownExemptHosts(t *testing.T) {
	src := newRiskSource(t, nil, "")
	e := riskEnv(t, src)
	e.s.cfg.Edges = append(e.s.cfg.Edges, api.EdgeInfo{ID: "edge-2", SessionURL: "https://edge2.corp.example:8443", WGEndpoint: "198.51.100.9:51820"})
	key := e.setupTenant(1)
	ctx := context.Background()
	if err := e.s.cfg.Store.PutTenantOIDC(ctx, store.TenantOIDC{TenantID: "acme", Issuer: "https://login.idp.example/acme", ClientID: "c", UpdatedAt: riskNow}); err != nil {
		t.Fatal(err)
	}
	tp := examplePolicy()
	tp.Categories = []string{"unknown"}
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", tp, 204)
	_, cert := e.enroll(key)
	dev := e.client(&cert)
	resp, body := e.do(dev, "GET", "/v1/snapshot", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("snapshot %d", resp.StatusCode)
	}
	var envl policy.Envelope
	_ = json.Unmarshal(body, &envl)
	snap, err := policy.Verify(&envl, e.keys)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"cp.corp.example", "edge2.corp.example", "login.idp.example"} {
		if !slices.Contains(snap.DNS.AllowDomains, h) {
			t.Errorf("snapshot allow domains %v lack %s", snap.DNS.AllowDomains, h)
		}
	}
	if slices.Contains(snap.DNS.AllowDomains, "198.51.100.9") {
		t.Error("an address in allow domains")
	}
	stored, _ := e.s.tenantPolicy(ctx, "acme")
	if slices.Contains(stored.DNS.AllowDomains, "cp.corp.example") {
		t.Error("exempt hosts written to the stored policy")
	}
	// Without "unknown", nothing is added.
	tp.Categories = []string{"gambling"}
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", tp, 204)
	_, body = e.do(dev, "GET", "/v1/snapshot", nil, nil)
	_ = json.Unmarshal(body, &envl)
	snap, _ = policy.Verify(&envl, e.keys)
	if slices.Contains(snap.DNS.AllowDomains, "cp.corp.example") {
		t.Error("exempt hosts without unknown")
	}
}

// TestCatalogRiskCategories: the admin catalogue lists the two risk categories, with whether
// their data is loaded, so the console can offer them and warn while they are empty.
func TestCatalogRiskCategories(t *testing.T) {
	src := newRiskSource(t, map[string]string{"2026-12-14": "fresh-phish.com\nnew-shop.net\n"}, "origin,rank\nhttps://www.popular.example,1000\n")
	e := riskEnv(t, src)
	catalog := func() map[string]api.WebCategory {
		var c api.CategoryCatalog
		_ = json.Unmarshal(e.adminDo("GET", "/v1/admin/categories", nil, 200), &c)
		out := map[string]api.WebCategory{}
		for _, wc := range c.Categories {
			out[wc.Name] = wc
		}
		return out
	}
	before := catalog()
	nrd, unk := before["newly-registered"], before["unknown"]
	if nrd.Type != "black" || nrd.Domains != 0 || !strings.Contains(nrd.Description, "not downloaded yet") {
		t.Errorf("newly-registered before download: %+v", nrd)
	}
	if unk.Type != categories.TypeKnown || unk.Domains != 0 || !strings.Contains(unk.Description, "not downloaded yet") {
		t.Errorf("unknown before download: %+v", unk)
	}
	ctx := context.Background()
	if err := e.s.downloadRiskLists(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.reloadRisk(ctx); err != nil {
		t.Fatal(err)
	}
	after := catalog()
	nrd, unk = after["newly-registered"], after["unknown"]
	if nrd.Domains != 2 || !strings.Contains(nrd.Description, "2026-12-14") {
		t.Errorf("newly-registered after download: %+v", nrd)
	}
	if unk.Domains == 0 || strings.Contains(unk.Description, "not downloaded yet") {
		t.Errorf("unknown after download: %+v", unk)
	}
}
