package controlplane

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/store"
)

type searchEnv struct {
	*env
	now    time.Time
	viewer string // token of a viewer of acme
	device string // of ana, in acme
	other  string // a device of the tenant beta
}

func newSearchEnv(t *testing.T) *searchEnv {
	t.Helper()
	se := &searchEnv{now: time.Unix(1_790_000_000, 0)}
	se.env = newEnvCfg(t, func(c *Config) { c.Now = func() time.Time { return se.now } })
	e := se.env
	device := map[string]string{}
	for _, tn := range []string{"acme", "beta"} {
		e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: tn, Name: tn}, 201)
		e.adminDo("POST", "/v1/admin/tenants/"+tn+"/users", api.AdminUser{ID: "u-" + tn, Email: "ana@" + tn + ".example"}, 201)
		var k api.ProvisioningKey
		_ = json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/"+tn+"/provisioning-keys", api.ProvisioningKeyRequest{UserID: "u-" + tn}, 201), &k)
		er, _ := e.enroll(k.Key)
		device[tn] = er.DeviceID
		var recs []api.FlowRecord
		for i := range 150 {
			r := api.FlowRecord{
				Start: se.now.Add(-time.Duration(i) * time.Minute), DeviceID: er.DeviceID, Where: "edge",
				Flow: policy.Flow{Domain: "www.example.com"}, Decision: policy.Decision{Action: policy.ActionAllow},
			}
			if i%10 == 0 {
				r.Decision = policy.Decision{Action: policy.ActionBlock, RuleID: "dlp:card"}
			}
			recs = append(recs, r)
		}
		if err := e.s.cfg.Store.InsertFlows(context.Background(), tn, recs); err != nil {
			t.Fatal(err)
		}
	}
	se.device, se.other = device["acme"], device["beta"]
	var tok api.AdminTokenCreated
	_ = json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/admin-tokens", api.AdminTokenRequest{Name: "v", Role: api.TenantRoleViewer}, 201), &tok)
	se.viewer = tok.Token
	return se
}

// get calls a route of the tenant acme as its viewer.
func (e *searchEnv) get(path string, want int, out any) *http.Response {
	e.t.Helper()
	resp, b := e.do(e.admin, "GET", "/v1/admin/tenants/acme/flows/"+path, nil, map[string]string{"Authorization": "Bearer " + e.viewer})
	if resp.StatusCode != want {
		e.t.Fatalf("%s: status %d, want %d: %s", path, resp.StatusCode, want, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			e.t.Fatal(err)
		}
	}
	return resp
}

func unix(sec int64) string { return strconv.FormatInt(sec, 10) }

// audits returns the audited searches of acme, newest first.
func (e *searchEnv) audits() []string {
	e.t.Helper()
	es, err := e.s.cfg.Store.ListAudit(context.Background(), store.AuditFilter{TenantID: "acme"})
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, a := range es {
		if strings.Contains(a.Path, "/flows/") {
			if a.Method != "GET" || a.Status != 200 || !strings.HasPrefix(a.Actor, "token:") {
				e.t.Fatalf("audit entry %+v", a)
			}
			out = append(out, a.Path)
		}
	}
	return out
}

func TestFlowSearchPagesAndCounts(t *testing.T) {
	t.Parallel()
	e := newSearchEnv(t)
	var p1, p2 api.FlowPage
	e.get("search?domain=Example.com", 200, &p1)
	if len(p1.Records) != 100 || p1.Next == "" || !p1.CompleteFrom.IsZero() {
		t.Fatalf("first page: %d records, next %q", len(p1.Records), p1.Next)
	}
	e.get("search?domain=example.com&after="+url.QueryEscape(p1.Next), 200, &p2)
	if len(p2.Records) != 50 || p2.Next != "" {
		t.Fatalf("second page: %d records, next %q", len(p2.Records), p2.Next)
	}
	for _, r := range append(p1.Records, p2.Records...) {
		if r.DeviceID != e.device {
			t.Fatalf("record of device %s", r.DeviceID)
		}
	}
	var c api.FlowCounts
	e.get("counts", 200, &c)
	if c.Blocked != 15 || c.Kinds[api.FlowKindDLP] != 15 || len(c.Kinds) != 1 {
		t.Fatalf("counts %+v", c)
	}
	var blocked api.FlowPage
	e.get("search?blocked=true&kind=any", 200, &blocked)
	if len(blocked.Records) != 15 {
		t.Fatalf("%d blocked", len(blocked.Records))
	}
	if got := e.audits(); len(got) != 0 {
		t.Fatalf("a search about nobody was audited: %v", got)
	}
}

func TestFlowSearchRefusals(t *testing.T) {
	t.Parallel()
	e := newSearchEnv(t)
	for path, want := range map[string]int{
		"search?since=yesterday":             400,
		"search?since=-5":                    400,
		"search?since=200&until=100":         400,
		"search?blocked=1":                   400,
		"search?kind=virus":                  400,
		"search?after=x":                     400,
		"search?after=5-0":                   400,
		"search?dommain=a.com":               400, // a misspelled filter must not widen the search
		"search?domain=a.com&domain=b.com":   400,
		"search?domain=https://a.com/x":      400,
		"counts?blocked=true":                400,
		"search?device=" + e.other:           404,
		"search?device=missing":              404,
		"search?user=u-beta":                 404,
		"counts?user=u-beta":                 404,
		"search?user=u-acme":                 200,
		"search?domain=*.example.com":        200,
		"search?domain=b%C3%BCcher.example.": 200,
	} {
		e.get(path, want, nil)
	}
	for _, route := range []string{"search", "counts"} {
		resp, _ := e.do(e.admin, "GET", "/v1/admin/tenants/beta/flows/"+route, nil, map[string]string{"Authorization": "Bearer " + e.viewer})
		if resp.StatusCode != 404 {
			t.Fatalf("%s of another tenant: %d", route, resp.StatusCode)
		}
		if resp, _ := e.do(e.admin, "GET", "/v1/admin/tenants/acme/flows/"+route, nil, nil); resp.StatusCode != 401 {
			t.Fatalf("%s without a token: %d", route, resp.StatusCode)
		}
	}
}

func TestFlowSearchAudit(t *testing.T) {
	t.Parallel()
	e := newSearchEnv(t)
	since := e.now.Add(-time.Hour).Unix()
	q := func(extra string, since int64) string {
		return "search?domain=example.com&since=" + unix(since) + extra
	}
	step := func(path string, want int) {
		t.Helper()
		e.get(path, 200, nil)
		if got := e.audits(); len(got) != want {
			t.Fatalf("after %s: %d entries, want %d: %v", path, len(got), want, got)
		}
	}
	step(q("&device="+e.device, since), 1)
	got := e.audits()[0]
	wantPath := "/v1/admin/tenants/acme/flows/search?device=" + e.device + "&since=" + url.QueryEscape(time.Unix(since, 0).UTC().Format(time.RFC3339))
	if got != wantPath || strings.Contains(got, "example.com") {
		t.Fatalf("audited %q, want %q", got, wantPath)
	}
	step(q("&device="+e.device, since+60), 1)                // a refresh: the period moved forward
	step("counts?device="+e.device+"&since="+unix(since), 1) // same person, same period
	step(q("&device="+e.device, since-3600), 2)              // longer period
	step(q("&user=u-acme", since), 3)                        // another subject
	step(q("&user=u-acme&until="+unix(since+10), since), 3)  // part of the audited period
	e.now = e.now.Add(flowSearchAuditEvery)
	step(q("&user=u-acme", since), 4) // audited again after a while
	e.s.flowSearch.prune(e.now.Add(flowSearchAuditEvery))
	if n := len(e.s.flowSearch.audited); n != 0 {
		t.Fatalf("%d entries left after prune", n)
	}
}

func TestFlowSearchLimit(t *testing.T) {
	t.Parallel()
	e := newSearchEnv(t)
	var id api.AdminIdentity
	_, b := e.do(e.admin, "GET", "/v1/admin/whoami", nil, map[string]string{"Authorization": "Bearer " + e.viewer})
	_ = json.Unmarshal(b, &id)
	actor := "token:" + id.TokenID
	for range flowSearchPerAdmin {
		if !e.s.flowSearch.begin(actor) {
			t.Fatal("slot refused")
		}
	}
	if resp := e.get("search", 429, nil); resp.Header.Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	e.adminDo("GET", "/v1/admin/tenants/acme/flows/counts", nil, 200) // another admin is not held up
	e.s.flowSearch.end(actor)
	e.get("search", 200, nil)
	e.get("search", 200, nil) // the slot was given back
}
