package controlplane

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/geoip"
	"github.com/yuky2020/opensase/pkg/policy"
)

const (
	testCountryCSV = "198.51.100.0,198.51.100.255,RU\n192.0.2.0,192.0.2.255,IT\n2001:db8:2::,2001:db8:2::ff,RU\n"
	testASNCSV     = "198.51.100.0,198.51.100.255,4134,\"Chinanet, Inc.\"\n192.0.2.0,192.0.2.255,3269,\"Telecom Italia\"\n"
)

func loadTestGeo(t *testing.T, s *Server, at time.Time) {
	t.Helper()
	cc, err := geoip.ParseCountry(strings.NewReader(testCountryCSV))
	if err != nil {
		t.Fatal(err)
	}
	asn, err := geoip.ParseASN(strings.NewReader(testASNCSV))
	if err != nil {
		t.Fatal(err)
	}
	cc.LoadedAt = at
	asn.LoadedAt = at
	s.setGeo(cc, asn)
}

func TestFillGeo(t *testing.T) {
	e := newEnv(t)

	// Without loaded data: GeoKnown is true (fail open) and device-sent values are cleared.
	f := policy.Flow{DstIP: "198.51.100.10", DstCountry: "RU", DstASN: 4134}
	e.s.fillGeo(&f)
	if !f.GeoKnown || f.DstCountry != "" || f.DstASN != 0 {
		t.Fatalf("without data: got %+v, want GeoKnown=true empty geo", f)
	}

	loadTestGeo(t, e.s, e.s.now())

	tests := []struct {
		name    string
		in      policy.Flow
		wantCC  string
		wantASN uint32
	}{
		{"known v4 overwrites spoofed values", policy.Flow{DstIP: "198.51.100.10", DstCountry: "IT", DstASN: 999}, "RU", 4134},
		{"known v6", policy.Flow{DstIP: "2001:db8:2::5"}, "RU", 0},
		{"unknown ip clears spoofed values", policy.Flow{DstIP: "203.0.113.5", DstCountry: "RU", DstASN: 4134}, "", 0},
		{"invalid ip clears values", policy.Flow{DstIP: "not-an-ip", DstCountry: "RU", DstASN: 4134}, "", 0},
		{"empty ip clears values", policy.Flow{DstCountry: "RU", DstASN: 4134}, "", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fl := tc.in
			e.s.fillGeo(&fl)
			if !fl.GeoKnown || fl.DstCountry != tc.wantCC || fl.DstASN != tc.wantASN {
				t.Errorf("fillGeo = %+v, want GeoKnown=true cc=%q asn=%d", fl, tc.wantCC, tc.wantASN)
			}
		})
	}
}

func TestGeoDecidePolicyTestAndFlowTagging(t *testing.T) {
	e := newEnv(t)
	key := e.setupTenant(1)
	tp := examplePolicy()
	tp.Rules = append([]policy.Rule{
		{ID: "block-ru", Priority: 1, Action: policy.ActionBlock, Log: true, Match: policy.Match{Countries: []string{"RU"}}},
		{ID: "block-asn", Priority: 2, Action: policy.ActionBlock, Log: true, Match: policy.Match{ASNs: []uint32{3269}}},
	}, tp.Rules...)
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", tp, 204)
	er, cert := e.enroll(key)
	dev := e.client(&cert)

	// Without geo data loaded: fail open (allowed by default).
	resp, body := e.do(dev, "POST", "/v1/decide", api.DecideRequest{
		Flow: policy.Flow{Protocol: "tcp", DstIP: "198.51.100.10", DstPort: 443, DstCountry: "RU"},
	}, nil)
	var dr api.DecideResponse
	_ = json.Unmarshal(body, &dr)
	if resp.StatusCode != http.StatusOK || dr.Decision.Action != policy.ActionAllow {
		t.Fatalf("without data decide = %d %+v, want allow", resp.StatusCode, dr)
	}

	// Load geo data: decide blocks RU even when the device spoofs DstCountry="US".
	loadTestGeo(t, e.s, e.s.now())
	resp, body = e.do(dev, "POST", "/v1/decide", api.DecideRequest{
		Flow: policy.Flow{Protocol: "tcp", DstIP: "198.51.100.10", DstPort: 443, DstCountry: "US", DstASN: 1},
	}, nil)
	_ = json.Unmarshal(body, &dr)
	if resp.StatusCode != http.StatusOK || dr.Decision.Action != policy.ActionBlock || dr.Decision.RuleID != "block-ru" {
		t.Fatalf("decide RU = %d %+v, want block-ru", resp.StatusCode, dr)
	}

	// Policy test evaluates country/ASN rules and overwrites caller-supplied values.
	var ptr api.PolicyTestResult
	_ = json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/policy-test", api.PolicyTestRequest{
		DeviceID: er.DeviceID,
		Edge:     true,
		Flow:     policy.Flow{Protocol: "tcp", DstIP: "192.0.2.5", DstPort: 443, DstCountry: "US", DstASN: 1},
	}, 200), &ptr)
	if ptr.Decision.Action != policy.ActionBlock || ptr.Decision.RuleID != "block-asn" {
		t.Fatalf("policy-test ASN = %+v, want block-asn", ptr)
	}

	// Flow tagging: POST /v1/flows sets rec.Country from CP data and overwrites spoofed values.
	now := time.Now()
	batch := api.FlowBatch{Records: []api.FlowRecord{
		{Start: now, Flow: policy.Flow{Protocol: "tcp", DstIP: "198.51.100.50", DstPort: 443}, Country: "US"},
		{Start: now, Flow: policy.Flow{Protocol: "tcp", DstIP: "192.0.2.50", DstPort: 443}},
		{Start: now, Flow: policy.Flow{Protocol: "tcp", DstIP: "203.0.113.50", DstPort: 443}, Country: "RU"},
	}}
	if resp, b := e.do(dev, "POST", "/v1/flows", batch, nil); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("flows %d %s", resp.StatusCode, b)
	}
	got := map[string]string{}
	for _, r := range e.flows() {
		if r.Where == "device" {
			got[r.Flow.DstIP] = r.Country
		}
	}
	if got["198.51.100.50"] != "RU" || got["192.0.2.50"] != "IT" || got["203.0.113.50"] != "" {
		t.Fatalf("tagged countries = %v", got)
	}
}

func TestEdgeGeoEndpoint(t *testing.T) {
	e := newEnv(t)
	key := e.setupTenant(1)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-1"}, 201)
	ec := e.edgeCert()
	edge := e.client(&ec)

	// 404 when no geo data is loaded.
	if resp, _ := e.do(edge, "GET", "/v1/edge/geo?countries=RU", nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("without data: status %d, want 404", resp.StatusCode)
	}

	// Device certificate is refused (Edge certificate required).
	_, dcert := e.enroll(key)
	if resp, _ := e.do(e.client(&dcert), "GET", "/v1/edge/geo?countries=RU", nil, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("device cert: status %d, want 403", resp.StatusCode)
	}

	loadTestGeo(t, e.s, e.s.now())

	// Query validation.
	tooManyCC := make([]string, maxEdgeGeoCountries+1)
	for i := range tooManyCC {
		tooManyCC[i] = "RU"
	}
	tooManyASN := make([]string, maxEdgeGeoASNs+1)
	for i := range tooManyASN {
		tooManyASN[i] = strconv.Itoa(i + 1)
	}
	badQueries := []struct {
		name  string
		query string
	}{
		{"empty query", ""},
		{"lowercase country", "countries=ru"},
		{"three-letter country", "countries=RUS"},
		{"empty country item", "countries=RU,"},
		{"too many countries", "countries=" + strings.Join(tooManyCC, ",")},
		{"asn zero", "asns=0"},
		{"non-numeric asn", "asns=abc"},
		{"overflow asn", "asns=4294967296"},
		{"too many asns", "asns=" + strings.Join(tooManyASN, ",")},
	}
	for _, tc := range badQueries {
		t.Run(tc.name, func(t *testing.T) {
			path := "/v1/edge/geo"
			if tc.query != "" {
				path += "?" + tc.query
			}
			if resp, body := e.do(edge, "GET", path, nil, nil); resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s: status %d (%s), want 400", tc.name, resp.StatusCode, body)
			}
		})
	}

	// Valid request returns JSON subset + ETag; If-None-Match returns 304.
	resp, body := e.do(edge, "GET", "/v1/edge/geo?countries=RU,KP&asns=4134", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("edge geo: status %d %s", resp.StatusCode, body)
	}
	tag := resp.Header.Get("ETag")
	if tag == "" {
		t.Fatal("missing ETag header")
	}
	sub, err := geoip.ParseSubset(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("ParseSubset: %v", err)
	}
	if tag != `"`+sub.Version+`"` {
		t.Errorf("ETag = %q, want %q", tag, `"`+sub.Version+`"`)
	}
	if cc, asn := sub.Lookup(netip.MustParseAddr("198.51.100.1")); cc != "RU" || asn != 4134 {
		t.Errorf("RU lookup = (%q, %d), want (RU, 4134)", cc, asn)
	}
	if cc, asn := sub.Lookup(netip.MustParseAddr("192.0.2.1")); cc != "" || asn != 0 {
		t.Errorf("IT lookup = (%q, %d), want empty", cc, asn)
	}

	if r304, _ := e.do(edge, "GET", "/v1/edge/geo?countries=KP,RU&asns=4134", nil, map[string]string{"If-None-Match": tag}); r304.StatusCode != http.StatusNotModified {
		t.Fatalf("If-None-Match: status %d, want 304", r304.StatusCode)
	}

	// Explicit gzip encoding verification.
	rawClient := e.client(&ec)
	rawClient.Transport.(*http.Transport).DisableCompression = true
	gzResp, gzBody := e.do(rawClient, "GET", "/v1/edge/geo?countries=RU", nil, map[string]string{"Accept-Encoding": "gzip"})
	if gzResp.StatusCode != http.StatusOK || gzResp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("gzip response: status=%d encoding=%q", gzResp.StatusCode, gzResp.Header.Get("Content-Encoding"))
	}
	gr, err := gzip.NewReader(bytes.NewReader(gzBody))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gr.Close()
	if _, err := geoip.ParseSubset(gr); err != nil {
		t.Fatalf("ParseSubset from gzip: %v", err)
	}
}

func TestGeoRefreshMonthFallbackAndAge(t *testing.T) {
	now := time.Date(2026, 3, 31, 12, 0, 0, 0, time.UTC)
	var failASN atomic.Bool
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/country-2026-03.csv.gz":
			w.WriteHeader(http.StatusNotFound)
		case "/country-2026-02.csv.gz":
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte(testCountryCSV))
			_ = gz.Close()
		case "/asn-2026-03.csv":
			if failASN.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(testASNCSV))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer src.Close()

	e := newEnvCfg(t, func(c *Config) {
		c.Now = func() time.Time { return now }
		c.ListClient = src.Client()
		c.GeoCountryURL = src.URL + "/country-{month}.csv.gz"
		c.GeoASNURL = src.URL + "/asn-{month}.csv"
	})

	// Before any download: status and metric report -1.
	var st api.AdminStatus
	_ = json.Unmarshal(e.adminDo("GET", "/v1/admin/status", nil, 200), &st)
	if st.GeoDataAgeSec != -1 {
		t.Fatalf("initial GeoDataAgeSec = %d, want -1", st.GeoDataAgeSec)
	}
	ops := e.s.OpsHandler()
	if m := scrapeMetrics(ops); !strings.Contains(m, "opensase_cp_geo_data_age_seconds -1\n") {
		t.Fatalf("initial metric missing -1:\n%s", m)
	}

	// First refresh: country falls back from 2026-03 (404) to 2026-02; ASN loads 2026-03.
	if err := e.s.refreshGeo(context.Background()); err != nil {
		t.Fatalf("first refreshGeo: %v", err)
	}
	if cc, asn := e.s.geoDB().Lookup(netip.MustParseAddr("198.51.100.1")); cc != "RU" || asn != 4134 {
		t.Fatalf("after refresh lookup = (%q, %d), want (RU, 4134)", cc, asn)
	}

	// Advance clock by 2 hours, fail ASN refresh while country succeeds:
	// old ASN stays in service, and GeoDataAgeSec reflects the older ASN file (7200s).
	now = now.Add(2 * time.Hour)
	failASN.Store(true)
	if err := e.s.refreshGeo(context.Background()); err == nil {
		t.Fatal("expected ASN refresh error")
	}
	if cc, asn := e.s.geoDB().Lookup(netip.MustParseAddr("198.51.100.1")); cc != "RU" || asn != 4134 {
		t.Fatalf("after partial failure lookup = (%q, %d), want (RU, 4134)", cc, asn)
	}
	_ = json.Unmarshal(e.adminDo("GET", "/v1/admin/status", nil, 200), &st)
	if st.GeoDataAgeSec != 7200 {
		t.Fatalf("GeoDataAgeSec = %d, want 7200 (older ASN file)", st.GeoDataAgeSec)
	}
	if m := scrapeMetrics(ops); !strings.Contains(m, "opensase_cp_geo_data_age_seconds 7200\n") {
		t.Fatalf("metric missing 7200:\n%s", m)
	}
}

func scrapeMetrics(h http.Handler) string {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return rec.Body.String()
}
