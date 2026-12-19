package edge

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/categories"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/policy"
)

// readOnlyFixture is a fixture whose device d1 has web policy web
// and the test category list loaded.
func readOnlyFixture(t *testing.T, web policy.WebPolicy, blocked ...string) (*fixture, *policy.Compiled) {
	t.Helper()
	fx := newFixture(t)
	fx.web = web
	fx.cats = blocked
	fx.setPeer("d1", 1)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.cp.mu.Lock()
	fx.cp.categories = testCategories(t)
	fx.cp.mu.Unlock()
	if err := fx.e.syncCategories(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	return fx, fx.e.reg.get("d1").compiled.Load()
}

func TestReadOnlyHost(t *testing.T) {
	fx, c := readOnlyFixture(t, policy.WebPolicy{Inspect: true,
		Rules: []policy.WebRule{
			{ID: "lucky-ok", Domains: []string{"lucky.example"}, Action: policy.ActionAllow},
			{ID: "news", Domains: []string{"*.news.example"}, Action: policy.ActionReadOnly},
			{ID: "casino-cart", Domains: []string{"casino.example"}, PathPrefixes: []string{"/cart"}, Action: policy.ActionAllow},
		},
		CategoryRules: []policy.CategoryRule{{Category: "gambling", Action: policy.ActionReadOnly}},
	})
	for _, tc := range []struct {
		host, rule string
		ok         bool
	}{
		{"a.news.example", "readonly:url:news", true},
		{"casino.example", "readonly:cat:gambling", true},
		{"www.casino.example", "readonly:cat:gambling", true},
		{"lucky.example", "", false}, // a URL rule for the whole host wins over the category
		{"adult.example", "", false}, // a category the policy does not name
		{"example.com", "", false},
		{"", "", false},
	} {
		_, rule, ok := fx.e.inspectedHost(c, tc.host)
		if rule != tc.rule || ok != tc.ok {
			t.Errorf("inspectedHost(%q) = %q %v, want %q %v", tc.host, rule, ok, tc.rule, tc.ok)
		}
	}
}

// TestReadOnlyHostBeforeList: a category-only policy matches nothing until the list arrives.
func TestReadOnlyHostBeforeList(t *testing.T) {
	fx := newFixture(t)
	fx.web = policy.WebPolicy{Inspect: true, CategoryRules: []policy.CategoryRule{{Category: "gambling", Action: policy.ActionReadOnly}}}
	fx.setPeer("d1", 1)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := fx.e.inspectedHost(fx.e.reg.get("d1").compiled.Load(), "casino.example"); ok {
		t.Fatal("read-only before the category list arrived")
	}
}

func TestWantedCategoriesReadOnly(t *testing.T) {
	fx, _ := readOnlyFixture(t, policy.WebPolicy{Inspect: true, CategoryRules: []policy.CategoryRule{{Category: "gambling", Action: policy.ActionReadOnly}}}, "adult")
	if got := fx.e.wantedCategories(); !slices.Equal(got, []string{"adult", "gambling"}) {
		t.Fatalf("wanted %v", got)
	}
}

var readOnlyWeb = policy.WebPolicy{
	Inspect: true,
	Rules: []policy.WebRule{
		{ID: "ok-all", Domains: []string{"example.com"}, PathPrefixes: []string{"/ok"}, Action: policy.ActionAllow},
		{ID: "no-admin", Domains: []string{"example.com"}, PathPrefixes: []string{"/admin"}, Action: policy.ActionBlock},
		{ID: "ro", Domains: []string{"example.com"}, Action: policy.ActionReadOnly},
	},
}

// TestInspectionReadOnly checks read-only browsing (ADR-0057) on HTTP/1.1 and HTTP/2: only
// GET, HEAD and OPTIONS without a body reach the server, and file downloads are blocked.
func TestInspectionReadOnly(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		z := newInspectFixtureH2(t, readOnlyWeb, true)
		protos := new(http.Protocols)
		if h2 {
			protos.SetHTTP2(true)
		} else {
			protos.SetHTTP1(true)
		}
		tr := &http.Transport{
			Protocols:       protos,
			TLSClientConfig: &tls.Config{ServerName: "example.com", RootCAs: z.root, MinVersion: tls.VersionTLS12},
			DialContext:     func(context.Context, string, string) (net.Conn, error) { return z.dial(), nil },
		}
		t.Cleanup(tr.CloseIdleConnections)
		do := func(method, path, body string) (int, string) {
			t.Helper()
			var rd io.Reader
			if body != "" {
				rd = strings.NewReader(body)
			}
			req, _ := http.NewRequest(method, "https://example.com"+path, rd)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatalf("h2=%v %s %s: %v", h2, method, path, err)
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(b)
		}
		for _, tc := range []struct {
			method, path, body string
			code               int
			rule               string
		}{
			{"GET", "/", "", 200, ""},
			{"HEAD", "/", "", 200, ""},
			{"OPTIONS", "/", "", 200, ""},
			{"GET", "/page", "", 200, ""},     // text/html is a page, not a download
			{"GET", "/ok/x", "", 200, ""},     // an allow rule does not lift read-only, but GET is fine
			{"POST", "/ok/x", "a=1", 200, ""}, // an earlier allow rule wins: URL rules decide in order
			{"POST", "/", "user=a&pass=b", 403, "readonly:url:ro"},
			{"PUT", "/", "x", 403, "readonly:url:ro"},
			{"PATCH", "/", "x", 403, "readonly:url:ro"},
			{"DELETE", "/", "", 403, "readonly:url:ro"},
			{"PROPFIND", "/", "", 403, "readonly:url:ro"},
			{"GET", "/", "smuggled", 403, "readonly:url:ro"},
			{"GET", "/dl/attachment", "", 403, "readonly:download"},
			{"GET", "/dl/clean", "", 403, "readonly:download"},
			{"GET", "/dl/range", "", 403, "readonly:download"},
			{"GET", "/admin", "", 403, "url:no-admin"}, // an explicit block still wins
		} {
			code, body := do(tc.method, tc.path, tc.body)
			if code != tc.code {
				t.Errorf("h2=%v %s %s: %d %q", h2, tc.method, tc.path, code, body)
				continue
			}
			if tc.rule != "" && !z.hasRecord(tc.rule) {
				t.Errorf("h2=%v %s %s: no record %s", h2, tc.method, tc.path, tc.rule)
			}
			if strings.HasPrefix(tc.rule, "readonly:") && tc.method != "HEAD" && !strings.Contains(body, "read-only mode") {
				t.Errorf("h2=%v %s %s: page %q", h2, tc.method, tc.path, body)
			}
		}
	}
}

// TestInspectionReadOnlyRaw sends requests a client library would not: an upgrade, an empty
// POST, a lower-case method.
func TestInspectionReadOnlyRaw(t *testing.T) {
	z := newInspectFixtureH2(t, readOnlyWeb, false)
	for name, req := range map[string]string{
		"websocket":   "GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
		"empty post":  "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
		"lower post":  "post / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
		"chunked get": "GET / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
	} {
		c := tls.Client(z.dial(), &tls.Config{ServerName: "example.com", RootCAs: z.root, MinVersion: tls.VersionTLS12})
		if _, err := io.WriteString(c, req); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
	}
	z.e.flows.mu.Lock()
	n := 0
	for _, r := range z.e.flows.recs {
		if r.Decision.RuleID == "readonly:url:ro" {
			n++
		}
	}
	z.e.flows.mu.Unlock()
	if n != 4 {
		t.Errorf("read-only records: %d, want 4", n)
	}
}

// TestInspectionNotReadOnly: hosts outside the read-only policy behave as before.
func TestInspectionNotReadOnly(t *testing.T) {
	web := readOnlyWeb
	web.Rules = []policy.WebRule{{ID: "ro", Domains: []string{"other.example"}, Action: policy.ActionReadOnly}}
	z := newInspectFixtureH2(t, web, false)
	c := tls.Client(z.dial(), &tls.Config{ServerName: "example.com", RootCAs: z.root, MinVersion: tls.VersionTLS12})
	if code, _ := get(t, c, "DELETE", "example.com", "/"); code != 200 {
		t.Fatalf("DELETE on a normal host: %d", code)
	}
	if code, _ := get(t, c, "GET", "example.com", "/dl/clean"); code != 200 {
		t.Fatalf("download on a normal host: %d", code)
	}
}

// TestHostDecisionReadOnly: a read-only host that the Edge will not intercept is blocked, or
// with FailOpen allowed and recorded (ADR-0057).
func TestHostDecisionReadOnly(t *testing.T) {
	for _, failOpen := range []bool{false, true} {
		fx := newFixtureCfg(t, func(c *Config) { c.InspectListen = "127.0.0.1:0" })
		fx.web = policy.WebPolicy{Inspect: true, Bypass: []string{"*.bank.example"},
			Rules:         []policy.WebRule{{ID: "ro", Domains: []string{"*.example"}, Action: policy.ActionReadOnly}},
			CategoryRules: []policy.CategoryRule{{Category: "gambling", Action: policy.ActionReadOnly}}, FailOpenUninspected: failOpen}
		fx.cats = []string{"adult"}
		fx.setPeer("d1", 1)
		if err := fx.e.syncPeers(context.Background()); err != nil {
			t.Fatal(err)
		}
		fx.cp.mu.Lock()
		fx.cp.categories = testCategories(t)
		fx.cp.mu.Unlock()
		if err := fx.e.syncCategories(context.Background(), time.Now()); err != nil {
			t.Fatal(err)
		}
		c := fx.e.reg.get("d1").compiled.Load()
		f := &Filter{e: fx.e}
		dst := netip.MustParseAddr("198.51.100.7")
		uninspected := "readonly:uninspected"
		for _, tc := range []struct {
			name  string
			flow  policy.Flow
			block string // expected blocking rule, "" for none
			allow string // expected non-blocking rule recorded (fail-open)
		}{
			{"inspected 443", policy.Flow{Protocol: "tcp", DstPort: 443, Domain: "news.example"}, "", ""},
			{"plain 80", policy.Flow{Protocol: "tcp", DstPort: 80, Domain: "news.example"}, "", ""},
			{"tls 8443", policy.Flow{Protocol: "tcp", DstPort: 8443, Domain: "news.example"}, uninspected, uninspected},
			{"udp", policy.Flow{Protocol: "udp", DstPort: 4433, Domain: "news.example"}, uninspected, uninspected},
			{"bypassed", policy.Flow{Protocol: "tcp", DstPort: 443, Domain: "www.bank.example"}, uninspected, uninspected},
			{"category on 8443", policy.Flow{Protocol: "tcp", DstPort: 8443, Domain: "casino.example"}, uninspected, uninspected},
			{"blocked category wins", policy.Flow{Protocol: "tcp", DstPort: 8443, Domain: "adult.example"}, "cat:adult", ""},
			{"not read-only", policy.Flow{Protocol: "tcp", DstPort: 8443, Domain: "other.org"}, "", ""},
		} {
			wantBlock, wantAllow := tc.block, ""
			if failOpen && tc.block == uninspected {
				wantBlock, wantAllow = "", tc.allow
			}
			tc.flow.SrcIP = "100.64.0.2"
			dec, block := f.hostDecision(c, tc.flow, dst)
			switch {
			case wantBlock != "" && (!block || dec.RuleID != wantBlock):
				t.Errorf("failOpen=%v %s: %+v %v, want block %s", failOpen, tc.name, dec, block, wantBlock)
			case wantBlock == "" && block:
				t.Errorf("failOpen=%v %s: blocked %+v", failOpen, tc.name, dec)
			case wantBlock == "" && dec.RuleID != wantAllow:
				t.Errorf("failOpen=%v %s: rule %q, want %q", failOpen, tc.name, dec.RuleID, wantAllow)
			case wantAllow != "" && (dec.Action != policy.ActionAllow || !dec.Log):
				t.Errorf("failOpen=%v %s: fail-open decision %+v", failOpen, tc.name, dec)
			}
		}
	}
}

// TestInspectionReadOnlyBypassed: a bypassed read-only host reaching the inspection listener
// is not spliced through (defence in depth behind hostDecision).
func TestInspectionReadOnlyBypassed(t *testing.T) {
	for _, failOpen := range []bool{false, true} {
		web := policy.WebPolicy{Inspect: true, Bypass: []string{"*.bank.example"},
			Rules: []policy.WebRule{{ID: "ro", Domains: []string{"*.example"}, Action: policy.ActionReadOnly}}, FailOpenUninspected: failOpen}
		z := newInspectFixtureH2(t, web, false)
		c := tls.Client(z.dial(), &tls.Config{ServerName: "www.bank.example", InsecureSkipVerify: true}) //nolint:gosec // upstream test cert; only reachability matters
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		err := c.Handshake()
		_ = c.Close()
		if failOpen {
			if err != nil {
				t.Errorf("fail-open: handshake through the splice failed: %v", err)
			}
			if !z.hasRecordAction("readonly:uninspected", policy.ActionAllow) {
				t.Error("fail-open: no allow record")
			}
			continue
		}
		if err == nil {
			t.Error("fail-closed: bypassed read-only host reached the server")
		}
		if !z.hasRecord("readonly:uninspected") {
			t.Error("fail-closed: no block record")
		}
	}
}

// TestFilterReadOnlyUninspected drives packets through the filter: flows to a read-only name
// (known from DNS) that will not be inspected are blocked on their first packet, or allowed and
// recorded with FailOpen; a TCP 443 flow whose first bytes carry no server name is treated
// the same way (review findings I1, I2).
func TestFilterReadOnlyUninspected(t *testing.T) {
	for _, failOpen := range []bool{false, true} {
		fx := newFixtureCfg(t, func(c *Config) { c.InspectListen = "127.0.0.1:0" })
		fx.web = policy.WebPolicy{Inspect: true, Bypass: []string{"*.bank.example"},
			Rules: []policy.WebRule{{ID: "news", Domains: []string{"*.news.example"}, Action: policy.ActionReadOnly}}, FailOpenUninspected: failOpen}
		fx.setPeer("d1", 1)
		if err := fx.e.syncPeers(context.Background()); err != nil {
			t.Fatal(err)
		}
		d := fx.e.reg.get("d1")
		fx.e.reg.mu.Lock()
		_ = fx.e.reg.allocateLocked(d)
		fx.e.reg.mu.Unlock()
		me, ro, other := d.ip4.String(), "198.51.100.7", "198.51.100.8"
		fx.e.snoop.add("d1", netip.MustParseAddr(ro), "www.news.example", time.Hour, time.Now())
		fx.e.snoop.add("d1", netip.MustParseAddr(other), "other.example", time.Hour, time.Now())

		ft := newFakeTUN()
		f := newFilter(ft, fx.e)
		rd := startReader(f)
		_ = rd
		write := func(pkt []byte) bool {
			t.Helper()
			before := ft.nWrites()
			if _, err := f.Write([][]byte{pkt}, 0); err != nil {
				t.Fatal(err)
			}
			return ft.nWrites() > before
		}
		record := func(act policy.Action) bool {
			// Allowed flows are reported when they end: expire them all.
			recs := fx.e.ct.sweep(time.Now().Add(time.Hour), fx.e.owner)
			fx.e.flows.mu.Lock()
			recs = append(recs, fx.e.flows.recs...)
			fx.e.flows.mu.Unlock()
			n := 0
			for _, r := range recs {
				if r.Decision.RuleID == "readonly:uninspected" && r.Decision.Action == act {
					n++
				}
			}
			return n >= 4 // UDP 8443, TCP 8443, nameless TCP 443, bypassed SNI
		}
		pass := failOpen // what an uninspected read-only flow does
		if got := write(ipv4(me, ro, packet.ProtoUDP, udpDgram(40000, 8443))); got != pass {
			t.Errorf("failOpen=%v: UDP 8443 to read-only passed=%v", failOpen, got)
		}
		if got := write(ipv4(me, ro, packet.ProtoTCP, tcpSeg(40001, 8443, packet.FlagSYN))); got != pass {
			t.Errorf("failOpen=%v: TCP 8443 to read-only passed=%v", failOpen, got)
		}
		if !write(ipv4(me, other, packet.ProtoUDP, udpDgram(40002, 8443))) {
			t.Errorf("failOpen=%v: UDP to a normal host dropped", failOpen)
		}
		// TCP 443: the SYN passes (the flow may be inspected); data with no server name does not.
		if !write(ipv4(me, ro, packet.ProtoTCP, tcpSeg(40003, 443, packet.FlagSYN))) {
			t.Fatalf("failOpen=%v: SYN 443 dropped", failOpen)
		}
		if got := write(ipv4(me, ro, packet.ProtoTCP, tcpData(40003, 443, 1001, []byte("\x00\x01binary, no name\r\n\r\n")))); got != pass {
			t.Errorf("failOpen=%v: nameless data on 443 to read-only passed=%v", failOpen, got)
		}
		// TCP 443 to the read-only address with an SNI that is not inspected (a bypassed name):
		// the name the device resolved decides (review R, I1).
		if !write(ipv4(me, ro, packet.ProtoTCP, tcpSeg(40004, 443, packet.FlagSYN))) {
			t.Fatalf("failOpen=%v: SYN 443 dropped", failOpen)
		}
		ch := clientHello(t, "x.bank.example")
		if !write(ipv4(me, ro, packet.ProtoTCP, tcpData(40004, 443, 1001, ch[:1000]))) {
			t.Fatalf("failOpen=%v: first ClientHello segment dropped", failOpen)
		}
		if got := write(ipv4(me, ro, packet.ProtoTCP, tcpData(40004, 443, 1001+1000, ch[1000:]))); got != pass {
			t.Errorf("failOpen=%v: bypassed SNI to a read-only address passed=%v", failOpen, got)
		}
		if failOpen && !record(policy.ActionAllow) {
			t.Errorf("fail-open: no allow record")
		}
		if !failOpen && !record(policy.ActionBlock) {
			t.Errorf("fail-closed: no block record")
		}
		_ = f.Close()
	}
}

// TestReadOnlyDownload: on read-only hosts, attachments and files opened as pages are blocked;
// data fetched by the page (JSON variants, WebAssembly, streaming manifests) and sub-resources
// are not (review finding I3).
func TestReadOnlyDownload(t *testing.T) {
	for _, tc := range []struct {
		name, ct, disp, dest string
		status               int
		want                 bool
	}{
		{"attachment from fetch", "application/json", "attachment; filename=a.json", "empty", 200, true},
		{"zip opened as page", "application/zip", "", "document", 200, true},
		{"exe in iframe", "application/x-msdownload", "", "iframe", 200, true},
		{"pdf opened as page", "application/pdf", "", "document", 200, true},
		{"html page", "text/html", "", "document", 200, false},
		{"api json", "application/vnd.api+json", "", "empty", 200, false},
		{"problem json", "application/problem+json", "", "empty", 200, false},
		{"rss", "application/rss+xml", "", "empty", 200, false},
		{"wasm", "application/wasm", "", "script", 200, false},
		{"hls", "application/vnd.apple.mpegurl", "", "empty", 200, false},
		{"dash", "application/dash+xml", "", "video", 200, false},
		{"protobuf from fetch", "application/x-protobuf", "", "empty", 200, false},
		{"octet-stream from fetch", "application/octet-stream", "", "empty", 200, true},
		{"octet-stream video segment", "application/octet-stream", "", "video", 200, false},
		{"no browser headers zip", "application/zip", "", "", 200, true},
		{"no browser headers json-ld", "application/ld+json", "", "", 200, false},
		{"no content type page", "", "", "document", 200, true},
		{"redirect", "application/zip", "", "document", 302, false},
		{"partial zip", "application/zip", "", "", 206, true},
	} {
		req, _ := http.NewRequest("GET", "https://example.com/x", nil)
		if tc.dest != "" {
			req.Header.Set("Sec-Fetch-Dest", tc.dest)
		}
		resp := &http.Response{StatusCode: tc.status, Header: http.Header{}, Request: req}
		if tc.ct != "" {
			resp.Header.Set("Content-Type", tc.ct)
		}
		if tc.disp != "" {
			resp.Header.Set("Content-Disposition", tc.disp)
		}
		if got := readOnlyDownload(resp); got != tc.want {
			t.Errorf("%s: readOnlyDownload = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestInspectionReadOnlyCategory: a read-only category applies to requests no URL rule
// matches; a URL rule (here an allow for one path) wins over the category.
func TestInspectionReadOnlyCategory(t *testing.T) {
	web := policy.WebPolicy{Inspect: true,
		Rules:         []policy.WebRule{{ID: "cart-ok", Domains: []string{"example.com"}, PathPrefixes: []string{"/cart"}, Action: policy.ActionAllow}},
		CategoryRules: []policy.CategoryRule{{Category: "gambling", Action: policy.ActionReadOnly}}}
	z := newInspectFixtureH2(t, web, false)
	z.cp.mu.Lock()
	z.cp.categories = testCategoriesWith(t, map[string]string{"blacklists/gambling/domains": "example.com\n"})
	z.cp.mu.Unlock()
	if err := z.e.syncCategories(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	c := tls.Client(z.dial(), &tls.Config{ServerName: "example.com", RootCAs: z.root, MinVersion: tls.VersionTLS12})
	if code, _ := get(t, c, "GET", "example.com", "/"); code != 200 {
		t.Fatalf("GET: %d", code)
	}
	if code, _ := get(t, c, "DELETE", "example.com", "/"); code != http.StatusForbidden || !z.hasRecord("readonly:cat:gambling") {
		t.Fatalf("DELETE on a read-only category: %d", code)
	}
	if code, _ := get(t, c, "DELETE", "example.com", "/cart/1"); code != 200 {
		t.Fatalf("DELETE under an allow rule: %d", code)
	}
}

// testCategoriesWith is testCategories with the given UT1 files.
func testCategoriesWith(t *testing.T, files map[string]string) *categories.DB {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = gz.Close()
	db, err := categories.ParseUT1(&b)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

// TestReadOnlyNoInspector: on an Edge without an inspection listener nothing reaches the
// inspected path, so a read-only host is uninspected even on 443 and 80 (review R, I2).
func TestReadOnlyNoInspector(t *testing.T) {
	fx, c := readOnlyFixture(t, policy.WebPolicy{Inspect: true,
		Rules: []policy.WebRule{{ID: "ro", Domains: []string{"news.example"}, Action: policy.ActionReadOnly}}})
	if fx.e.insp != nil {
		t.Fatal("fixture has an inspector")
	}
	f := &Filter{e: fx.e}
	for _, port := range []uint16{443, 80} {
		flow := policy.Flow{Protocol: "tcp", SrcIP: "100.64.0.2", DstPort: port, Domain: "news.example"}
		if dec, block := f.hostDecision(c, flow, netip.MustParseAddr("198.51.100.7")); !block || dec.RuleID != "readonly:uninspected" {
			t.Errorf("port %d: %+v %v, want readonly:uninspected", port, dec, block)
		}
	}
}
