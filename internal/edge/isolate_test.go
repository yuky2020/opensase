package edge

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/policy"
)

func TestIsNavigation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method string
		hdr    map[string]string
		want   bool
	}{
		{"document navigation", "GET", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}, true},
		{"iframe navigation", "GET", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe"}, false},
		{"frame navigation", "GET", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "frame"}, false},
		{"POST navigation", "POST", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}, false},
		{"fetch", "GET", map[string]string{"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}, false},
		{"image", "GET", map[string]string{"Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image", "Accept": "text/html,*/*"}, false},
		{"no Sec-Fetch, html", "GET", map[string]string{"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}, true},
		{"no Sec-Fetch, image", "GET", map[string]string{"Accept": "image/*"}, false},
		{"no Sec-Fetch, no Accept", "GET", nil, false},
		{"HEAD", "HEAD", map[string]string{"Accept": "text/html"}, false},
		{"websocket", "GET", map[string]string{"Accept": "text/html", "Upgrade": "websocket"}, false},
		{"navigate websocket", "GET", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Upgrade": "websocket"}, false},
	} {
		r, _ := http.NewRequest(tc.method, "https://example.com/", nil)
		for k, v := range tc.hdr {
			r.Header.Set(k, v)
		}
		if got := isNavigation(r); got != tc.want {
			t.Errorf("%s: %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestTicket(t *testing.T) {
	s, err := newTicketSigner()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := newTicketSigner()
	now := time.Now()
	claims := ticketClaims{DeviceID: "d1", Tenant: "acme", URL: "https://example.com/a?q=1", Rule: "isolate:url:x", Exp: now.Add(ticketTTL)}
	tok, err := s.issue(claims)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(tok, "example.com") {
		t.Fatal("token is not encoded")
	}
	// Tampering: a flipped byte in the payload or in the signature.
	payload, sig, _ := strings.Cut(tok, ".")
	flip := func(s string, i int) string {
		b := []byte(s)
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
		return string(b)
	}
	tokOther, _ := other.issue(claims)
	for name, bad := range map[string]string{
		"payload flipped":    flip(payload, 3) + "." + sig,
		"signature flipped":  payload + "." + flip(sig, 3),
		"other signer":       tokOther,
		"no dot":             payload,
		"empty":              "",
		"garbage":            "!!!.???",
		"signature as token": sig + "." + payload,
	} {
		if _, err := s.redeem(bad, "d1", now); err == nil {
			t.Errorf("%s: redeemed", name)
		}
	}
	if _, err := s.redeem(tok, "d2", now); err == nil {
		t.Fatal("redeemed by another device")
	}
	if _, err := s.redeem(tok, "d1", now.Add(ticketTTL+time.Second)); err == nil {
		t.Fatal("expired ticket redeemed")
	}
	got, err := s.redeem(tok, "d1", now)
	if err != nil {
		t.Fatal(err)
	}
	if got.DeviceID != "d1" || got.Tenant != "acme" || got.URL != claims.URL || got.Rule != claims.Rule {
		t.Fatalf("claims %+v", got)
	}
	if _, err := s.redeem(tok, "d1", now); err == nil {
		t.Fatal("ticket redeemed twice")
	}
	// The used-nonce set is pruned after expiry.
	for i := range 3 {
		c := claims
		c.Exp = now.Add(time.Duration(i+1) * time.Second)
		tk, _ := s.issue(c)
		if _, err := s.redeem(tk, "d1", now); err != nil {
			t.Fatal(err)
		}
	}
	s.prune(now.Add(time.Hour))
	if n := s.usedCount(); n != 0 {
		t.Fatalf("%d used nonces kept after expiry", n)
	}
}

var isolateWeb = policy.WebPolicy{
	Inspect: true,
	Rules:   []policy.WebRule{{ID: "iso", Domains: []string{"example.com"}, Action: policy.ActionIsolate}},
}

var metaTicket = regexp.MustCompile(`<meta name="opensase-ticket" content="([A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)">`)

// TestInspectionIsolate: a navigation to an isolated host gets the viewer and a ticket, and no
// request of any kind reaches the real site (ADR-0059).
func TestInspectionIsolate(t *testing.T) {
	z := newInspectFixtureH2(t, isolateWeb, false)
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{ServerName: "example.com", RootCAs: z.root, MinVersion: tls.VersionTLS12},
		DialContext:     func(context.Context, string, string) (net.Conn, error) { return z.dial(), nil },
	}
	t.Cleanup(tr.CloseIdleConnections)
	do := func(method, path string, hdr map[string]string, body string) (*http.Response, string) {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, "https://example.com"+path, rd)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	nav := map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Accept": "text/html"}

	resp, body := do("GET", "/news?id=7", nav, "")
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("viewer: %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	for k, v := range map[string]string{
		"Content-Security-Policy":    "default-src 'none'; script-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self'; media-src 'self' blob:",
		"Cache-Control":              "no-store",
		"Cross-Origin-Opener-Policy": "same-origin",
		"Clear-Site-Data":            `"cache", "cookies", "storage", "executionContexts"`,
	} {
		if got := resp.Header.Get(k); got != v {
			t.Errorf("%s = %q want %q", k, got, v)
		}
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Error("viewer sets a cookie")
	}
	m := metaTicket.FindStringSubmatch(body)
	if m == nil || !strings.Contains(body, "/.opensase/isolate/viewer.js") {
		t.Fatalf("viewer body %q", body)
	}
	claims, err := z.e.tickets.redeem(m[1], "d1", time.Now())
	if err != nil || claims.URL != "https://example.com/news?id=7" || claims.Tenant != "acme" || claims.Rule != "isolate:url:iso" {
		t.Fatalf("ticket %+v %v", claims, err)
	}

	// Anything that is not a top-level navigation: 403, empty body.
	for _, tc := range []struct {
		name, method, path string
		hdr                map[string]string
		body               string
	}{
		{"image", "GET", "/logo.png", map[string]string{"Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"}, ""},
		{"xhr", "GET", "/api", map[string]string{"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}, ""},
		{"post", "POST", "/login", nav, "user=x"},
		{"iframe", "GET", "/", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe"}, ""},
		{"websocket", "GET", "/ws", map[string]string{"Upgrade": "websocket", "Connection": "Upgrade"}, ""},
		{"unknown reserved path", "GET", "/.opensase/isolate/nope", nil, ""},
	} {
		resp, body := do(tc.method, tc.path, tc.hdr, tc.body)
		want := 403
		if tc.name == "unknown reserved path" {
			want = 404
		}
		if resp.StatusCode != want || body != "" {
			t.Errorf("%s: %d %q", tc.name, resp.StatusCode, body)
		}
	}
	for _, asset := range []struct{ path, ctype, want string }{
		{"/.opensase/isolate/viewer.js", "text/javascript", "RTCPeerConnection"},
		{"/.opensase/isolate/viewer.css", "text/css", "{"},
	} {
		resp, body := do("GET", asset.path, map[string]string{"Sec-Fetch-Dest": "script"}, "")
		if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), asset.ctype) || !strings.Contains(body, asset.want) ||
			resp.Header.Get("Content-Security-Policy") == "" {
			t.Errorf("%s: %d %q", asset.path, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
	}
	if n := z.hits.Load(); n != 0 {
		t.Fatalf("%d requests reached the isolated site", n)
	}
}

// isolateFixture is readOnlyFixture with a category list built from files.
func isolateFixture(t *testing.T, web policy.WebPolicy, blocked []string, files map[string]string) (*fixture, *policy.Compiled) {
	t.Helper()
	fx := newFixture(t)
	fx.web = web
	fx.cats = blocked
	fx.setPeer("d1", 1)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.cp.mu.Lock()
	fx.cp.categories = testCategoriesWith(t, files)
	fx.cp.mu.Unlock()
	if err := fx.e.syncCategories(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	return fx, fx.e.reg.get("d1").compiled.Load()
}

func TestInspectedHostPrecedence(t *testing.T) {
	files := map[string]string{
		"blacklists/gambling/domains": "dual.example\nboth.example\nruled.example\n",
		"blacklists/adult/domains":    "dual.example\n",
		"blacklists/forums/domains":   "both.example\nchat.example\n",
	}
	web := policy.WebPolicy{Inspect: true,
		Rules: []policy.WebRule{
			{ID: "ok", Domains: []string{"ruled.example"}, Action: policy.ActionAllow},
			{ID: "ro-url", Domains: []string{"chat.example"}, Action: policy.ActionReadOnly},
		},
		CategoryRules: []policy.CategoryRule{
			{Category: "forums", Action: policy.ActionReadOnly},
			{Category: "gambling", Action: policy.ActionIsolate},
		},
	}
	fx, c := isolateFixture(t, web, []string{"adult"}, files)
	for _, tc := range []struct {
		host string
		act  policy.Action
		rule string
		ok   bool
	}{
		{"both.example", policy.ActionIsolate, "isolate:cat:gambling", true}, // isolate > readonly
		{"chat.example", policy.ActionReadOnly, "readonly:url:ro-url", true}, // URL rule before categories
		{"ruled.example", "", "", false},                                     // URL allow rule on the host
		{"other.example", "", "", false},
	} {
		act, rule, ok := fx.e.inspectedHost(c, tc.host)
		if act != tc.act || rule != tc.rule || ok != tc.ok {
			t.Errorf("inspectedHost(%q) = %q %q %v, want %q %q %v", tc.host, act, rule, ok, tc.act, tc.rule, tc.ok)
		}
	}
	// block > isolate: dual.example is in a blocked and in an isolate category.
	f := &Filter{e: fx.e}
	flow := policy.Flow{Protocol: "tcp", SrcIP: "100.64.0.2", DstPort: 443, Domain: "dual.example"}
	if dec, block := f.hostDecision(c, flow, netip.MustParseAddr("198.51.100.7")); !block || dec.RuleID != "cat:adult" {
		t.Fatalf("dual.example: %+v %v", dec, block)
	}
	if got := fx.e.wantedCategories(); !strings.Contains(strings.Join(got, ","), "gambling") {
		t.Fatalf("wanted categories %v", got)
	}
}

// TestIsolateUninspected: an isolated host the Edge cannot inspect is blocked, or allowed and
// logged with failOpenUninspected.
func TestIsolateUninspected(t *testing.T) {
	for _, failOpen := range []bool{false, true} {
		web := isolateWeb
		web.FailOpenUninspected = failOpen
		fx, c := readOnlyFixture(t, web)
		if fx.e.insp != nil {
			t.Fatal("fixture has an inspector")
		}
		f := &Filter{e: fx.e}
		flow := policy.Flow{Protocol: "tcp", SrcIP: "100.64.0.2", DstPort: 443, Domain: "example.com"}
		dec, block := f.hostDecision(c, flow, netip.MustParseAddr("198.51.100.7"))
		if block == failOpen || dec.RuleID != "isolate:uninspected" || !dec.Log {
			t.Errorf("failOpen=%v: %+v %v", failOpen, dec, block)
		}
	}
}

// The media relay has an IPv4 address only: the media of a page opened over IPv6 comes from the
// device's IPv4 tunnel address.
func TestIsolationMediaAddr(t *testing.T) {
	d := &device{ip4: netip.MustParseAddr("100.64.0.5"), ip6: netip.MustParseAddr("fd7a:5a5e::5")}
	for src, want := range map[string]string{
		"100.64.0.5":        "100.64.0.5",
		"::ffff:100.64.0.5": "100.64.0.5",
		"fd7a:5a5e::5":      "100.64.0.5",
		"10.1.2.3":          "10.1.2.3", // a host behind a gateway
	} {
		w := &webFlow{d: d, src: netip.AddrPortFrom(netip.MustParseAddr(src), 1234)}
		if got := w.mediaAddr(); got.String() != want {
			t.Errorf("media address of %s = %s, want %s", src, got, want)
		}
	}
}
