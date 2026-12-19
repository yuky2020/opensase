package edge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/isolation"
	"github.com/yuky2020/opensase/pkg/policy"
)

var isolateWeb = policy.WebPolicy{
	Inspect: true,
	Rules: []policy.WebRule{
		{ID: "no-admin", Domains: []string{"example.com"}, PathPrefixes: []string{"/admin"}, Action: policy.ActionBlock},
		{ID: "ro", Domains: []string{"example.com"}, Action: policy.ActionReadOnly},
	},
}

// TestIsolationLink checks the isolated browser link of the read-only page (ADR-0059): the
// link appears only when a node is configured, only a user's navigation gets a ticket, and the
// ticket names this device and site and is read-only.
func TestIsolationLink(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ver, err := isolation.NewVerifier([]ed25519.PublicKey{pub}, 0)
	if err != nil {
		t.Fatal(err)
	}
	z := newInspectFixtureH2(t, isolateWeb, false)
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{ServerName: "example.com", RootCAs: z.root, MinVersion: tls.VersionTLS12},
		DialContext:     func(context.Context, string, string) (net.Conn, error) { return z.dial(), nil },
	}
	t.Cleanup(tr.CloseIdleConnections)
	do := func(method, target, body string, hdr map[string]string) *http.Response {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, target, rd)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, target, err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
	read := func(r *http.Response) string { b, _ := io.ReadAll(r.Body); return string(b) }
	nav := map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-User": "?1"}

	// No node configured: the read-only page has no link and the path answers 404.
	if body := read(do("POST", "https://example.com/login", "user=a", nil)); strings.Contains(body, isolatePath) {
		t.Fatalf("link without a node: %q", body)
	}
	if r := do("GET", "https://example.com"+isolatePath+"?u=https%3A%2F%2Fexample.com%2F", "", nav); r.StatusCode != http.StatusNotFound {
		t.Fatalf("isolate without a node: %d", r.StatusCode)
	}

	z.e.cfg.Isolation = &IsolationConfig{NodeURL: "https://iso.example:8445", Key: priv}
	body := read(do("POST", "https://example.com/login?next=1", "user=a", map[string]string{"Referer": "https://example.com/login?next=1"}))
	want := isolatePath + "?u=" + url.QueryEscape("https://example.com/login?next=1")
	if !strings.Contains(body, strings.ReplaceAll(want, "&", "&amp;")) {
		t.Fatalf("read-only page %q lacks link %q", body, want)
	}

	link := "https://example.com" + isolatePath + "?u=" + url.QueryEscape("https://example.com/news?id=7")
	for _, tc := range []struct {
		name string
		link string
		hdr  map[string]string
		code int
	}{
		{"script fetch", link, map[string]string{"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}, http.StatusForbidden},
		{"no user activation", link, map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}, http.StatusForbidden},
		{"iframe", link, map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe", "Sec-Fetch-User": "?1"}, http.StatusForbidden},
		{"no headers", link, nil, http.StatusForbidden},
		{"other host", "https://example.com" + isolatePath + "?u=" + url.QueryEscape("https://evil.test/"), nav, http.StatusBadRequest},
		{"javascript", "https://example.com" + isolatePath + "?u=" + url.QueryEscape("javascript:alert(1)"), nav, http.StatusBadRequest},
		{"blocked path", "https://example.com" + isolatePath + "?u=" + url.QueryEscape("https://example.com/admin"), nav, http.StatusForbidden},
	} {
		if r := do("GET", tc.link, "", tc.hdr); r.StatusCode != tc.code {
			t.Errorf("%s: %d, want %d", tc.name, r.StatusCode, tc.code)
		}
	}

	r := do("GET", link, "", nav)
	if r.StatusCode != http.StatusSeeOther {
		t.Fatalf("isolate: %d %q", r.StatusCode, read(r))
	}
	loc, err := url.Parse(r.Header.Get("Location"))
	if err != nil || loc.Host != "iso.example:8445" || loc.Path != "/open" {
		t.Fatalf("redirect to %q", r.Header.Get("Location"))
	}
	tk, err := ver.Verify(loc.Query().Get("t"), time.Now())
	if err != nil {
		t.Fatalf("ticket: %v", err)
	}
	if tk.URL != "https://example.com/news?id=7" || tk.Device != "d1" || !tk.ReadOnly || tk.Tenant == "" {
		t.Fatalf("ticket %+v", tk)
	}
	if !z.hasRecordAction(ruleIsolateTicket, policy.ActionAllow) || !z.hasRecord(ruleIsolateRefused) {
		t.Fatal("isolation flows not recorded")
	}

	// A device gets a few sessions a minute, not more.
	got429 := false
	for range isolationPerMinute + 1 {
		if do("GET", link, "", nav).StatusCode == http.StatusTooManyRequests {
			got429 = true
		}
	}
	if !got429 {
		t.Fatal("no rate limit")
	}
}

// TestIsolationLinkNotForAllowedSites: a site that is not read-only gets no ticket.
func TestIsolationLinkNotForAllowedSites(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	z := newInspectFixtureH2(t, policy.WebPolicy{Inspect: true}, false)
	z.e.cfg.Isolation = &IsolationConfig{NodeURL: "https://iso.example:8445", Key: priv}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{ServerName: "example.com", RootCAs: z.root, MinVersion: tls.VersionTLS12},
		DialContext:     func(context.Context, string, string) (net.Conn, error) { return z.dial(), nil },
	}
	t.Cleanup(tr.CloseIdleConnections)
	req, _ := http.NewRequest("GET", "https://example.com"+isolatePath+"?u="+url.QueryEscape("https://example.com/"), nil)
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-User", "?1")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("allowed site: %d", resp.StatusCode)
	}
}

func TestIsolationLimiter(t *testing.T) {
	var l isolationLimiter
	now := time.Unix(1_800_000_000, 0)
	for i := range isolationPerMinute {
		if !l.allow("d", now) {
			t.Fatalf("request %d refused", i)
		}
	}
	if l.allow("d", now.Add(30*time.Second)) {
		t.Fatal("over the limit allowed")
	}
	if !l.allow("other", now) {
		t.Fatal("other device limited")
	}
	if !l.allow("d", now.Add(time.Minute)) {
		t.Fatal("new window refused")
	}
}
