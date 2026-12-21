package controlplane

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/store"
)

var formTokenRE = regexp.MustCompile(`name="form_token" value="([^"]+)"`)

// noRedirect returns a client of e that does not follow redirects.
func noRedirect(e *env) *http.Client {
	c := *e.admin
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// getPage fetches path and returns status, body and the form token on the page.
func getPage(t *testing.T, e *env, path string) (int, string, string) {
	t.Helper()
	resp, err := noRedirect(e).Get(e.srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	tok := ""
	if m := formTokenRE.FindStringSubmatch(string(b)); m != nil {
		tok = m[1]
	}
	return resp.StatusCode, string(b), tok
}

// postForm posts the local sign-in form and returns the response (body read) and body.
func postForm(t *testing.T, e *env, tenant, tok, email, password, code string) (*http.Response, string) {
	t.Helper()
	resp, err := noRedirect(e).PostForm(e.srv.URL+"/v1/enroll/local/"+tenant, url.Values{
		"form_token": {tok}, "email": {email}, "password": {password}, "code": {code},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

const enrollStart = "/v1/enroll/oidc/acme/start?return_to=opensase%3A%2F%2Fenroll&state=s1"

func TestEnrollStartShowsLocalForm(t *testing.T) {
	t.Parallel()
	e, _ := newLocalEnv(t)
	// No local device users: today's behaviour (no sign-in configured).
	if st, _, tok := getPage(t, e, enrollStart); st != http.StatusNotFound || tok != "" {
		t.Fatalf("no local users: %d %q", st, tok)
	}
	addLocalUser(t, e, "u1", "ana@acme.example", func(a *store.LocalAccount) { a.Devices = false })
	if st, _, _ := getPage(t, e, enrollStart); st != http.StatusNotFound {
		t.Fatalf("local user without devices: %d", st)
	}
	addLocalUser(t, e, "u2", "bob@acme.example", func(a *store.LocalAccount) { a.Devices = true })
	resp, err := noRedirect(e).Get(e.srv.URL + enrollStart)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !formTokenRE.Match(b) || strings.Contains(string(b), "company account") || strings.Contains(string(b), "<script") {
		t.Fatalf("form: %d %s", resp.StatusCode, b)
	}
	for k, want := range map[string]string{
		"Cache-Control":           "no-store",
		"X-Frame-Options":         "DENY",
		"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
	} {
		if got := resp.Header.Get(k); got != want {
			t.Errorf("%s = %q", k, got)
		}
	}
	// With a company sign-in too, the page links to it and the link skips the form.
	idp := newFakeIDP(t)
	e.adminDo("PUT", "/v1/admin/tenants/acme/oidc", api.TenantOIDC{Issuer: idp.server.URL, ClientID: "app", GroupRoles: map[string]string{"a": "admin"}}, http.StatusOK)
	_, body, _ := getPage(t, e, enrollStart)
	m := regexp.MustCompile(`href="([^"]+)">Use your company account`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no company link: %s", body)
	}
	link := strings.ReplaceAll(m[1], "&amp;", "&")
	resp, err = noRedirect(e).Get(e.srv.URL + link)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), idp.server.URL) {
		t.Fatalf("company link: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	// Invalid return address.
	if st, _, _ := getPage(t, e, "/v1/enroll/local/acme/start?return_to=https%3A%2F%2Fevil.example"); st != http.StatusBadRequest {
		t.Errorf("bad return_to: %d", st)
	}
}

func TestEnrollLocal(t *testing.T) {
	t.Parallel()
	e, c := newLocalEnv(t)
	seed := addLocalUser(t, e, "u1", "ana@acme.example", func(a *store.LocalAccount) { a.Devices = true; a.PortalRole = "" })
	c.add(30 * time.Second)
	_, _, tok := getPage(t, e, "/v1/enroll/local/acme/start?return_to=opensase%3A%2F%2Fenroll&state=s1")
	resp, body := postForm(t, e, "acme", tok, "ana@acme.example", localTestPassword, codeNow(e, seed))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("post: %d %s", resp.StatusCode, body)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Scheme != "opensase" || loc.Query().Get("state") != "s1" {
		t.Fatalf("location %v", resp.Header.Get("Location"))
	}
	er, _ := e.enroll(loc.Query().Get("code"))
	dev, err := e.s.cfg.Store.GetDevice(context.Background(), er.DeviceID)
	if err != nil || dev.UserID != "u1" {
		t.Fatalf("device %+v %v", dev, err)
	}
	if !dev.AuthAt.Equal(e.s.now().UTC().Truncate(time.Second)) {
		t.Errorf("device auth time %v, want the sign-in time", dev.AuthAt)
	}
	// The form token works once.
	if resp, _ := postForm(t, e, "acme", tok, "ana@acme.example", localTestPassword, codeNow(e, seed)); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("token reused: %d", resp.StatusCode)
	}
}

func TestEnrollLocalRefused(t *testing.T) {
	t.Parallel()
	e, c := newLocalEnv(t)
	seed := addLocalUser(t, e, "u1", "ana@acme.example", func(a *store.LocalAccount) { a.Devices = true })
	portalOnly := addLocalUser(t, e, "u2", "bob@acme.example", nil)
	c.add(30 * time.Second)
	start := "/v1/enroll/local/acme/start?return_to=opensase%3A%2F%2Fenroll"
	for _, tc := range []struct {
		name, email, pw, code, reason string
		seed                          []byte
	}{
		{"wrong code", "ana@acme.example", localTestPassword, "000000", localReasonCode, seed},
		{"wrong password", "ana@acme.example", "bad password!", "", localReasonPassword, seed},
		{"devices not allowed", "bob@acme.example", localTestPassword, "", localReasonRole, portalOnly},
	} {
		_, _, tok := getPage(t, e, start)
		code := tc.code
		if code == "" {
			code = codeNow(e, tc.seed)
		}
		resp, body := postForm(t, e, "acme", tok, tc.email, tc.pw, code)
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "Sign-in failed") || !formTokenRE.MatchString(body) {
			t.Errorf("%s: %d %s", tc.name, resp.StatusCode, body)
			continue
		}
		if a := lastAudit(t, e); a.Method != "local.enroll.denied" || a.Path != "reason="+tc.reason {
			t.Errorf("%s: audit %s %s", tc.name, a.Method, a.Path)
		}
	}
	// Network limits apply to the portal only: a device user with limits elsewhere still enrols.
	ctx := context.Background()
	a, _ := e.s.cfg.Store.LocalAccountByUser(ctx, "u1")
	a.AllowedCIDRs = []string{"10.0.0.0/8"}
	if err := e.s.cfg.Store.UpdateLocalAccountSettings(ctx, a); err != nil {
		t.Fatal(err)
	}
	_, _, tok := getPage(t, e, start)
	if resp, body := postForm(t, e, "acme", tok, "ana@acme.example", localTestPassword, codeNow(e, seed)); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("device enrol with portal limits: %d %s", resp.StatusCode, body)
	}
	// Unknown, expired or other-tenant form tokens.
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "beta", Name: "Beta"}, 201)
	_, _, tok = getPage(t, e, start)
	if resp, _ := postForm(t, e, "beta", tok, "ana@acme.example", localTestPassword, "000000"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("other tenant: %d", resp.StatusCode)
	}
	_, _, tok = getPage(t, e, start)
	c.add(localFormTTL + time.Second)
	if resp, _ := postForm(t, e, "acme", tok, "ana@acme.example", localTestPassword, codeNow(e, seed)); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expired token: %d", resp.StatusCode)
	}
	if resp, _ := postForm(t, e, "acme", "made-up", "ana@acme.example", localTestPassword, codeNow(e, seed)); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown token: %d", resp.StatusCode)
	}
}

func TestReauthLocal(t *testing.T) {
	t.Parallel()
	e, c := newLocalEnv(t)
	seed := addLocalUser(t, e, "u1", "ana@acme.example", func(a *store.LocalAccount) { a.Devices = true; a.PortalRole = "" })
	other := addLocalUser(t, e, "u2", "bob@acme.example", func(a *store.LocalAccount) { a.Devices = true })
	c.add(30 * time.Second)
	_, _, tok := getPage(t, e, "/v1/enroll/local/acme/start?return_to=opensase%3A%2F%2Fenroll")
	resp, _ := postForm(t, e, "acme", tok, "ana@acme.example", localTestPassword, codeNow(e, seed))
	loc, _ := url.Parse(resp.Header.Get("Location"))
	er, cert := e.enroll(loc.Query().Get("code"))
	dev := e.client(&cert)

	startURL := func() string {
		t.Helper()
		resp, body := e.do(dev, http.MethodPost, "/v1/device/reauth", api.ReauthRequest{ReturnTo: "opensase://reauth"}, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("reauth request: %d %s", resp.StatusCode, body)
		}
		var rr api.ReauthResponse
		if err := json.Unmarshal(body, &rr); err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(rr.URL)
		return u.RequestURI()
	}
	// Another local user cannot step up the device.
	c.add(30 * time.Second)
	_, _, tok = getPage(t, e, startURL())
	resp, _ = postForm(t, e, "acme", tok, "bob@acme.example", localTestPassword, codeNow(e, other))
	if l := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || !strings.Contains(l, "result=denied") {
		t.Fatalf("other user: %d %s", resp.StatusCode, l)
	}
	// The owner can.
	before, _ := e.s.cfg.Store.GetDevice(context.Background(), er.DeviceID)
	c.add(time.Minute)
	_, _, tok = getPage(t, e, startURL())
	resp, body := postForm(t, e, "acme", tok, "ana@acme.example", localTestPassword, codeNow(e, seed))
	if l := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || !strings.Contains(l, "result=ok") {
		t.Fatalf("owner: %d %s %s", resp.StatusCode, l, body)
	}
	after, _ := e.s.cfg.Store.GetDevice(context.Background(), er.DeviceID)
	if !after.AuthAt.After(before.AuthAt) {
		t.Fatalf("auth time not moved: %v -> %v", before.AuthAt, after.AuthAt)
	}
}
