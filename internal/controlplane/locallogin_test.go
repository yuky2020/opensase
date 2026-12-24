package controlplane

import (
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/localauth"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/store"
)

const localTestPassword = "correct horse battery"

// localClock pins the server clock; tests move it to step past used codes.
type localClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *localClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *localClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newLocalEnv(t *testing.T) (*env, *localClock) {
	t.Helper()
	e := newEnv(t)
	c := &localClock{t: time.Unix(1_800_000_000, 0)}
	e.s.now = c.now
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "acme", Name: "Acme"}, 201)
	return e, c
}

// addLocalUser creates a user in acme with a local account set up through the public setup
// API, and returns its id and TOTP seed.
func addLocalUser(t *testing.T, e *env, id, email string, mod func(*store.LocalAccount)) []byte {
	t.Helper()
	e.adminDo("POST", "/v1/admin/tenants/acme/users", api.AdminUser{ID: id, Email: email}, 201)
	a := store.LocalAccount{UserID: id, TenantID: "acme", PortalRole: api.TenantRoleAdmin, CreatedAt: e.s.now(), UpdatedAt: e.s.now()}
	if mod != nil {
		mod(&a)
	}
	ctx := context.Background()
	if err := e.s.cfg.Store.CreateLocalAccount(ctx, a); err != nil {
		t.Fatal(err)
	}
	tok := "setup-" + id
	h := sha256.Sum256([]byte(tok))
	if err := e.s.cfg.Store.SetLocalSetup(ctx, id, h[:], e.s.now().Add(localSetupTTL), e.s.now()); err != nil {
		t.Fatal(err)
	}
	info := localSetupInfo(t, e, tok, http.StatusOK)
	seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(info.Secret)
	if err != nil {
		t.Fatal(err)
	}
	code := localauth.TOTPCode(seed, e.s.now().Unix()/30)
	resp, b := e.do(e.admin, "POST", "/v1/auth/local/setup", api.LocalSetupRequest{Token: tok, Password: localTestPassword, Code: code}, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("setup: %d %s", resp.StatusCode, b)
	}
	return seed
}

func localSetupInfo(t *testing.T, e *env, tok string, want int) api.LocalSetupInfo {
	t.Helper()
	resp, b := e.do(e.admin, "POST", "/v1/auth/local/setup/info", api.LocalSetupToken{Token: tok}, nil)
	if resp.StatusCode != want {
		t.Fatalf("setup info: %d %s", resp.StatusCode, b)
	}
	var info api.LocalSetupInfo
	if want == http.StatusOK {
		if err := json.Unmarshal(b, &info); err != nil {
			t.Fatal(err)
		}
	}
	return info
}

// localLogin signs in and returns the status and, on success, the reply.
func localLogin(t *testing.T, e *env, email, password, code string) (int, api.LocalLoginResponse, []byte) {
	t.Helper()
	resp, b := e.do(e.admin, "POST", "/v1/auth/local/acme/login", api.LocalLoginRequest{Email: email, Password: password, Code: code}, nil)
	var out api.LocalLoginResponse
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode, out, b
}

// useLightHash stores the test password of a local account with one PBKDF2 round. Many real
// hashes at once can outlast the route's time limit on a slow machine with the race detector.
func useLightHash(t *testing.T, e *env, id string) {
	t.Helper()
	ctx := context.Background()
	a, err := e.s.cfg.Store.LocalAccountByUser(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	salt := []byte("0123456789abcdef")
	key, err := pbkdf2.Key(sha256.New, localTestPassword, salt, 1, 32)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawStdEncoding
	a.PasswordHash = "pbkdf2-sha256$1$" + b64.EncodeToString(salt) + "$" + b64.EncodeToString(key)
	if !localauth.CheckPassword(a.PasswordHash, localTestPassword) {
		t.Fatal("light hash does not match the test password")
	}
	if err := e.s.cfg.Store.DeleteLocalAccount(ctx, a.TenantID, id); err != nil {
		t.Fatal(err)
	}
	if err := e.s.cfg.Store.CreateLocalAccount(ctx, a); err != nil {
		t.Fatal(err)
	}
}

func codeNow(e *env, seed []byte) string { return localauth.TOTPCode(seed, e.s.now().Unix()/30) }

// whoami calls /v1/admin/whoami with tok.
func whoami(t *testing.T, e *env, tok string) (int, api.AdminIdentity) {
	t.Helper()
	resp, b := e.do(e.admin, "GET", "/v1/admin/whoami", nil, map[string]string{"Authorization": "Bearer " + tok})
	var id api.AdminIdentity
	if resp.StatusCode == http.StatusOK {
		_ = json.Unmarshal(b, &id)
	}
	return resp.StatusCode, id
}

func lastAudit(t *testing.T, e *env) store.AuditEntry {
	t.Helper()
	es, err := e.s.cfg.Store.ListAudit(context.Background(), store.AuditFilter{TenantID: "acme", Limit: 1})
	if err != nil || len(es) == 0 {
		t.Fatalf("audit: %v %d", err, len(es))
	}
	return es[0]
}

func TestLocalSetup(t *testing.T) {
	t.Parallel()
	e, c := newLocalEnv(t)
	e.adminDo("POST", "/v1/admin/tenants/acme/users", api.AdminUser{ID: "u1", Email: "ana@acme.example"}, 201)
	ctx := context.Background()
	if err := e.s.cfg.Store.CreateLocalAccount(ctx, store.LocalAccount{UserID: "u1", TenantID: "acme", PortalRole: "viewer", CreatedAt: c.now()}); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte("tok-1"))
	if err := e.s.cfg.Store.SetLocalSetup(ctx, "u1", h[:], c.now().Add(localSetupTTL), c.now()); err != nil {
		t.Fatal(err)
	}
	localSetupInfo(t, e, "wrong", http.StatusNotFound)
	first := localSetupInfo(t, e, "tok-1", http.StatusOK)
	info := localSetupInfo(t, e, "tok-1", http.StatusOK)
	if first.Secret == info.Secret || info.Issuer != "OpenSASE (acme)" || info.Email != "ana@acme.example" ||
		!strings.HasPrefix(info.URI, "otpauth://totp/") {
		t.Fatalf("info %+v", info)
	}
	a, err := e.s.cfg.Store.LocalAccountByUser(ctx, "u1")
	if err != nil || bytes.Contains(a.TOTPPending, []byte(info.Secret)) || len(a.TOTPPending) < 20 {
		t.Fatalf("pending seed not sealed: %v", err)
	}
	seed, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(info.Secret)
	oldSeed, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(first.Secret)
	post := func(pw, code string) int {
		resp, _ := e.do(e.admin, "POST", "/v1/auth/local/setup", api.LocalSetupRequest{Token: "tok-1", Password: pw, Code: code}, nil)
		return resp.StatusCode
	}
	for name, tc := range map[string]struct {
		pw, code string
		want     int
	}{
		"short password": {"short", codeNow(e, seed), 400},
		"email password": {"ana@acme.example", codeNow(e, seed), 400},
		"wrong code":     {localTestPassword, "000000", 400},
		"replaced seed":  {localTestPassword, codeNow(e, oldSeed), 400},
		"empty code":     {localTestPassword, "", 400},
	} {
		if got := post(tc.pw, tc.code); got != tc.want {
			t.Errorf("%s: %d, want %d", name, got, tc.want)
		}
	}
	if got := post(localTestPassword, codeNow(e, seed)); got != http.StatusNoContent {
		t.Fatalf("setup: %d", got)
	}
	c.add(30 * time.Second)
	if got := post(localTestPassword, codeNow(e, seed)); got != http.StatusNotFound {
		t.Fatalf("link used twice: %d", got)
	}
	// Expired link.
	if err := e.s.cfg.Store.SetLocalSetup(ctx, "u1", h[:], c.now().Add(localSetupTTL), c.now()); err != nil {
		t.Fatal(err)
	}
	c.add(localSetupTTL + time.Second)
	localSetupInfo(t, e, "tok-1", http.StatusNotFound)
}

func TestLocalLogin(t *testing.T) {
	t.Parallel()
	e, c := newLocalEnv(t)
	seed := addLocalUser(t, e, "u1", "ana@acme.example", func(a *store.LocalAccount) { a.PortalRole = api.TenantRolePolicyEditor })
	c.add(30 * time.Second) // the setup used the current code
	st, out, b := localLogin(t, e, "ANA@acme.example", localTestPassword, codeNow(e, seed))
	if st != http.StatusOK || !strings.HasPrefix(out.Token, adminTokenPrefix) || out.Role != api.TenantRolePolicyEditor {
		t.Fatalf("login: %d %s", st, b)
	}
	if !out.ExpiresAt.Equal(e.s.now().Add(time.Hour)) {
		t.Errorf("expires %v", out.ExpiresAt)
	}
	code, id := whoami(t, e, out.Token)
	if code != http.StatusOK || id.TenantID != "acme" || id.TenantRole != api.TenantRolePolicyEditor {
		t.Fatalf("whoami %d %+v", code, id)
	}
	if a := lastAudit(t, e); a.Method != "local.login" || a.Actor != "local:ANA@acme.example" {
		t.Errorf("audit %+v", a)
	}
}

func TestLocalLoginRefusals(t *testing.T) {
	t.Parallel()
	e, c := newLocalEnv(t)
	seed := addLocalUser(t, e, "u1", "ana@acme.example", nil)
	addLocalUser(t, e, "u2", "bob@acme.example", func(a *store.LocalAccount) { a.PortalRole = "" })
	dis := addLocalUser(t, e, "u3", "cy@acme.example", func(a *store.LocalAccount) { a.Disabled = true })
	net := addLocalUser(t, e, "u4", "di@acme.example", func(a *store.LocalAccount) { a.AllowedCIDRs = []string{"10.0.0.0/8"} })
	e.adminDo("POST", "/v1/admin/tenants/acme/users", api.AdminUser{ID: "u5", Email: "plain@acme.example"}, 201)
	pend := "u6"
	e.adminDo("POST", "/v1/admin/tenants/acme/users", api.AdminUser{ID: pend, Email: "new@acme.example"}, 201)
	if err := e.s.cfg.Store.CreateLocalAccount(context.Background(), store.LocalAccount{UserID: pend, TenantID: "acme", PortalRole: "admin", CreatedAt: c.now()}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, email, pw, code, reason string
	}{
		{"unknown email", "nobody@acme.example", localTestPassword, codeNow(e, seed), localReasonUnknown},
		{"no local account", "plain@acme.example", localTestPassword, codeNow(e, seed), localReasonUnknown},
		{"wrong password", "ana@acme.example", localTestPassword + "x", codeNow(e, seed), localReasonPassword},
		{"wrong code", "ana@acme.example", localTestPassword, "123456", localReasonCode},
		{"no portal role", "bob@acme.example", localTestPassword, codeNow(e, seed), localReasonRole},
		{"disabled", "cy@acme.example", localTestPassword, codeNow(e, dis), localReasonDisabled},
		{"network", "di@acme.example", localTestPassword, codeNow(e, net), localReasonNetwork},
		{"not set up", "new@acme.example", localTestPassword, "123456", localReasonSetup},
	} {
		st, _, b := localLogin(t, e, tc.email, tc.pw, tc.code)
		if st != http.StatusUnauthorized || strings.TrimSpace(string(b)) != `{"error":"sign-in failed"}` {
			t.Errorf("%s: %d %s", tc.name, st, b)
			continue
		}
		if a := lastAudit(t, e); a.Method != "local.login.denied" || a.Path != "reason="+tc.reason {
			t.Errorf("%s: audit %s %s", tc.name, a.Method, a.Path)
		}
	}
	// Malformed bodies get the same answer.
	for _, body := range []any{"x", map[string]any{"email": "ana@acme.example", "extra": 1}, nil} {
		resp, b := e.do(e.admin, "POST", "/v1/auth/local/acme/login", body, nil)
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(b), localSignInError) {
			t.Errorf("body %v: %d %s", body, resp.StatusCode, b)
		}
	}
	// A user of acme cannot sign in through another tenant's URL.
	resp, _ := e.do(e.admin, "POST", "/v1/auth/local/beta/login", api.LocalLoginRequest{Email: "ana@acme.example", Password: localTestPassword, Code: codeNow(e, seed)}, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("other tenant: %d", resp.StatusCode)
	}
}

func TestLocalLoginLockout(t *testing.T) {
	t.Parallel()
	e, c := newLocalEnv(t)
	seed := addLocalUser(t, e, "u1", "ana@acme.example", nil)
	// Network refusals do not count: a user with limits elsewhere is not locked by outsiders.
	ctx := context.Background()
	a, _ := e.s.cfg.Store.LocalAccountByUser(ctx, "u1")
	a.AllowedCIDRs = []string{"10.0.0.0/8"}
	if err := e.s.cfg.Store.UpdateLocalAccountSettings(ctx, a); err != nil {
		t.Fatal(err)
	}
	for range 7 {
		localLogin(t, e, "ana@acme.example", "bad password!", "000000")
	}
	a.AllowedCIDRs = nil
	if err := e.s.cfg.Store.UpdateLocalAccountSettings(ctx, a); err != nil {
		t.Fatal(err)
	}
	for i := range localMaxFailures {
		pw := localTestPassword
		if i%2 == 0 {
			pw = "bad password!"
		}
		if st, _, _ := localLogin(t, e, "ana@acme.example", pw, "000000"); st != http.StatusUnauthorized {
			t.Fatalf("failure %d accepted", i)
		}
	}
	if st, _, _ := localLogin(t, e, "ana@acme.example", localTestPassword, codeNow(e, seed)); st != http.StatusUnauthorized {
		t.Fatal("locked account signed in")
	}
	if a := lastAudit(t, e); a.Path != "reason="+localReasonLocked {
		t.Errorf("audit %s", a.Path)
	}
	c.add(localLockout + time.Second)
	if st, _, b := localLogin(t, e, "ana@acme.example", localTestPassword, codeNow(e, seed)); st != http.StatusOK {
		t.Fatalf("after lockout: %d %s", st, b)
	}
}

func TestLocalLoginReplay(t *testing.T) {
	t.Parallel()
	e, c := newLocalEnv(t)
	seed := addLocalUser(t, e, "u1", "ana@acme.example", nil)
	c.add(30 * time.Second) // past the step used by the setup
	code := codeNow(e, seed)
	if st, _, b := localLogin(t, e, "ana@acme.example", localTestPassword, code); st != http.StatusOK {
		t.Fatalf("first: %d %s", st, b)
	}
	if st, _, _ := localLogin(t, e, "ana@acme.example", localTestPassword, code); st != http.StatusUnauthorized {
		t.Fatal("code accepted twice")
	}
	// The code of the setup step cannot be used to sign in either.
	e2, _ := newLocalEnv(t)
	seed2 := addLocalUser(t, e2, "u1", "ana@acme.example", nil)
	if st, _, _ := localLogin(t, e2, "ana@acme.example", localTestPassword, codeNow(e2, seed2)); st != http.StatusUnauthorized {
		t.Fatal("setup code reused for sign-in")
	}
	// Concurrent sign-ins with one code: exactly one wins.
	c.add(30 * time.Second)
	code = codeNow(e, seed)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for range 4 {
		wg.Go(func() {
			if st, _, _ := localLogin(t, e, "ana@acme.example", localTestPassword, code); st == http.StatusOK {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d concurrent sign-ins with one code succeeded", ok)
	}
}

func TestLocalLoginNetworks(t *testing.T) {
	t.Parallel()
	e, _ := newLocalEnv(t)
	for _, tc := range []struct {
		cidrs  []string
		remote string
		want   string
	}{
		{nil, "203.0.113.5:4000", ""},
		{[]string{"203.0.113.0/24"}, "203.0.113.5:4000", ""},
		{[]string{"203.0.113.0/24"}, "[::ffff:203.0.113.5]:4000", ""},
		{[]string{"203.0.113.0/24"}, "198.51.100.1:4000", localReasonNetwork},
		{[]string{"2001:db8::/32"}, "[2001:db8::1]:443", ""},
		{[]string{"2001:db8::/32"}, "203.0.113.5:4000", localReasonNetwork},
		{[]string{"10.0.0.0/8", "203.0.113.5/32"}, "203.0.113.5:1", ""},
		{[]string{"203.0.113.0/24"}, "garbage", localReasonNetwork},
	} {
		got := e.s.checkLocalSource(store.LocalAccount{AllowedCIDRs: tc.cidrs}, tc.remote)
		if got != tc.want {
			t.Errorf("%v from %s: %q, want %q", tc.cidrs, tc.remote, got, tc.want)
		}
	}
}

func TestLocalLoginCountries(t *testing.T) {
	t.Parallel()
	e, _ := newLocalEnv(t)
	it := store.LocalAccount{AllowedCountries: []string{"IT"}}
	// Without geolocation data, country limits refuse everyone.
	if got := e.s.checkLocalSource(it, "192.0.2.10:1"); got != localReasonCountry {
		t.Fatalf("no geo data: %q", got)
	}
	loadTestGeo(t, e.s, time.Now())
	for _, tc := range []struct {
		remote, want string
	}{
		{"192.0.2.10:1", ""},
		{"198.51.100.7:1", localReasonCountry},
		{"203.0.113.9:1", localReasonCountry}, // unknown to the data
	} {
		if got := e.s.checkLocalSource(it, tc.remote); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.remote, got, tc.want)
		}
	}
	both := store.LocalAccount{AllowedCIDRs: []string{"198.51.100.0/24"}, AllowedCountries: []string{"IT"}}
	if got := e.s.checkLocalSource(both, "198.51.100.7:1"); got != localReasonCountry {
		t.Errorf("both limits apply: %q", got)
	}
}

func TestLocalSessionFollowsAccount(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		change   func(e *env, a *store.LocalAccount)
		wantCode int
		wantRole string
	}{
		{"role lowered", func(_ *env, a *store.LocalAccount) { a.PortalRole = api.TenantRoleViewer }, 200, api.TenantRoleViewer},
		{"portal role removed", func(_ *env, a *store.LocalAccount) { a.PortalRole = "" }, 401, ""},
		{"network narrowed", func(_ *env, a *store.LocalAccount) { a.AllowedCIDRs = []string{"10.0.0.0/8"} }, 401, ""},
		{"country limit without data", func(_ *env, a *store.LocalAccount) { a.AllowedCountries = []string{"IT"} }, 401, ""},
		{"disabled", func(_ *env, a *store.LocalAccount) { a.Disabled = true }, 401, ""},
		{"reset", func(e *env, a *store.LocalAccount) {
			h := sha256.Sum256([]byte("again"))
			if err := e.s.cfg.Store.SetLocalSetup(context.Background(), a.UserID, h[:], e.s.now().Add(time.Hour), e.s.now()); err != nil {
				panic(err)
			}
		}, 401, ""},
		{"deleted", func(e *env, a *store.LocalAccount) {
			if err := e.s.cfg.Store.DeleteLocalAccount(context.Background(), "acme", a.UserID); err != nil {
				panic(err)
			}
		}, 401, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e, c := newLocalEnv(t)
			seed := addLocalUser(t, e, "u1", "ana@acme.example", nil)
			ctx := t.Context()
			c.add(30 * time.Second)
			st, out, b := localLogin(t, e, "ana@acme.example", localTestPassword, codeNow(e, seed))
			if st != http.StatusOK {
				t.Fatalf("login %d %s", st, b)
			}
			a, err := e.s.cfg.Store.LocalAccountByUser(ctx, "u1")
			if err != nil {
				t.Fatal(err)
			}
			tc.change(e, &a)
			if tc.name != "reset" && tc.name != "deleted" {
				if err := e.s.cfg.Store.UpdateLocalAccountSettings(ctx, a); err != nil {
					t.Fatal(err)
				}
			}
			code, id := whoami(t, e, out.Token)
			if code != tc.wantCode || code == 200 && id.TenantRole != tc.wantRole {
				t.Fatalf("whoami %d %+v", code, id)
			}
		})
	}
}

func TestLocalLoginUnknownUserHashes(t *testing.T) { // not parallel: it measures time
	e, _ := newLocalEnv(t)
	addLocalUser(t, e, "u1", "ana@acme.example", nil)
	// An unknown account must cost about as much as a wrong password: both run PBKDF2.
	timeIt := func(email string) time.Duration {
		start := time.Now()
		localLogin(t, e, email, "bad password!", "000000")
		return time.Since(start)
	}
	timeIt("ana@acme.example") // warm up
	known, unknown := timeIt("ana@acme.example"), timeIt("nobody@acme.example")
	if unknown < known/3 {
		t.Fatalf("unknown account answered in %v, known in %v", unknown, known)
	}
}

func TestLocalSecretsNotLogged(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	e := newEnvCfg(t, func(c *Config) {
		c.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "acme", Name: "Acme"}, 201)
	seed := addLocalUser(t, e, "u1", "ana@acme.example", nil)
	// The setup used the current step; the next one is still inside the window.
	code := localauth.TOTPCode(seed, e.s.now().Unix()/30+1)
	st, out, _ := localLogin(t, e, "ana@acme.example", localTestPassword, code)
	localLogin(t, e, "ana@acme.example", "wrong password!", "000000")
	es, err := e.s.cfg.Store.ListAudit(context.Background(), store.AuditFilter{TenantID: "acme", Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	all := logs.String()
	for _, a := range es {
		all += a.Actor + " " + a.Method + " " + a.Path
	}
	secrets := []string{localTestPassword, "wrong password!", base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(seed), "setup-u1"}
	if st == http.StatusOK {
		secrets = append(secrets, out.Token)
	}
	for _, s := range secrets {
		if strings.Contains(all, s) {
			t.Errorf("secret %q found in logs or audit", s)
		}
	}
}

func TestRoleAllowsLocalUsers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		role, method, path string
		want               bool
	}{
		{api.TenantRoleAdmin, "GET", "/v1/admin/tenants/acme/local-users", true},
		{api.TenantRoleAdmin, "POST", "/v1/admin/tenants/acme/local-users/u1/reset", true},
		{api.TenantRoleViewer, "GET", "/v1/admin/tenants/acme/local-users", false},
		{api.TenantRoleViewer, "GET", "/v1/admin/tenants/acme/local-users/u1", false},
		{api.TenantRolePolicyEditor, "GET", "/v1/admin/tenants/acme/local-users", false},
		{api.TenantRolePolicyEditor, "PUT", "/v1/admin/tenants/acme/local-users/u1", false},
		{api.TenantRoleViewer, "GET", "/v1/admin/tenants/acme/local-users-x", true}, // not the local users route
	} {
		if got := roleAllows(tc.role, tc.method, tc.path, "acme"); got != tc.want {
			t.Errorf("%s %s %s = %v, want %v", tc.role, tc.method, tc.path, got, tc.want)
		}
	}
}

// TestLocalLoginInactiveUser: a user deactivated by SCIM can neither sign in nor keep a session.
func TestLocalLoginInactiveUser(t *testing.T) {
	t.Parallel()
	e, c := newLocalEnv(t)
	seed := addLocalUser(t, e, "u1", "ana@acme.example", nil)
	c.add(30 * time.Second)
	st, out, b := localLogin(t, e, "ana@acme.example", localTestPassword, codeNow(e, seed))
	if st != http.StatusOK {
		t.Fatalf("login %d %s", st, b)
	}
	if err := e.s.cfg.Store.PutSCIMUser(t.Context(), store.SCIMUser{ID: "u1", TenantID: "acme", Email: "ana@acme.example", Name: "Ana", Active: false}); err != nil {
		t.Fatal(err)
	}
	if code, _ := whoami(t, e, out.Token); code != http.StatusUnauthorized {
		t.Errorf("session of an inactive user: %d", code)
	}
	c.add(30 * time.Second)
	if st, _, _ := localLogin(t, e, "ana@acme.example", localTestPassword, codeNow(e, seed)); st != http.StatusUnauthorized {
		t.Fatalf("inactive user signed in: %d", st)
	}
	if a := lastAudit(t, e); a.Path != "reason="+localReasonDisabled {
		t.Errorf("audit %s", a.Path)
	}
}

// TestLocalLoginParallelGuesses: parallel attempts get no more answers than the lockout
// allows (ADR-0061).
func TestLocalLoginParallelGuesses(t *testing.T) {
	t.Parallel()
	e, c := newLocalEnv(t)
	e.s.hashSlots = make(chan struct{}, 25) // all at once: a slow machine must not answer "busy"
	addLocalUser(t, e, "u1", "ana@acme.example", nil)
	useLightHash(t, e, "u1")
	c.add(30 * time.Second)
	var wg sync.WaitGroup
	for range 25 {
		wg.Go(func() {
			if st, _, b := localLogin(t, e, "ana@acme.example", localTestPassword, "000000"); st != http.StatusUnauthorized {
				t.Errorf("status %d %s", st, b)
			}
		})
	}
	wg.Wait()
	rows, err := e.s.cfg.Store.ListAudit(context.Background(), store.AuditFilter{TenantID: "acme", Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, r := range rows {
		n[r.Path]++
	}
	if n["reason="+localReasonCode] != localMaxFailures || n["reason="+localReasonLocked] != 25-localMaxFailures {
		t.Fatalf("audit %v, want %d codes checked", n, localMaxFailures)
	}
}

// TestLocalLoginBusy: no password hash is computed without a free slot.
func TestLocalLoginBusy(t *testing.T) {
	t.Parallel()
	e, _ := newLocalEnv(t)
	e.s.hashSlots = make(chan struct{}) // never free
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := e.s.hashPassword(ctx, func() { t.Error("ran without a slot") }); !errors.Is(err, errHashBusy) {
		t.Fatalf("got %v", err)
	}
}

// The longest password that the setup accepts is 128 characters of 4 bytes.
func TestLocalLoginLongestPassword(t *testing.T) {
	t.Parallel()
	e, c := newLocalEnv(t)
	seed := addLocalUser(t, e, "u1", "ana@acme.example", nil)
	c.add(30 * time.Second)
	pw := strings.Repeat("\U0001F512", 128)
	if err := localauth.ValidPassword(pw, "ana@acme.example"); err != nil {
		t.Fatal(err)
	}
	st := e.s.cfg.Store
	a, err := st.LocalAccountByUser(t.Context(), "u1")
	if err != nil {
		t.Fatal(err)
	}
	if a.PasswordHash, err = localauth.HashPassword(pw); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteLocalAccount(t.Context(), "acme", "u1"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateLocalAccount(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	if code, _, b := localLogin(t, e, "ana@acme.example", pw, codeNow(e, seed)); code != http.StatusOK {
		t.Fatalf("login: %d %s", code, b)
	}
}
