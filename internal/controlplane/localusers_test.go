package controlplane

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/store"
)

func setupTokenFromURL(t *testing.T, setupURL string) string {
	t.Helper()
	_, tok, ok := strings.Cut(setupURL, "/admin/#/local-setup?token=")
	if !ok || tok == "" {
		t.Fatalf("unexpected setupUrl %q", setupURL)
	}
	return tok
}

func completeLocalSetup(t *testing.T, e *env, setupURL string) []byte {
	t.Helper()
	tok := setupTokenFromURL(t, setupURL)
	info := localSetupInfo(t, e, tok, http.StatusOK)
	seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(info.Secret)
	if err != nil {
		t.Fatal(err)
	}
	resp, b := e.do(e.admin, "POST", "/v1/auth/local/setup", api.LocalSetupRequest{
		Token:    tok,
		Password: localTestPassword,
		Code:     codeNow(e, seed),
	}, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("setup: %d %s", resp.StatusCode, b)
	}
	return seed
}

func TestLocalUsersCRUD(t *testing.T) {
	t.Parallel()
	e, c := newLocalEnv(t)

	var created api.LocalUserSetup
	b := e.adminDo("POST", "/v1/admin/tenants/acme/local-users", api.LocalUserRequest{
		Email:      "ana@acme.example",
		Name:       "Ana",
		PortalRole: api.TenantRoleViewer,
	}, http.StatusCreated)
	if err := json.Unmarshal(b, &created); err != nil {
		t.Fatal(err)
	}
	tok := setupTokenFromURL(t, created.SetupURL)
	if created.User.ID == "" || created.User.Email != "ana@acme.example" || created.User.Name != "Ana" {
		t.Fatalf("created user %+v", created.User)
	}
	if created.User.State != api.LocalUserSetupPending || created.User.Devices || created.User.PortalRole != api.TenantRoleViewer {
		t.Fatalf("created state/devices/role %+v", created.User)
	}
	if !created.ExpiresAt.Equal(c.now().Add(localSetupTTL)) {
		t.Errorf("expires %v, want %v", created.ExpiresAt, c.now().Add(localSetupTTL))
	}

	// List and get never leak the setup token.
	listRaw := e.adminDo("GET", "/v1/admin/tenants/acme/local-users", nil, http.StatusOK)
	if strings.Contains(string(listRaw), tok) {
		t.Fatalf("list leaks setup token: %s", listRaw)
	}
	var list []api.LocalUser
	if err := json.Unmarshal(listRaw, &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != created.User.ID || list[0].State != api.LocalUserSetupPending {
		t.Fatalf("list %+v", list)
	}

	getRaw := e.adminDo("GET", "/v1/admin/tenants/acme/local-users/"+created.User.ID, nil, http.StatusOK)
	if strings.Contains(string(getRaw), tok) {
		t.Fatalf("get leaks setup token: %s", getRaw)
	}
	var got api.LocalUser
	if err := json.Unmarshal(getRaw, &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != created.User.ID || got.Email != "ana@acme.example" || got.State != api.LocalUserSetupPending {
		t.Fatalf("get %+v", got)
	}

	// Update normalizes CIDRs and countries and ignores email and name.
	var updated api.LocalUser
	upRaw := e.adminDo("PUT", "/v1/admin/tenants/acme/local-users/"+created.User.ID, api.LocalUserRequest{
		Email:            "ignored@acme.example",
		Name:             "Ignored",
		PortalRole:       api.TenantRoleAdmin,
		Devices:          true,
		AllowedCIDRs:     []string{"10.1.2.3/8", "10.9.8.7/8"},
		AllowedCountries: []string{" it ", "de", "IT"},
	}, http.StatusOK)
	if err := json.Unmarshal(upRaw, &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Email != "ana@acme.example" || updated.Name != "Ana" {
		t.Errorf("email/name changed on PUT: %+v", updated)
	}
	if updated.PortalRole != api.TenantRoleAdmin || !updated.Devices {
		t.Errorf("role/devices %+v", updated)
	}
	if !slices.Equal(updated.AllowedCIDRs, []string{"10.0.0.0/8"}) {
		t.Errorf("cidrs %v", updated.AllowedCIDRs)
	}
	if !slices.Equal(updated.AllowedCountries, []string{"IT", "DE"}) {
		t.Errorf("countries %v", updated.AllowedCountries)
	}

	// Delete removes only the local account; the directory user stays.
	e.adminDo("DELETE", "/v1/admin/tenants/acme/local-users/"+created.User.ID, nil, http.StatusNoContent)
	e.adminDo("GET", "/v1/admin/tenants/acme/local-users/"+created.User.ID, nil, http.StatusNotFound)

	var users []api.AdminUser
	if err := json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/acme/users", nil, http.StatusOK), &users); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, u := range users {
		if u.ID == created.User.ID && u.Email == "ana@acme.example" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("directory user %s missing after delete: %+v", created.User.ID, users)
	}
}

func TestLocalUsersValidation(t *testing.T) {
	t.Parallel()
	e, _ := newLocalEnv(t)

	tooManyCIDRs := make([]string, localMaxCIDRs+1)
	for i := range tooManyCIDRs {
		tooManyCIDRs[i] = fmt.Sprintf("10.0.%d.0/24", i)
	}
	tooManyCountries := make([]string, localMaxCountries+1)
	for i := range tooManyCountries {
		tooManyCountries[i] = string([]byte{byte('A' + i/26), byte('A' + i%26)})
	}

	for _, tc := range []struct {
		name string
		req  api.LocalUserRequest
	}{
		{"bad role", api.LocalUserRequest{Email: "a@acme.example", PortalRole: "owner"}},
		{"bad cidr", api.LocalUserRequest{Email: "a@acme.example", AllowedCIDRs: []string{"not-a-cidr"}}},
		{"bad country", api.LocalUserRequest{Email: "a@acme.example", AllowedCountries: []string{"XX1"}}},
		{"65 cidrs", api.LocalUserRequest{Email: "a@acme.example", AllowedCIDRs: tooManyCIDRs}},
		{"301 countries", api.LocalUserRequest{Email: "a@acme.example", AllowedCountries: tooManyCountries}},
		{"missing email", api.LocalUserRequest{PortalRole: api.TenantRoleViewer}},
		{"email without at", api.LocalUserRequest{Email: "ana.acme.example"}},
		{"email with space", api.LocalUserRequest{Email: "ana @acme.example"}},
		{"email with two ats", api.LocalUserRequest{Email: "a@b@acme.example"}},
		{"email too long", api.LocalUserRequest{Email: strings.Repeat("a", 245) + "@acme.exam"}},
		{"name too long", api.LocalUserRequest{Email: "a@acme.example", Name: strings.Repeat("x", localMaxNameLen+1)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e.adminDo("POST", "/v1/admin/tenants/acme/local-users", tc.req, http.StatusBadRequest)
		})
	}

	// Duplicate email in another case answers 409.
	e.adminDo("POST", "/v1/admin/tenants/acme/local-users", api.LocalUserRequest{Email: "ana@acme.example"}, http.StatusCreated)
	e.adminDo("POST", "/v1/admin/tenants/acme/local-users", api.LocalUserRequest{Email: "ANA@ACME.EXAMPLE"}, http.StatusConflict)
}

func TestLocalUsersAttachExistingUser(t *testing.T) {
	t.Parallel()
	e, _ := newLocalEnv(t)

	e.adminDo("POST", "/v1/admin/tenants/acme/users", api.AdminUser{
		ID:    "dir-u1",
		Email: "bob@acme.example",
		Name:  "Bob",
	}, http.StatusCreated)

	var setup api.LocalUserSetup
	b := e.adminDo("POST", "/v1/admin/tenants/acme/local-users", api.LocalUserRequest{
		Email:      "BOB@acme.example",
		PortalRole: api.TenantRoleAdmin,
	}, http.StatusCreated)
	if err := json.Unmarshal(b, &setup); err != nil {
		t.Fatal(err)
	}
	if setup.User.ID != "dir-u1" || setup.User.Email != "bob@acme.example" || setup.User.Name != "Bob" {
		t.Fatalf("attached user %+v", setup.User)
	}

	var got api.LocalUser
	if err := json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/acme/local-users/dir-u1", nil, http.StatusOK), &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != "dir-u1" {
		t.Fatalf("get attached %+v", got)
	}
}

func TestLocalUserResetRevokesSessions(t *testing.T) {
	t.Parallel()
	e, c := newLocalEnv(t)

	var s1 api.LocalUserSetup
	b := e.adminDo("POST", "/v1/admin/tenants/acme/local-users", api.LocalUserRequest{
		Email:      "ana@acme.example",
		PortalRole: api.TenantRoleAdmin,
	}, http.StatusCreated)
	if err := json.Unmarshal(b, &s1); err != nil {
		t.Fatal(err)
	}
	id := s1.User.ID
	tok1 := setupTokenFromURL(t, s1.SetupURL)
	seed1 := completeLocalSetup(t, e, s1.SetupURL)

	c.add(30 * time.Second)
	st, sess1, body := localLogin(t, e, "ana@acme.example", localTestPassword, codeNow(e, seed1))
	if st != http.StatusOK {
		t.Fatalf("login 1: %d %s", st, body)
	}
	if code, _ := whoami(t, e, sess1.Token); code != http.StatusOK {
		t.Fatalf("whoami before reset: %d", code)
	}

	// Reset revokes existing sessions, sets state back to setup-pending and invalidates the old link.
	var s2 api.LocalUserSetup
	b = e.adminDo("POST", "/v1/admin/tenants/acme/local-users/"+id+"/reset", nil, http.StatusOK)
	if err := json.Unmarshal(b, &s2); err != nil {
		t.Fatal(err)
	}
	if s2.User.State != api.LocalUserSetupPending {
		t.Fatalf("state after reset %q", s2.User.State)
	}
	if code, _ := whoami(t, e, sess1.Token); code != http.StatusUnauthorized {
		t.Fatalf("whoami after reset: %d", code)
	}
	localSetupInfo(t, e, tok1, http.StatusNotFound)

	// Resetting again also invalidates the unused setup link from the first reset.
	tok2 := setupTokenFromURL(t, s2.SetupURL)
	var s3 api.LocalUserSetup
	b = e.adminDo("POST", "/v1/admin/tenants/acme/local-users/"+id+"/reset", nil, http.StatusOK)
	if err := json.Unmarshal(b, &s3); err != nil {
		t.Fatal(err)
	}
	localSetupInfo(t, e, tok2, http.StatusNotFound)

	// Disabling with PUT revokes existing sessions.
	seed3 := completeLocalSetup(t, e, s3.SetupURL)
	c.add(30 * time.Second)
	st, sess2, body := localLogin(t, e, "ana@acme.example", localTestPassword, codeNow(e, seed3))
	if st != http.StatusOK {
		t.Fatalf("login 2: %d %s", st, body)
	}
	if code, _ := whoami(t, e, sess2.Token); code != http.StatusOK {
		t.Fatalf("whoami before disable: %d", code)
	}
	var disabled api.LocalUser
	b = e.adminDo("PUT", "/v1/admin/tenants/acme/local-users/"+id, api.LocalUserRequest{
		PortalRole: api.TenantRoleAdmin,
		Disabled:   true,
	}, http.StatusOK)
	if err := json.Unmarshal(b, &disabled); err != nil {
		t.Fatal(err)
	}
	if disabled.State != api.LocalUserDisabled {
		t.Fatalf("state after disable %q", disabled.State)
	}
	if code, _ := whoami(t, e, sess2.Token); code != http.StatusUnauthorized {
		t.Fatalf("whoami after disable: %d", code)
	}
	// Re-enabling does not resurrect the revoked session.
	e.adminDo("PUT", "/v1/admin/tenants/acme/local-users/"+id, api.LocalUserRequest{
		PortalRole: api.TenantRoleAdmin,
		Disabled:   false,
	}, http.StatusOK)
	if code, _ := whoami(t, e, sess2.Token); code != http.StatusUnauthorized {
		t.Fatalf("whoami after re-enable: %d", code)
	}

	// Signing out everywhere ends the sessions and keeps the account usable.
	c.add(30 * time.Second)
	st, sess, body := localLogin(t, e, "ana@acme.example", localTestPassword, codeNow(e, seed3))
	if st != http.StatusOK {
		t.Fatalf("login before sign-out: %d %s", st, body)
	}
	e.adminDo("POST", "/v1/admin/tenants/acme/local-users/"+id+"/sign-out", nil, http.StatusNoContent)
	if code, _ := whoami(t, e, sess.Token); code != http.StatusUnauthorized {
		t.Fatalf("whoami after sign-out: %d", code)
	}
	e.adminDo("POST", "/v1/admin/tenants/acme/local-users/nobody/sign-out", nil, http.StatusNotFound)

	// Deleting revokes existing sessions.
	c.add(30 * time.Second)
	st, sess3, body := localLogin(t, e, "ana@acme.example", localTestPassword, codeNow(e, seed3))
	if st != http.StatusOK {
		t.Fatalf("login 3: %d %s", st, body)
	}
	if code, _ := whoami(t, e, sess3.Token); code != http.StatusOK {
		t.Fatalf("whoami before delete: %d", code)
	}
	e.adminDo("DELETE", "/v1/admin/tenants/acme/local-users/"+id, nil, http.StatusNoContent)
	if code, _ := whoami(t, e, sess3.Token); code != http.StatusUnauthorized {
		t.Fatalf("whoami after delete: %d", code)
	}
}

func TestLocalUsersOtherTenant(t *testing.T) {
	t.Parallel()
	e, _ := newLocalEnv(t)
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "beta", Name: "Beta"}, http.StatusCreated)

	var created api.LocalUserSetup
	b := e.adminDo("POST", "/v1/admin/tenants/acme/local-users", api.LocalUserRequest{
		Email:      "ana@acme.example",
		PortalRole: api.TenantRoleAdmin,
	}, http.StatusCreated)
	if err := json.Unmarshal(b, &created); err != nil {
		t.Fatal(err)
	}
	id := created.User.ID

	e.adminDo("GET", "/v1/admin/tenants/beta/local-users/"+id, nil, http.StatusNotFound)
	e.adminDo("PUT", "/v1/admin/tenants/beta/local-users/"+id, api.LocalUserRequest{PortalRole: api.TenantRoleViewer}, http.StatusNotFound)
	e.adminDo("DELETE", "/v1/admin/tenants/beta/local-users/"+id, nil, http.StatusNotFound)
	e.adminDo("POST", "/v1/admin/tenants/beta/local-users/"+id+"/reset", nil, http.StatusNotFound)

	// The account in acme is untouched.
	e.adminDo("GET", "/v1/admin/tenants/acme/local-users/"+id, nil, http.StatusOK)
}

func TestLocalUsersAuditNoSecrets(t *testing.T) {
	t.Parallel()
	e, _ := newLocalEnv(t)

	var s1 api.LocalUserSetup
	b := e.adminDo("POST", "/v1/admin/tenants/acme/local-users", api.LocalUserRequest{
		Email:      "ana@acme.example",
		PortalRole: api.TenantRoleAdmin,
	}, http.StatusCreated)
	if err := json.Unmarshal(b, &s1); err != nil {
		t.Fatal(err)
	}
	tok1 := setupTokenFromURL(t, s1.SetupURL)

	var s2 api.LocalUserSetup
	b = e.adminDo("POST", "/v1/admin/tenants/acme/local-users/"+s1.User.ID+"/reset", nil, http.StatusOK)
	if err := json.Unmarshal(b, &s2); err != nil {
		t.Fatal(err)
	}
	tok2 := setupTokenFromURL(t, s2.SetupURL)

	es, err := e.s.cfg.Store.ListAudit(context.Background(), store.AuditFilter{AllTenants: true, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(es) < 2 {
		t.Fatalf("expected audit entries, got %d", len(es))
	}
	for _, entry := range es {
		line := entry.Actor + " " + entry.Method + " " + entry.Path
		for _, secret := range []string{tok1, tok2, s1.SetupURL, s2.SetupURL} {
			if strings.Contains(line, secret) {
				t.Errorf("audit entry %+v contains setup secret", entry)
			}
		}
	}
}
