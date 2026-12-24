package controlplane

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

func TestSignInSettingsETag(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	meta := newFakeSAMLIdP(t, now).metadataXML(t, now)
	roles := map[string]string{"admins": "admin"}
	for _, tc := range []struct {
		name         string
		first, other any
	}{
		{"oidc", api.TenantOIDC{Issuer: "https://idp.example.com", ClientID: "one", ClientSecret: "first-secret", GroupRoles: roles},
			api.TenantOIDC{Issuer: "https://idp.example.com", ClientID: "one", ClientSecret: "second-secret", GroupRoles: roles}},
		{"saml", api.TenantSAML{IDPMetadataXML: meta, GroupAttribute: "groups", GroupRoles: roles},
			api.TenantSAML{IDPMetadataXML: meta, GroupAttribute: "memberOf", GroupRoles: roles}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.setupTenant(1)
			path := "/v1/admin/tenants/acme/" + tc.name
			do := func(method string, body any, want int, hdr ...string) string {
				t.Helper()
				h := map[string]string{"Authorization": "Bearer " + testToken}
				for i := 0; i < len(hdr); i += 2 {
					h[hdr[i]] = hdr[i+1]
				}
				resp, b := e.do(e.admin, method, path, body, h)
				if resp.StatusCode != want {
					t.Fatalf("%s %v: status %d, want %d: %s", method, hdr, resp.StatusCode, want, b)
				}
				if want == http.StatusPreconditionFailed && !strings.Contains(string(b), "changed since they were read") {
					t.Fatalf("%s %v: message %s", method, hdr, b)
				}
				return resp.Header.Get("ETag")
			}

			do("PUT", tc.first, 412, "If-Match", `"old"`) // nothing stored yet
			do("PUT", tc.first, 412, "If-Match", "*")
			v1 := do("PUT", tc.first, 200, "If-None-Match", "*")
			if v1 == "" || do("GET", nil, 200) != v1 {
				t.Fatal("GET and PUT do not agree on the ETag")
			}
			if got := do("PUT", tc.other, 412, "If-None-Match", "*"); got != v1 {
				t.Fatalf("ETag of the refusal = %q, want %q", got, v1)
			}

			// The other settings differ only in the client secret for OIDC, which no answer shows.
			v2 := do("PUT", tc.other, 200, "If-Match", v1)
			if v2 == v1 {
				t.Fatal("a save kept the ETag")
			}
			do("PUT", tc.first, 412, "If-Match", v1)
			do("DELETE", nil, 412, "If-Match", v1)
			if got := do("GET", nil, 200); got != v2 {
				t.Fatalf("a refused request changed the settings: %q, want %q", got, v2)
			}

			// Without a condition everything works as before.
			v3 := do("PUT", tc.other, 200)
			do("DELETE", nil, 204, "If-Match", v3)
			do("DELETE", nil, 404, "If-Match", v3)
			if again := do("PUT", tc.other, 200, "If-None-Match", "*"); again == v3 {
				t.Fatal("deleted and created again with the same ETag")
			}
			do("DELETE", nil, 204)
		})
	}
}

// Of several admins who save the same version at once, exactly one succeeds.
func TestSignInSettingsConcurrentSaves(t *testing.T) {
	e := newEnv(t)
	e.setupTenant(1)
	body := api.TenantOIDC{Issuer: "https://idp.example.com", ClientID: "one", GroupRoles: map[string]string{"admins": "admin"}}
	hdr := map[string]string{"Authorization": "Bearer " + testToken}
	resp, b := e.do(e.admin, "PUT", "/v1/admin/tenants/acme/oidc", body, hdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT: %d %s", resp.StatusCode, b)
	}
	hdr["If-Match"] = resp.Header.Get("ETag")
	codes := make([]int, 8)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Go(func() {
			resp, _ := e.do(e.admin, "PUT", "/v1/admin/tenants/acme/oidc", body, hdr)
			codes[i] = resp.StatusCode
		})
	}
	wg.Wait()
	ok := 0
	for _, c := range codes {
		switch c {
		case http.StatusOK:
			ok++
		case http.StatusPreconditionFailed:
		default:
			t.Fatalf("status codes %v", codes)
		}
	}
	if ok != 1 {
		t.Fatalf("%d saves succeeded, want 1: %v", ok, codes)
	}
	var info api.AdminInfo
	if err := json.Unmarshal(e.adminDo("GET", "/v1/admin/info", nil, 200), &info); err != nil || !strings.Contains(strings.Join(info.Features, " "), "signin-etag") {
		t.Fatalf("features %v, err %v", info.Features, err)
	}
}
