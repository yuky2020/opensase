package controlplane

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

func TestSAMLMetadataRefresh(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	first, second, other := newFakeSAMLIdP(t, now), newFakeSAMLIdP(t, now), newFakeSAMLIdP(t, now)
	other.entityID = "https://other.example.com/metadata"
	var body atomic.Value
	var onFetch atomic.Pointer[func()]
	body.Store(first.metadataXML(t, now))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if f := onFetch.Load(); f != nil {
			(*f)()
		}
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	t.Cleanup(srv.Close)
	e := newEnvCfg(t, func(cfg *Config) { cfg.ListClient = srv.Client() })
	e.setupTenant(1)
	ctx := context.Background()
	roles := map[string]string{"admins": api.TenantRoleAdmin}
	e.adminDo(http.MethodPut, "/v1/admin/tenants/acme/saml", api.TenantSAML{IDPMetadataURL: srv.URL + "/m.xml", GroupAttribute: "groups", GroupRoles: roles}, http.StatusOK)
	stored := func() string {
		t.Helper()
		c, err := e.s.cfg.Store.GetTenantSAML(ctx, "acme")
		if err != nil {
			t.Fatal(err)
		}
		return c.IDPMetadata
	}

	rotated := second.metadataXML(t, now)
	body.Store(rotated)
	e.s.refreshSAMLMetadata(ctx)
	if stored() != rotated {
		t.Fatal("the new signing certificate was not picked up")
	}
	for name, bad := range map[string]string{"invalid document": "<not-xml", "another entity ID": other.metadataXML(t, now)} {
		body.Store(bad)
		if changed, err := e.s.refreshTenantSAML(ctx, "acme"); err == nil || changed {
			t.Fatalf("%s: changed=%v err=%v", name, changed, err)
		}
		if stored() != rotated {
			t.Fatalf("%s replaced the metadata", name)
		}
	}

	// An admin pastes the metadata while a refresh is on its way.
	pasted := first.metadataXML(t, now)
	save := func() {
		onFetch.Store(nil)
		e.adminDo(http.MethodPut, "/v1/admin/tenants/acme/saml", api.TenantSAML{IDPMetadataXML: pasted, GroupAttribute: "groups", GroupRoles: roles}, http.StatusOK)
	}
	onFetch.Store(&save)
	body.Store(newFakeSAMLIdP(t, now).metadataXML(t, now))
	if changed, err := e.s.refreshTenantSAML(ctx, "acme"); err != nil || changed {
		t.Fatalf("concurrent save: changed=%v err=%v", changed, err)
	}
	if stored() != pasted {
		t.Fatal("the refresh overwrote what the admin saved")
	}
	// Pasted metadata has no URL: never refreshed.
	e.s.refreshSAMLMetadata(ctx)
	if stored() != pasted {
		t.Fatal("pasted metadata was changed")
	}
}
