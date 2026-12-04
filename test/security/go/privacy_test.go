package securitytest

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

// TestUserDataProtection covers user data export and erasure (ADR-0036) and per-tenant data
// retention (ADR-0039): only a tenant admin may export, erase or change retention, never
// across tenants; an export holds only that user's data; an erased user's device is refused
// by the Control Plane and the Edge at once.
func TestUserDataProtection(t *testing.T) {
	f := stack(t)
	userPath := func(tenant, user string) string { return "/tenants/" + tenant + "/users/" + user }
	as := func(tok, method, path string) resp {
		return do(f.anon(), method, f.cpURL+"/v1/admin"+path, nil, map[string]string{"Authorization": "Bearer " + tok})
	}
	newUser := func(label string) (string, error) {
		id := "user-" + f.run + "-" + label
		_, err := decode[api.AdminUser](f.admin("POST", "/tenants/"+f.tA+"/users", api.AdminUser{ID: id, Email: id + "@sectest.test"}))
		return id, err
	}
	token := func(tenant, role string) (api.AdminTokenCreated, error) {
		return decode[api.AdminTokenCreated](f.admin("POST", "/tenants/"+tenant+"/admin-tokens",
			api.AdminTokenRequest{Name: "sectest-" + f.run + "-" + role, ValidFor: 600, Role: role}))
	}

	check(t, "SEC-PRIV-001", "export and erase need the tenant admin role and never cross tenants", "", func(t *testing.T) error {
		victim, err := newUser("priv-roles")
		if err != nil {
			return err
		}
		defer f.admin("DELETE", userPath(f.tA, victim), nil)
		var toks []api.AdminTokenCreated
		defer func() {
			for _, c := range toks {
				f.admin("POST", "/tenants/"+c.TenantID+"/admin-tokens/"+c.ID+"/revoke", nil)
			}
		}()
		var errs []error
		for _, x := range []struct {
			tenant, role string
			want         int
		}{
			{f.tA, api.TenantRoleViewer, http.StatusForbidden},
			{f.tA, api.TenantRolePolicyEditor, http.StatusForbidden},
			{f.tB, api.TenantRoleAdmin, http.StatusNotFound}, // another tenant: not even existence
		} {
			c, err := token(x.tenant, x.role)
			if err != nil {
				return fmt.Errorf("token %s/%s: %w", x.tenant, x.role, err)
			}
			toks = append(toks, c)
			for _, m := range []struct{ method, path string }{
				{"POST", userPath(f.tA, victim) + "/export"},
				{"DELETE", userPath(f.tA, victim)},
			} {
				if r := as(c.Token, m.method, m.path); r.code != x.want {
					errs = append(errs, fmt.Errorf("%s token of %s: %s %s: %s, want %d", x.role, x.tenant, m.method, m.path, r, x.want))
				}
			}
		}
		// A read method must not export: GET is not routed.
		if r := f.admin("GET", userPath(f.tA, victim)+"/export", nil); r.code/100 == 2 {
			errs = append(errs, fmt.Errorf("GET export answered: %s", r))
		}
		// Nobody was erased by the refused calls.
		if r := f.admin("POST", userPath(f.tA, victim)+"/export", nil); r.code != http.StatusOK {
			errs = append(errs, fmt.Errorf("victim gone after refused calls: %s", r))
		}
		return errors.Join(errs...)
	})

	check(t, "SEC-PRIV-002", "an export holds only the exported user's devices and flow records", "", func(t *testing.T) error {
		ux, err := newUser("priv-x")
		if err != nil {
			return err
		}
		defer f.admin("DELETE", userPath(f.tA, ux), nil)
		uy, err := newUser("priv-y")
		if err != nil {
			return err
		}
		defer f.admin("DELETE", userPath(f.tA, uy), nil)
		dx, err := f.enrollDevice(f.tA, ux, "sectest-priv-x")
		if err != nil {
			return err
		}
		dy, err := f.enrollDevice(f.tA, uy, "sectest-priv-y")
		if err != nil {
			return err
		}
		for _, d := range []*ident{dx, dy} {
			// The Control Plane stamps the sender's device ID on every record.
			batch := api.FlowBatch{Records: []api.FlowRecord{{Start: time.Now(), DeviceID: dx.id}}}
			if r := do(f.cp(d.cert), "POST", f.cpURL+"/v1/flows", batch, nil); r.code/100 != 2 {
				return fmt.Errorf("flow upload: %s", r)
			}
		}
		x, err := decode[api.UserExport](f.admin("POST", userPath(f.tA, ux)+"/export", nil))
		if err != nil {
			return err
		}
		var errs []error
		if len(x.Devices) != 1 || x.Devices[0].ID != dx.id {
			errs = append(errs, fmt.Errorf("export devices: %+v, want only %s", x.Devices, dx.id))
		}
		if len(x.Flows) != 1 {
			errs = append(errs, fmt.Errorf("export has %d flow records, want 1 (the forged device ID of user y must not count)", len(x.Flows)))
		}
		for _, fl := range x.Flows {
			if fl.DeviceID != dx.id {
				errs = append(errs, fmt.Errorf("export holds a flow record of device %s", fl.DeviceID))
			}
		}
		return errors.Join(errs...)
	})

	check(t, "SEC-PRIV-003", "an erased user's device is refused by the Control Plane and the Edge", "", func(t *testing.T) error {
		u, err := newUser("priv-erase")
		if err != nil {
			return err
		}
		d, err := f.enrollDevice(f.tA, u, "sectest-priv-erase")
		if err != nil {
			f.admin("DELETE", userPath(f.tA, u), nil)
			return err
		}
		if err := f.sessionOK(d.cert, 30*time.Second); err != nil {
			f.admin("DELETE", userPath(f.tA, u), nil)
			return skipf("control: device session before erasure: %v", err)
		}
		gone, err := decode[api.UserErased](f.admin("DELETE", userPath(f.tA, u), nil))
		if err != nil {
			return err
		}
		var errs []error
		if len(gone.Devices) != 1 || gone.Devices[0] != d.id {
			errs = append(errs, fmt.Errorf("erased devices %v, want [%s]", gone.Devices, d.id))
		}
		for _, p := range []string{"/v1/snapshot", "/v1/mesh/peers"} {
			if err := refused(do(f.cp(d.cert), "GET", f.cpURL+p, nil, nil), "erased device GET "+p, http.StatusUnauthorized, http.StatusForbidden); err != nil {
				errs = append(errs, err)
			}
		}
		// The Edge drops the device at the peer sync the erasure wakes.
		deadline := time.Now().Add(20 * time.Second)
		for {
			r := f.session(d.cert)
			if edgeDenied(r, "erased device") == nil {
				break
			}
			if time.Now().After(deadline) {
				errs = append(errs, fmt.Errorf("Edge still sets up sessions for the erased device after 20s: %s", r))
				break
			}
			time.Sleep(2 * time.Second)
		}
		if r := f.admin("POST", userPath(f.tA, u)+"/export", nil); r.code != http.StatusNotFound {
			errs = append(errs, fmt.Errorf("export after erasure: %s, want 404", r))
		}
		return errors.Join(errs...)
	})

	check(t, "SEC-PRIV-004", "only a tenant admin may change data retention, within 0..365 days, never across tenants", "", func(t *testing.T) error {
		retPath := "/tenants/" + f.tA + "/retention"
		orig, err := decode[api.TenantRetention](f.admin("GET", retPath, nil))
		if err != nil {
			return fmt.Errorf("read current retention: %w", err)
		}
		defer f.admin("PUT", retPath, api.TenantRetention{FlowDays: orig.FlowDays, ExperienceDays: orig.ExperienceDays})
		var toks []api.AdminTokenCreated
		defer func() {
			for _, c := range toks {
				f.admin("POST", "/tenants/"+c.TenantID+"/admin-tokens/"+c.ID+"/revoke", nil)
			}
		}()
		putAs := func(tok string, body api.TenantRetention) resp {
			return do(f.anon(), "PUT", f.cpURL+"/v1/admin"+retPath, body, map[string]string{"Authorization": "Bearer " + tok})
		}
		var errs []error
		for _, x := range []struct {
			tenant, role     string
			wantGet, wantPut int
		}{
			{f.tA, api.TenantRoleViewer, http.StatusOK, http.StatusForbidden},
			{f.tA, api.TenantRolePolicyEditor, http.StatusOK, http.StatusForbidden},
			{f.tB, api.TenantRoleAdmin, http.StatusNotFound, http.StatusNotFound}, // another tenant: not even existence
		} {
			c, err := token(x.tenant, x.role)
			if err != nil {
				return fmt.Errorf("token %s/%s: %w", x.tenant, x.role, err)
			}
			toks = append(toks, c)
			if r := as(c.Token, "GET", retPath); r.code != x.wantGet {
				errs = append(errs, fmt.Errorf("%s token of %s: GET %s: %s, want %d", x.role, x.tenant, retPath, r, x.wantGet))
			}
			if r := putAs(c.Token, api.TenantRetention{FlowDays: 30, ExperienceDays: 30}); r.code != x.wantPut {
				errs = append(errs, fmt.Errorf("%s token of %s: PUT %s: %s, want %d", x.role, x.tenant, retPath, r, x.wantPut))
			}
		}
		adminA, err := token(f.tA, api.TenantRoleAdmin)
		if err != nil {
			return fmt.Errorf("token %s/%s: %w", f.tA, api.TenantRoleAdmin, err)
		}
		toks = append(toks, adminA)
		for _, bad := range []api.TenantRetention{
			{FlowDays: -1, ExperienceDays: 10},
			{FlowDays: 10, ExperienceDays: api.MaxRetentionDays + 1},
		} {
			if r := putAs(adminA.Token, bad); r.code != http.StatusBadRequest {
				errs = append(errs, fmt.Errorf("tenant admin PUT %+v: %s, want 400", bad, r))
			}
		}
		if r := putAs(adminA.Token, api.TenantRetention{FlowDays: 30, ExperienceDays: 60}); r.code != http.StatusOK {
			errs = append(errs, fmt.Errorf("tenant admin PUT {30, 60}: %s, want 200", r))
		} else if got, err := decode[api.TenantRetention](as(adminA.Token, "GET", retPath)); err != nil {
			errs = append(errs, fmt.Errorf("GET retention after PUT: %w", err))
		} else if got.FlowDays != 30 || got.ExperienceDays != 60 {
			errs = append(errs, fmt.Errorf("GET retention after PUT: flowDays=%d experienceDays=%d, want 30 and 60", got.FlowDays, got.ExperienceDays))
		}
		return errors.Join(errs...)
	})
}
