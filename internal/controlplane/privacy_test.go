package controlplane

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

// TestUserExportAndErase checks the data protection endpoints (ADR-0036): the export holds
// the user's devices and flows, erasure deletes them, the device certificate stops working,
// and both actions are in the admin audit.
func TestUserExportAndErase(t *testing.T) {
	e := newEnv(t)
	key := e.setupTenant(1)
	er, devCert := e.enroll(key)
	dev := e.client(&devCert)
	if resp, _ := e.do(dev, "POST", "/v1/flows", api.FlowBatch{Records: []api.FlowRecord{{Start: time.Now()}}}, nil); resp.StatusCode/100 != 2 {
		t.Fatalf("flow upload: %d", resp.StatusCode)
	}

	var x api.UserExport
	if err := json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/users/u1/export", nil, 200), &x); err != nil {
		t.Fatal(err)
	}
	if x.User.ID != "u1" || len(x.Devices) != 1 || x.Devices[0].ID != er.DeviceID || len(x.Flows) != 1 || x.ExportedAt.IsZero() {
		t.Fatalf("export %+v", x)
	}
	e.adminDo("POST", "/v1/admin/tenants/acme/users/ghost/export", nil, 404)
	e.adminDo("GET", "/v1/admin/tenants/acme/users/u1/export", nil, 405)

	var gone api.UserErased
	if err := json.Unmarshal(e.adminDo("DELETE", "/v1/admin/tenants/acme/users/u1", nil, 200), &gone); err != nil {
		t.Fatal(err)
	}
	if len(gone.Devices) != 1 || gone.Devices[0] != er.DeviceID || gone.Flows != 1 {
		t.Fatalf("erased %+v", gone)
	}
	e.adminDo("DELETE", "/v1/admin/tenants/acme/users/u1", nil, 404)
	if resp, _ := e.do(dev, "GET", "/v1/snapshot", nil, nil); resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("erased device still authenticates: %d", resp.StatusCode)
	}
	var users []api.AdminUser
	_ = json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/acme/users", nil, 200), &users)
	if len(users) != 0 {
		t.Fatalf("users after erase: %+v", users)
	}

	var audit []api.AuditEntry
	_ = json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/acme/audit", nil, 200), &audit)
	seen := map[string]bool{}
	for _, a := range audit {
		seen[a.Method+" "+a.Path] = true
	}
	for _, want := range []string{"POST /v1/admin/tenants/acme/users/u1/export", "DELETE /v1/admin/tenants/acme/users/u1"} {
		if !seen[want] {
			t.Errorf("audit misses %q", want)
		}
	}
}

// TestUserExportStream checks the streamed export: valid JSON over several pages, and a cut
// connection with an audit entry, not a short document, when a record cannot be read.
func TestUserExportStream(t *testing.T) {
	e := newEnv(t)
	er, _ := e.enroll(e.setupTenant(1))
	const n = 1203
	if err := e.s.cfg.Store.InsertFlows(t.Context(), "acme", slices.Repeat([]api.FlowRecord{{Start: time.Now(), DeviceID: er.DeviceID}}, n)); err != nil {
		t.Fatal(err)
	}
	if err := e.s.cfg.Store.InsertExperience(t.Context(), "acme", er.DeviceID, slices.Repeat([]api.ExperienceSample{{At: time.Now(), EdgeID: "e1", RTTms: 2}}, n)); err != nil {
		t.Fatal(err)
	}
	const path = "/v1/admin/tenants/acme/users/u1/export"
	var x api.UserExport
	if err := json.Unmarshal(e.adminDo("POST", path, nil, 200), &x); err != nil {
		t.Fatal(err)
	}
	if len(x.Flows) != n || len(x.Experience) != n || x.Experience[0].DeviceID != er.DeviceID || x.Experience[0].RTTms != 2 {
		t.Fatalf("%d flows, %d samples", len(x.Flows), len(x.Experience))
	}

	db, err := sql.Open("sqlite", "file:"+filepath.Join(e.dir, "cp.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(t.Context(), `UPDATE flows SET record = '{' WHERE id = (SELECT max(id) FROM flows)`); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), "POST", e.srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := e.admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, err := io.ReadAll(resp.Body); err == nil {
		t.Fatalf("a cut export reads as complete: status %d, %d bytes", resp.StatusCode, len(b))
	}
	var audit []api.AuditEntry
	_ = json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/acme/audit", nil, 200), &audit)
	count := 0
	for _, a := range audit {
		if a.Path == path {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("%d export audit entries, want 2", count)
	}
}
