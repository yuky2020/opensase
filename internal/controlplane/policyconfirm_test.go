package controlplane

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/store"
)

func (e *env) policyPending() api.PolicyPending {
	e.t.Helper()
	var p api.PolicyPending
	if err := json.Unmarshal(e.adminDo("GET", policyURL+"/pending", nil, 200), &p); err != nil {
		e.t.Fatal(err)
	}
	return p
}

func TestPolicyConfirm(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	key := e.setupTenant(1) // policy version 2
	_, cert := e.enroll(key)
	dev := e.client(&cert)
	base := e.s.now()
	before := fetchVerifiedSnapshot(t, e, dev)
	changed := examplePolicy()
	changed.Rules = changed.Rules[:1]

	if p := e.policyPending(); p.Version != 0 {
		t.Fatalf("pending %+v", p)
	}
	for _, q := range []string{"0", "59", "3601", "-60", "x"} {
		e.adminDo("PUT", policyURL+"?confirmWithin="+q, changed, 400)
	}
	e.adminDo("POST", policyURL+"/versions/1/restore", api.PolicyRestore{ConfirmWithin: 5}, 400)

	e.adminDo("PUT", policyURL+"?confirmWithin=600&note=risky", changed, 204) // 3
	p := e.policyPending()
	if p.Version != 3 || p.RevertTo != 2 || p.Note != "risky" || p.Actor != "super" || p.Seconds < 590 || p.Seconds > 600 {
		t.Fatalf("pending %+v", p)
	}
	if s := fetchVerifiedSnapshot(t, e, dev); len(s.Firewall.Rules) == len(before.Firewall.Rules) {
		t.Fatal("the change did not reach the device")
	}
	// Nothing else can be saved or restored, and only the waiting version can be settled.
	e.adminDo("PUT", policyURL, examplePolicy(), http.StatusConflict)
	e.adminDo("POST", policyURL+"/versions/1/restore", api.PolicyRestore{}, http.StatusConflict)
	e.adminDo("POST", policyURL+"/versions/2/confirm", nil, http.StatusConflict)
	e.adminDo("POST", policyURL+"/versions/2/revert", nil, http.StatusConflict)

	// Before the deadline nothing happens; after it the old policy is back on the devices.
	ctx := context.Background()
	if err := e.s.revertUnconfirmed(ctx); err != nil || e.policyPending().Version != 3 {
		t.Fatalf("undone too early: %v", err)
	}
	e.s.now = func() time.Time { return base.Add(11 * time.Minute) }
	if err := e.s.revertUnconfirmed(ctx); err != nil {
		t.Fatal(err)
	}
	h := e.policyVersions("")
	if v := h.Versions[0]; v.Version != 4 || v.Origin != api.PolicyOriginRevert || v.RestoredFrom != 2 || v.Actor != "system" {
		t.Fatalf("undo %+v", v)
	}
	if s := fetchVerifiedSnapshot(t, e, dev); len(s.Firewall.Rules) != len(before.Firewall.Rules) {
		t.Fatal("the undo did not reach the device")
	}
	if m, err := e.s.cfg.Store.RevertedPolicies(ctx); err != nil || len(m) != 0 {
		t.Fatalf("reverted %v %v", m, err)
	}
	var audit []api.AuditEntry
	_ = json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/acme/audit", nil, 200), &audit)
	if a := audit[0]; a.Actor != "system" || a.Method != "policy.revert" || !strings.Contains(a.Path, "undone=3") || !strings.Contains(a.Path, "version=4") {
		t.Fatalf("audit %+v", a)
	}
	e.adminDo("POST", policyURL+"/versions/3/confirm", nil, http.StatusConflict) // too late

	// Confirmed: it stays. A restore can wait too, and can be undone by hand.
	e.adminDo("PUT", policyURL+"?confirmWithin=60", changed, 204) // 5
	e.adminDo("POST", policyURL+"/versions/5/confirm", nil, 204)
	e.s.now = func() time.Time { return base.Add(time.Hour) }
	if err := e.s.revertUnconfirmed(ctx); err != nil || e.policyVersions("").Versions[0].Version != 5 {
		t.Fatalf("a confirmed change was undone: %v", err)
	}
	e.adminDo("POST", policyURL+"/versions/2/restore", api.PolicyRestore{ConfirmWithin: 600}, 200) // 6
	var v api.PolicyVersion
	_ = json.Unmarshal(e.adminDo("POST", policyURL+"/versions/6/revert", nil, 200), &v)
	if v.Version != 7 || v.RestoredFrom != 5 || v.Actor != "super" || len(e.currentPolicy().Rules) != 1 {
		t.Fatalf("undone by hand %+v", v)
	}
	if e.policyPending().Version != 0 {
		t.Fatal("still waiting")
	}
}

// The undo survives a stop between the database write and the rebuild of the snapshots.
func TestPolicyRevertInterrupted(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	key := e.setupTenant(1)
	_, cert := e.enroll(key)
	dev := e.client(&cert)
	before := fetchVerifiedSnapshot(t, e, dev)
	changed := examplePolicy()
	changed.Rules = changed.Rules[:1]
	e.adminDo("PUT", policyURL+"?confirmWithin=600", changed, 204)
	ctx := context.Background()
	p := e.policyPending()
	if _, _, err := e.s.cfg.Store.RevertPolicy(ctx, "acme", p.Version, store.PolicyChange{}); err != nil {
		t.Fatal(err)
	}
	if s := fetchVerifiedSnapshot(t, e, dev); len(s.Firewall.Rules) == len(before.Firewall.Rules) {
		t.Fatal("the test needs a stale snapshot")
	}
	if err := e.s.revertUnconfirmed(ctx); err != nil {
		t.Fatal(err)
	}
	if s := fetchVerifiedSnapshot(t, e, dev); len(s.Firewall.Rules) != len(before.Firewall.Rules) {
		t.Fatal("the snapshot was not rebuilt")
	}
}
