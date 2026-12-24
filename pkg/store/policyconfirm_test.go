package store

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

func trySave(s *Store, c PolicyChange, p api.TenantPolicy) (PolicyVersion, error) {
	return s.UpdateTenantPolicy(context.Background(), "acme", c, func(api.TenantPolicy, bool) (api.TenantPolicy, error) { return p, nil })
}

func TestPolicyConfirm(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		s.UseSealer(fakeSealer{key: 7})
		ctx := context.Background()
		seed(t, s)
		at := time.Unix(1_800_000_000, 0)
		by := at.Add(10 * time.Minute)

		if _, err := trySave(s, PolicyChange{At: at, ConfirmBy: by}, policyWith("ads")); !errors.Is(err, ErrNoPreviousPolicy) {
			t.Fatalf("first policy: %v", err)
		}
		v1 := savePolicy(t, s, "acme", PolicyChange{At: at}, policyWith("ads"))
		// A save that changes nothing does not wait.
		savePolicy(t, s, "acme", PolicyChange{At: at, ConfirmBy: by}, policyWith("ads"))
		if _, err := s.GetPolicyPending(ctx, "acme"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("pending after an identical save: %v", err)
		}

		savePolicy(t, s, "acme", PolicyChange{At: at, ConfirmBy: by}, policyWith("news"))
		if p, err := s.GetPolicyPending(ctx, "acme"); err != nil || p.Version != 2 || p.RevertTo != 1 || !p.Deadline.Equal(by) {
			t.Fatalf("pending %+v %v", p, err)
		}
		if _, err := trySave(s, PolicyChange{}, policyWith("malware")); !errors.Is(err, ErrPolicyPending) {
			t.Fatalf("save while another waits: %v", err)
		}
		if _, err := trySave(s, PolicyChange{}, policyWith("news")); err != nil { // changes nothing
			t.Fatal(err)
		}
		if err := s.ConfirmPolicy(ctx, "acme", 1); !errors.Is(err, ErrNotFound) {
			t.Fatalf("confirm another version: %v", err)
		}
		if _, _, err := s.RevertPolicy(ctx, "acme", 1, PolicyChange{}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("undo another version: %v", err)
		}
		if err := s.ConfirmPolicy(ctx, "acme", 2); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.RevertPolicy(ctx, "acme", 2, PolicyChange{}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("undo after confirming: %v", err)
		}

		savePolicy(t, s, "acme", PolicyChange{At: at}, policyWith("ads"))                 // 3
		savePolicy(t, s, "acme", PolicyChange{At: at, ConfirmBy: by}, policyWith("news")) // 4
		if due, err := s.DuePolicyPending(ctx, by.Add(-time.Second)); err != nil || len(due) != 0 {
			t.Fatalf("due too early %+v %v", due, err)
		}
		due, err := s.DuePolicyPending(ctx, by)
		if err != nil || len(due) != 1 || due[0].TenantID != "acme" || due[0].Version != 4 {
			t.Fatalf("due %+v %v", due, err)
		}
		v5, p, err := s.RevertPolicy(ctx, "acme", 4, PolicyChange{At: by, Actor: "system"})
		if err != nil || v5.Version != 5 || v5.RestoredFrom != 3 || v5.Origin != api.PolicyOriginRevert || v5.Actor != "system" || !bytes.Equal(v5.SHA256, v1.SHA256) || p.Categories[0] != "ads" {
			t.Fatalf("undo %+v %+v %v", v5, p, err)
		}
		if cur, _ := s.GetTenantPolicy(ctx, "acme"); cur.Categories[0] != "ads" {
			t.Fatalf("policy in force %+v", cur)
		}
		if _, _, err := s.RevertPolicy(ctx, "acme", 4, PolicyChange{}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("undo twice: %v", err)
		}

		// The reminder to rebuild the snapshots stays until it is done, and blocks no save.
		if m, err := s.RevertedPolicies(ctx); err != nil || len(m) != 1 || m["acme"] != 5 {
			t.Fatalf("reverted %v %v", m, err)
		}
		savePolicy(t, s, "acme", PolicyChange{At: at}, policyWith("malware")) // 6
		if m, _ := s.RevertedPolicies(ctx); m["acme"] != 5 {
			t.Fatalf("a save removed the reminder: %v", m)
		}
		if err := s.PolicyRevertDone(ctx, "acme", 5); err != nil {
			t.Fatal(err)
		}
		if m, _ := s.RevertedPolicies(ctx); len(m) != 0 {
			t.Fatalf("reverted %v", m)
		}

		// A replica that does not know the table saved over the change: nothing to undo.
		savePolicy(t, s, "acme", PolicyChange{At: at, ConfirmBy: by}, policyWith("news")) // 7
		if _, err := s.db.ExecContext(ctx, `UPDATE tenant_policy SET version = 8 WHERE tenant_id = 'acme'`); err != nil {
			t.Fatal(err)
		}
		if due, _ := s.DuePolicyPending(ctx, by); len(due) != 0 {
			t.Fatalf("due %+v", due)
		}
		savePolicy(t, s, "acme", PolicyChange{At: at}, policyWith("ads"))
	})
}

// Erasing a user must not make a waiting change impossible to undo, and must not leave their
// data in the history once the change is settled.
func TestPolicyConfirmEraseUser(t *testing.T) {
	for _, confirm := range []bool{true, false} {
		s := open(t)
		s.UseSealer(fakeSealer{key: 7})
		ctx := context.Background()
		seed(t, s)
		if err := s.CreateUser(ctx, User{ID: "u2", TenantID: "acme", Email: "b@acme"}); err != nil {
			t.Fatal(err)
		}
		named := api.TenantPolicy{Rules: []policy.Rule{{ID: "r", Users: []string{"a@acme", "b@acme"}}}}
		by := time.Unix(1_800_000_000, 0)
		content := func(version int) (n, erased int) {
			t.Helper()
			var b []byte
			if err := s.db.QueryRowContext(ctx, `SELECT content, erased FROM policy_versions WHERE version = ?`, version).Scan(&b, &erased); err != nil {
				t.Fatal(err)
			}
			return len(b), erased
		}
		savePolicy(t, s, "acme", PolicyChange{}, named)
		// The version in force loses its content before the change, then again during it.
		if e, err := s.EraseUser(ctx, "acme", "u1"); err != nil || e.PolicyVersions != 1 {
			t.Fatalf("%+v %v", e, err)
		}
		if n, _ := content(1); n != 0 {
			t.Fatal("version 1 kept its content")
		}
		savePolicy(t, s, "acme", PolicyChange{ConfirmBy: by}, policyWith("ads"))
		if _, err := s.EraseUser(ctx, "acme", "u2"); err != nil {
			t.Fatal(err)
		}
		if n, erased := content(1); n == 0 || erased != policyErasedLay {
			t.Fatalf("version 1 cannot be brought back: %d %d", n, erased)
		}
		if _, _, err := s.GetPolicyVersion(ctx, "acme", 1); !errors.Is(err, ErrPolicyErased) {
			t.Fatalf("version 1 is readable: %v", err)
		}
		if _, err := s.RekeySecrets(ctx, fakeSealer{key: 7}, fakeSealer{key: 9}, nil); err != nil {
			t.Fatal(err)
		}
		s.UseSealer(fakeSealer{key: 9})
		if confirm {
			if err := s.ConfirmPolicy(ctx, "acme", 2); err != nil {
				t.Fatal(err)
			}
		} else {
			v, p, err := s.RevertPolicy(ctx, "acme", 2, PolicyChange{})
			if err != nil || !v.Erased || len(p.Rules) != 1 {
				t.Fatalf("undo %+v %+v %v", v, p, err)
			}
			if n, erased := content(3); n != 0 || erased != policyErased {
				t.Fatalf("version 3: %d %d", n, erased)
			}
		}
		if n, erased := content(1); n != 0 || erased != policyErased {
			t.Fatalf("version 1 after the change was settled: %d %d", n, erased)
		}
	}
}
