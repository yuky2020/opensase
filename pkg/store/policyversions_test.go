package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

func policyWith(cats ...string) api.TenantPolicy { return api.TenantPolicy{Categories: cats} }

func savePolicy(t *testing.T, s *Store, tenant string, c PolicyChange, p api.TenantPolicy) PolicyVersion {
	t.Helper()
	v, err := s.UpdateTenantPolicy(context.Background(), tenant, c, func(api.TenantPolicy, bool) (api.TenantPolicy, error) { return p, nil })
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func versionNumbers(vs []PolicyVersion) string {
	var out []string
	for _, v := range vs {
		out = append(out, fmt.Sprint(v.Version))
	}
	return strings.Join(out, " ")
}

func TestPolicyVersions(t *testing.T) {
	s := open(t)
	s.UseSealer(fakeSealer{key: 7})
	ctx := context.Background()
	seed(t, s)
	at := time.Unix(1_800_000_000, 0)
	secret := api.TenantPolicy{Web: policy.WebPolicy{Headers: []policy.WebHeader{{Domains: []string{"a.example"}, Name: "X-Key", Value: "hunter2"}}}}
	v1 := savePolicy(t, s, "acme", PolicyChange{At: at, Actor: "super", Note: "first"}, secret)
	v2 := savePolicy(t, s, "acme", PolicyChange{At: at.Add(time.Hour), Actor: "token:1"}, policyWith("malware"))
	same := savePolicy(t, s, "acme", PolicyChange{At: at.Add(2 * time.Hour), Actor: "token:2"}, policyWith("malware"))
	if v1.Version != 1 || v2.Version != 2 || same.Version != 2 || same.Actor != "token:1" || !same.Current {
		t.Fatalf("versions %+v %+v %+v", v1, v2, same)
	}
	v3 := savePolicy(t, s, "acme", PolicyChange{At: at.Add(3 * time.Hour), Actor: "super", Origin: api.PolicyOriginRestore, RestoredFrom: 1}, secret)
	if !bytes.Equal(v1.SHA256, v3.SHA256) || bytes.Equal(v1.SHA256, v2.SHA256) {
		t.Fatal("the fingerprint must depend on the content only")
	}

	list, err := s.ListPolicyVersions(ctx, "acme", 0, 10)
	if err != nil || versionNumbers(list) != "3 2 1" {
		t.Fatalf("list %v %v", list, err)
	}
	if !list[0].Current || list[1].Current || list[0].RestoredFrom != 1 || list[0].Origin != api.PolicyOriginRestore {
		t.Fatalf("newest %+v", list[0])
	}
	if got := list[2]; got.Note != "first" || got.Actor != "super" || !got.At.Equal(at) || got.Origin != api.PolicyOriginSave {
		t.Fatalf("oldest %+v", got)
	}
	if page, _ := s.ListPolicyVersions(ctx, "acme", 3, 1); versionNumbers(page) != "2" {
		t.Fatalf("page %v", page)
	}

	got, p, err := s.GetPolicyVersion(ctx, "acme", 1)
	if err != nil || got.Version != 1 || len(p.Web.Headers) != 1 || p.Web.Headers[0].Value != "hunter2" {
		t.Fatalf("version 1: %+v %+v %v", got, p, err)
	}
	b, _ := json.Marshal(p)
	if sum := sha256.Sum256(b); !bytes.Equal(sum[:], got.SHA256) {
		t.Fatal("the fingerprint is not the SHA-256 of the JSON form")
	}
	for _, c := range []struct {
		tenant  string
		version uint64
	}{{"acme", 9}, {"globex", 1}} {
		if _, _, err := s.GetPolicyVersion(ctx, c.tenant, c.version); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%v: %v", c, err)
		}
	}

	// The content is sealed, and sealed for this tenant and version only.
	var content []byte
	if err := s.db.QueryRowContext(ctx, `SELECT content FROM policy_versions WHERE tenant_id = 'acme' AND version = 1`).Scan(&content); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(content, []byte(sealedPrefix)) {
		t.Fatalf("content is not sealed: %q", content)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE policy_versions SET content = ? WHERE tenant_id = 'acme' AND version = 2`, content); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.GetPolicyVersion(ctx, "acme", 2); err == nil {
		t.Fatal("the content of another version was accepted")
	}

	// A new installation key covers the history.
	if _, err := s.db.ExecContext(ctx, `DELETE FROM policy_versions WHERE version = 2`); err != nil {
		t.Fatal(err)
	}
	if n, err := s.RekeySecrets(ctx, fakeSealer{key: 7}, fakeSealer{key: 9}, func(_, _ string, b []byte) ([]byte, error) { return b, nil }); err != nil || n != 2 {
		t.Fatalf("rekey %d %v", n, err)
	}
	if _, _, err := s.GetPolicyVersion(ctx, "acme", 1); err == nil {
		t.Fatal("the old key still opens the history")
	}
	s.UseSealer(fakeSealer{key: 9})
	if _, p, err := s.GetPolicyVersion(ctx, "acme", 1); err != nil || p.Web.Headers[0].Value != "hunter2" {
		t.Fatalf("after rekey: %v", err)
	}
}

func TestPolicyVersionTampered(t *testing.T) {
	s := open(t) // no sealer: the fingerprint alone must notice
	ctx := context.Background()
	seed(t, s)
	savePolicy(t, s, "acme", PolicyChange{}, policyWith("malware"))
	other, err := packPolicy(nil, "acme", 1, []byte(`{"categories":["adult"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE policy_versions SET content = ?`, other); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.GetPolicyVersion(ctx, "acme", 1); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("want a fingerprint error, got %v", err)
	}
}

func TestPolicyBaseline(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	seed(t, s)
	// A policy written before the history existed, or by an older replica.
	old := func(version int, cat string) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx, `INSERT INTO tenant_policy(tenant_id, policy, updated_at, version) VALUES ('acme', ?, 1700000000, ?)
			ON CONFLICT(tenant_id) DO UPDATE SET policy = excluded.policy, version = excluded.version`, `{"categories":["`+cat+`"]}`, version); err != nil {
			t.Fatal(err)
		}
	}
	old(4, "malware")
	for range 2 {
		if err := s.RecordPolicyBaselines(ctx); err != nil {
			t.Fatal(err)
		}
	}
	list, _ := s.ListPolicyVersions(ctx, "acme", 0, 10)
	if versionNumbers(list) != "4" || list[0].Origin != api.PolicyOriginBaseline || list[0].Actor != "" || list[0].At.Unix() != 1700000000 {
		t.Fatalf("baseline %+v", list)
	}
	old(5, "adult")
	savePolicy(t, s, "acme", PolicyChange{Actor: "super"}, policyWith("gambling"))
	list, _ = s.ListPolicyVersions(ctx, "acme", 0, 10)
	if versionNumbers(list) != "6 5 4" || list[1].Origin != api.PolicyOriginBaseline {
		t.Fatalf("after an older replica %+v", list)
	}
	if _, p, err := s.GetPolicyVersion(ctx, "acme", 5); err != nil || p.Categories[0] != "adult" {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestPolicyVersionsConcurrent(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	seed(t, s)
	var wg sync.WaitGroup
	for i := range 10 {
		wg.Go(func() {
			if err := s.PutTenantPolicy(ctx, "acme", policyWith(fmt.Sprint(i))); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	list, err := s.ListPolicyVersions(ctx, "acme", 0, 100)
	if err != nil || versionNumbers(list) != "10 9 8 7 6 5 4 3 2 1" {
		t.Fatalf("%v %v", versionNumbers(list), err)
	}
	cur, _ := s.GetTenantPolicy(ctx, "acme")
	if _, p, err := s.GetPolicyVersion(ctx, "acme", 10); err != nil || p.Categories[0] != cur.Categories[0] {
		t.Fatalf("version 10 is not the policy in force: %v %v %v", p.Categories, cur.Categories, err)
	}
}

func TestPrunePolicyVersions(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	seed(t, s)
	at := time.Unix(1_800_000_000, 0)
	for i := range 6 {
		savePolicy(t, s, "acme", PolicyChange{At: at.Add(time.Duration(i) * time.Hour)}, policyWith(fmt.Sprint(i)))
	}
	for _, c := range []struct {
		before time.Time
		keep   int
		want   string
	}{
		{at.Add(2 * time.Hour), 3, "6 5 4 3"}, // the age decides
		{at.Add(99 * time.Hour), 3, "6 5 4"},  // the newest stay
		{at.Add(99 * time.Hour), 3, "6 5 4"},
	} {
		if _, err := s.PrunePolicyVersions(ctx, c.before, c.keep); err != nil {
			t.Fatal(err)
		}
		if list, _ := s.ListPolicyVersions(ctx, "acme", 0, 100); versionNumbers(list) != c.want {
			t.Fatalf("keep %d: %s, want %s", c.keep, versionNumbers(list), c.want)
		}
	}
}

func TestPolicyNames(t *testing.T) {
	n := policyNames{email: "ana@x.example", ids: []string{"u-1", "d-1"}}
	for text, want := range map[string]bool{
		"ana@x.example":                 true,
		"ANA@X.example":                 true,
		"for ana@x.example, only":       true,
		"Ask ana@x.example.":            true,
		"<ana@x.example>":               true,
		"joana@x.example":               false,
		"ana@x.example.org":             false,
		"joana@x.example ana@x.example": true,
		"u-1":                           true,
		"U-1":                           true,
		"u-10":                          false,
		"see u-1":                       false,
		"":                              false,
	} {
		if got := n.inText(text); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
	if (policyNames{ids: []string{"u"}}).inText("") {
		t.Error("an empty email must not match")
	}
}

func TestEraseUserPolicyVersions(t *testing.T) {
	s := open(t)
	s.UseSealer(fakeSealer{key: 7})
	ctx := context.Background()
	if err := s.CreateTenant(ctx, Tenant{ID: "acme", Name: "Acme"}); err != nil {
		t.Fatal(err)
	}
	for _, u := range []User{{ID: "u-ana", TenantID: "acme", Email: "Ana@x.example"}, {ID: "u-bob", TenantID: "acme", Email: "bob@x.example"}} {
		if err := s.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	rule := func(users ...string) api.TenantPolicy {
		return api.TenantPolicy{Rules: []policy.Rule{{ID: "r", Users: users}}}
	}
	savePolicy(t, s, "acme", PolicyChange{Actor: "super", Note: "for ana@x.example"}, policyWith("malware")) // only the note
	savePolicy(t, s, "acme", PolicyChange{Actor: "super", Note: "keep"}, rule("ana@x.example"))
	savePolicy(t, s, "acme", PolicyChange{Actor: "super"}, rule("u-bob"))
	savePolicy(t, s, "acme", PolicyChange{Actor: "super"}, rule("u-ana"))
	if _, err := s.db.ExecContext(ctx, `UPDATE policy_versions SET content = ? WHERE version = 1`, []byte(sealedPrefix+"AAAA")); err != nil {
		t.Fatal(err)
	}

	e, err := s.EraseUser(ctx, "acme", "u-ana")
	if err != nil || e.PolicyVersions != 3 {
		t.Fatalf("%+v %v", e, err)
	}
	list, _ := s.ListPolicyVersions(ctx, "acme", 0, 10)
	if versionNumbers(list) != "4 3 2 1" {
		t.Fatalf("the versions must stay listed: %v", list)
	}
	for i, want := range []bool{true, false, true, true} { // 4 3 2 1
		if v := list[i]; v.Erased != want || v.Actor != "super" || len(v.SHA256) != sha256.Size {
			t.Errorf("version %d: %+v", v.Version, v)
		}
	}
	if list[3].Note != "" || list[2].Note != "keep" {
		t.Errorf("notes %q %q", list[3].Note, list[2].Note)
	}
	if _, _, err := s.GetPolicyVersion(ctx, "acme", 2); !errors.Is(err, ErrPolicyErased) {
		t.Fatalf("erased version: %v", err)
	}
	if _, _, err := s.GetPolicyVersion(ctx, "acme", 3); err != nil {
		t.Fatal(err)
	}
	// The key rotation skips what was erased, and the policy in force is not touched.
	if n, err := s.RekeySecrets(ctx, fakeSealer{key: 7}, fakeSealer{key: 9}, nil); err != nil || n != 1 {
		t.Fatalf("rekey %d %v", n, err)
	}
	if p, _ := s.GetTenantPolicy(ctx, "acme"); len(p.Rules) != 1 {
		t.Fatalf("policy %+v", p)
	}
}
