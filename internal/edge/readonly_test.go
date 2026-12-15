package edge

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/policy"
)

// readOnlyFixture is a fixture whose device d1 has the given read-only policy (inspection on)
// and the test category list loaded.
func readOnlyFixture(t *testing.T, ro policy.ReadOnlyPolicy, blocked ...string) (*fixture, *policy.Compiled) {
	t.Helper()
	fx := newFixture(t)
	fx.web = policy.WebPolicy{Inspect: true, ReadOnly: ro}
	fx.cats = blocked
	fx.setPeer("d1", 1)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.cp.mu.Lock()
	fx.cp.categories = testCategories(t)
	fx.cp.mu.Unlock()
	if err := fx.e.syncCategories(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	return fx, fx.e.reg.get("d1").compiled.Load()
}

func TestReadOnlyHost(t *testing.T) {
	fx, c := readOnlyFixture(t, policy.ReadOnlyPolicy{
		Domains:    []string{"*.news.example"},
		Categories: []string{"gambling"},
		Except:     []string{"lucky.example"},
	})
	for _, tc := range []struct {
		host, rule string
		ok         bool
	}{
		{"a.news.example", "readonly:domain:*.news.example", true},
		{"casino.example", "readonly:cat:gambling", true},
		{"www.casino.example", "readonly:cat:gambling", true},
		{"lucky.example", "", false}, // Except wins over the category
		{"adult.example", "", false}, // a category the policy does not name
		{"example.com", "", false},
		{"", "", false},
	} {
		rule, ok := fx.e.readOnlyHost(c, tc.host)
		if rule != tc.rule || ok != tc.ok {
			t.Errorf("readOnlyHost(%q) = %q %v, want %q %v", tc.host, rule, ok, tc.rule, tc.ok)
		}
	}
}

// TestReadOnlyHostBeforeList: a category-only policy matches nothing until the list arrives.
func TestReadOnlyHostBeforeList(t *testing.T) {
	fx := newFixture(t)
	fx.web = policy.WebPolicy{Inspect: true, ReadOnly: policy.ReadOnlyPolicy{Categories: []string{"gambling"}}}
	fx.setPeer("d1", 1)
	if err := fx.e.syncPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := fx.e.readOnlyHost(fx.e.reg.get("d1").compiled.Load(), "casino.example"); ok {
		t.Fatal("read-only before the category list arrived")
	}
}

func TestWantedCategoriesReadOnly(t *testing.T) {
	fx, _ := readOnlyFixture(t, policy.ReadOnlyPolicy{Categories: []string{"gambling"}}, "adult")
	if got := fx.e.wantedCategories(); !slices.Equal(got, []string{"adult", "gambling"}) {
		t.Fatalf("wanted %v", got)
	}
}
