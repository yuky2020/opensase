package store

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

func TestEdgeEgress(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		for _, id := range []string{"acme", "beta"} {
			if err := s.CreateTenant(ctx, Tenant{ID: id, Name: id}); err != nil {
				t.Fatal(err)
			}
		}

		// Empty edge starts with no assignments and no missing addresses.
		got, missing, err := s.GetEdgeEgress(ctx, "edge-eu")
		if err != nil {
			t.Fatalf("GetEdgeEgress(empty): %v", err)
		}
		if len(got) != 0 || len(missing) != 0 {
			t.Fatalf("empty edge = (%+v, %+v), want empty", got, missing)
		}

		// Store assignments for two tenants and verify ordering by tenant ID.
		initial := []api.EgressAssignment{
			{TenantID: "beta", Addresses: []string{"198.51.100.11"}},
			{TenantID: "acme", Addresses: []string{"198.51.100.10", "2001:db8::10"}},
		}
		if err := s.PutEdgeEgress(ctx, "edge-eu", initial); err != nil {
			t.Fatalf("PutEdgeEgress(initial): %v", err)
		}
		got, missing, err = s.GetEdgeEgress(ctx, "edge-eu")
		if err != nil {
			t.Fatalf("GetEdgeEgress(initial): %v", err)
		}
		wantInitial := []api.EgressAssignment{
			{TenantID: "acme", Addresses: []string{"198.51.100.10", "2001:db8::10"}},
			{TenantID: "beta", Addresses: []string{"198.51.100.11"}},
		}
		if !reflect.DeepEqual(got, wantInitial) {
			t.Fatalf("assignments = %+v, want %+v", got, wantInitial)
		}
		if len(missing) != 0 {
			t.Fatalf("missing = %+v, want empty", missing)
		}

		// Add an assignment on a second Edge and verify ListTenantEgress.
		if err := s.PutEdgeEgress(ctx, "edge-us", []api.EgressAssignment{
			{TenantID: "acme", Addresses: []string{"203.0.113.20"}},
		}); err != nil {
			t.Fatalf("PutEdgeEgress(edge-us): %v", err)
		}
		byEdge, err := s.ListTenantEgress(ctx, "acme")
		if err != nil {
			t.Fatalf("ListTenantEgress(acme): %v", err)
		}
		wantByEdge := map[string][]string{
			"edge-eu": {"198.51.100.10", "2001:db8::10"},
			"edge-us": {"203.0.113.20"},
		}
		if !reflect.DeepEqual(byEdge, wantByEdge) {
			t.Fatalf("ListTenantEgress(acme) = %+v, want %+v", byEdge, wantByEdge)
		}

		// Replace assignments on edge-eu; beta is removed, edge-us is untouched.
		replaced := []api.EgressAssignment{
			{TenantID: "acme", Addresses: []string{"198.51.100.99"}},
		}
		if err := s.PutEdgeEgress(ctx, "edge-eu", replaced); err != nil {
			t.Fatalf("PutEdgeEgress(replace): %v", err)
		}
		got, _, err = s.GetEdgeEgress(ctx, "edge-eu")
		if err != nil {
			t.Fatalf("GetEdgeEgress(replace): %v", err)
		}
		if !reflect.DeepEqual(got, replaced) {
			t.Fatalf("replaced assignments = %+v, want %+v", got, replaced)
		}
		betaByEdge, err := s.ListTenantEgress(ctx, "beta")
		if err != nil {
			t.Fatalf("ListTenantEgress(beta): %v", err)
		}
		if len(betaByEdge) != 0 {
			t.Fatalf("beta assignments after replace = %+v, want empty", betaByEdge)
		}

		// Unknown tenant fails with ErrNotFound and rolls back the transaction.
		err = s.PutEdgeEgress(ctx, "edge-eu", []api.EgressAssignment{
			{TenantID: "unknown", Addresses: []string{"198.51.100.12"}},
		})
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("PutEdgeEgress(unknown tenant) = %v, want ErrNotFound", err)
		}
		got, _, err = s.GetEdgeEgress(ctx, "edge-eu")
		if err != nil {
			t.Fatalf("GetEdgeEgress(after failed put): %v", err)
		}
		if !reflect.DeepEqual(got, replaced) {
			t.Fatalf("failed put modified stored rows: got %+v, want %+v", got, replaced)
		}

		// Missing addresses round-trip: set, replace, clear.
		now := time.Unix(1700000000, 0).UTC()
		if err := s.SetEdgeEgressMissing(ctx, "edge-eu", []string{"198.51.100.99", "2001:db8::99"}, now); err != nil {
			t.Fatalf("SetEdgeEgressMissing(set): %v", err)
		}
		_, missing, err = s.GetEdgeEgress(ctx, "edge-eu")
		if err != nil {
			t.Fatalf("GetEdgeEgress(missing): %v", err)
		}
		wantMissing := []string{"198.51.100.99", "2001:db8::99"}
		if !reflect.DeepEqual(missing, wantMissing) {
			t.Fatalf("missing = %+v, want %+v", missing, wantMissing)
		}
		if err := s.SetEdgeEgressMissing(ctx, "edge-eu", []string{"2001:db8::99"}, now.Add(time.Minute)); err != nil {
			t.Fatalf("SetEdgeEgressMissing(replace): %v", err)
		}
		_, missing, err = s.GetEdgeEgress(ctx, "edge-eu")
		if err != nil {
			t.Fatalf("GetEdgeEgress(missing replace): %v", err)
		}
		if !reflect.DeepEqual(missing, []string{"2001:db8::99"}) {
			t.Fatalf("missing after replace = %+v, want [2001:db8::99]", missing)
		}
		if err := s.SetEdgeEgressMissing(ctx, "edge-eu", nil, now.Add(2*time.Minute)); err != nil {
			t.Fatalf("SetEdgeEgressMissing(clear): %v", err)
		}
		_, missing, err = s.GetEdgeEgress(ctx, "edge-eu")
		if err != nil {
			t.Fatalf("GetEdgeEgress(missing clear): %v", err)
		}
		if len(missing) != 0 {
			t.Fatalf("missing after clear = %+v, want empty", missing)
		}

		// Clearing assignments leaves an empty list.
		if err := s.PutEdgeEgress(ctx, "edge-eu", nil); err != nil {
			t.Fatalf("PutEdgeEgress(clear): %v", err)
		}
		got, _, err = s.GetEdgeEgress(ctx, "edge-eu")
		if err != nil {
			t.Fatalf("GetEdgeEgress(cleared): %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("cleared assignments = %+v, want empty", got)
		}

		// Deleting a tenant cascades its edge_egress rows.
		if _, err := s.db.ExecContext(ctx, `DELETE FROM tenants WHERE id = ?`, "acme"); err != nil {
			t.Fatalf("delete tenant acme: %v", err)
		}
		got, _, err = s.GetEdgeEgress(ctx, "edge-us")
		if err != nil {
			t.Fatalf("GetEdgeEgress(after tenant delete): %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("assignments after tenant delete = %+v, want empty", got)
		}
	})
}
