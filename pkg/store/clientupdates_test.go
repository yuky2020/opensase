package store

import (
	"context"
	"errors"
	"testing"
)

func TestTenantClientUpdates(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		if err := s.CreateTenant(ctx, Tenant{ID: "acme", Name: "Acme"}); err != nil {
			t.Fatal(err)
		}

		// New tenant defaults to empty recommended version and auto-update off.
		got, err := s.GetTenantClientUpdates(ctx, "acme")
		if err != nil {
			t.Fatalf("GetTenantClientUpdates(acme): %v", err)
		}
		wantDefault := TenantClientUpdates{RecommendedVersion: "", AutoUpdate: "off"}
		if got != wantDefault {
			t.Fatalf("new tenant client updates = %+v, want %+v", got, wantDefault)
		}

		roundTrips := []struct {
			name string
			set  TenantClientUpdates
		}{
			{
				name: "version and window",
				set:  TenantClientUpdates{RecommendedVersion: "1.2.0", AutoUpdate: "02:00-04:00"},
			},
			{
				name: "prerelease and overnight window",
				set:  TenantClientUpdates{RecommendedVersion: "1.3.0-rc.1", AutoUpdate: "22:00-06:00"},
			},
			{
				name: "reset to default",
				set:  TenantClientUpdates{RecommendedVersion: "", AutoUpdate: "off"},
			},
			{
				name: "idempotent default update",
				set:  TenantClientUpdates{RecommendedVersion: "", AutoUpdate: "off"},
			},
		}
		for _, tc := range roundTrips {
			t.Run(tc.name, func(t *testing.T) {
				if err := s.PutTenantClientUpdates(ctx, "acme", tc.set); err != nil {
					t.Fatalf("PutTenantClientUpdates(%+v): %v", tc.set, err)
				}
				got, err := s.GetTenantClientUpdates(ctx, "acme")
				if err != nil {
					t.Fatalf("GetTenantClientUpdates: %v", err)
				}
				if got != tc.set {
					t.Fatalf("got %+v, want %+v", got, tc.set)
				}
			})
		}

		// Unknown tenant returns ErrNotFound for both Get and Put.
		if _, err := s.GetTenantClientUpdates(ctx, "unknown"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("GetTenantClientUpdates(unknown): got %v, want ErrNotFound", err)
		}
		if err := s.PutTenantClientUpdates(ctx, "unknown", TenantClientUpdates{RecommendedVersion: "1.1.0", AutoUpdate: "off"}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("PutTenantClientUpdates(unknown): got %v, want ErrNotFound", err)
		}
	})
}
