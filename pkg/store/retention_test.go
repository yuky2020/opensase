package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

func TestTenantRetention(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		if err := s.CreateTenant(ctx, Tenant{ID: "acme", Name: "Acme"}); err != nil {
			t.Fatal(err)
		}

		// New tenant defaults to zero (use Control Plane default).
		got, err := s.GetTenantRetention(ctx, "acme")
		if err != nil {
			t.Fatalf("GetTenantRetention(acme): %v", err)
		}
		if got != (TenantRetention{}) {
			t.Fatalf("new tenant retention = %+v, want {0 0}", got)
		}

		roundTrips := []struct {
			name string
			set  TenantRetention
		}{
			{name: "custom overrides", set: TenantRetention{FlowDays: 30, ExperienceDays: 14}},
			{name: "bounds", set: TenantRetention{FlowDays: 1, ExperienceDays: 365}},
			{name: "reset to default", set: TenantRetention{FlowDays: 0, ExperienceDays: 0}},
			{name: "idempotent zero update", set: TenantRetention{FlowDays: 0, ExperienceDays: 0}},
		}
		for _, tc := range roundTrips {
			t.Run(tc.name, func(t *testing.T) {
				if err := s.PutTenantRetention(ctx, "acme", tc.set); err != nil {
					t.Fatalf("PutTenantRetention(%+v): %v", tc.set, err)
				}
				got, err := s.GetTenantRetention(ctx, "acme")
				if err != nil {
					t.Fatalf("GetTenantRetention: %v", err)
				}
				if got != tc.set {
					t.Fatalf("got %+v, want %+v", got, tc.set)
				}
			})
		}

		// Unknown tenant returns ErrNotFound for both Get and Put.
		if _, err := s.GetTenantRetention(ctx, "unknown"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("GetTenantRetention(unknown): got %v, want ErrNotFound", err)
		}
		if err := s.PutTenantRetention(ctx, "unknown", TenantRetention{FlowDays: 7, ExperienceDays: 7}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("PutTenantRetention(unknown): got %v, want ErrNotFound", err)
		}
	})
}

func TestDeleteExpiredFlows(t *testing.T) {
	const day = 24 * time.Hour

	tests := []struct {
		name        string
		retA        TenantRetention
		retB        TenantRetention
		def         time.Duration
		wantDeleted int64
		wantRemainA []time.Duration // expected ages (negative offsets from now), newest first
		wantRemainB []time.Duration
	}{
		{
			name:        "override shorter than default",
			retA:        TenantRetention{FlowDays: 1},
			retB:        TenantRetention{FlowDays: 0},
			def:         7 * day,
			wantDeleted: 3,
			wantRemainA: nil,
			wantRemainB: []time.Duration{-2 * day},
		},
		{
			name:        "override longer than default",
			retA:        TenantRetention{FlowDays: 30, ExperienceDays: 1},
			retB:        TenantRetention{FlowDays: 0},
			def:         7 * day,
			wantDeleted: 1,
			wantRemainA: []time.Duration{-2 * day, -10 * day},
			wantRemainB: []time.Duration{-2 * day},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runOnBothEngines(t, func(t *testing.T, s *Store) {
				ctx := context.Background()
				now := time.Now().UTC().Truncate(time.Second)

				for _, tn := range []Tenant{{ID: "a", Name: "A"}, {ID: "b", Name: "B"}} {
					if err := s.CreateTenant(ctx, tn); err != nil {
						t.Fatal(err)
					}
				}
				if err := s.PutTenantRetention(ctx, "a", tc.retA); err != nil {
					t.Fatal(err)
				}
				if err := s.PutTenantRetention(ctx, "b", tc.retB); err != nil {
					t.Fatal(err)
				}

				for _, tenantID := range []string{"a", "b"} {
					recs := []api.FlowRecord{
						{Start: now.Add(-10 * day), Where: "edge", DeviceID: "d-" + tenantID, Flow: policy.Flow{Protocol: "tcp", DstIP: "1.1.1.1", DstPort: 80}},
						{Start: now.Add(-2 * day), Where: "edge", DeviceID: "d-" + tenantID, Flow: policy.Flow{Protocol: "tcp", DstIP: "1.1.1.1", DstPort: 443}},
					}
					if err := s.InsertFlows(ctx, tenantID, recs); err != nil {
						t.Fatal(err)
					}
				}

				deleted, err := s.DeleteExpiredFlows(ctx, now, tc.def)
				if err != nil {
					t.Fatalf("DeleteExpiredFlows: %v", err)
				}
				if deleted != tc.wantDeleted {
					t.Fatalf("deleted = %d, want %d", deleted, tc.wantDeleted)
				}

				// Second call deletes nothing.
				deletedAgain, err := s.DeleteExpiredFlows(ctx, now, tc.def)
				if err != nil {
					t.Fatalf("DeleteExpiredFlows second call: %v", err)
				}
				if deletedAgain != 0 {
					t.Fatalf("second call deleted = %d, want 0", deletedAgain)
				}

				checkFlows := func(tenantID string, wantAges []time.Duration) {
					t.Helper()
					got, err := s.ListFlows(ctx, tenantID, 100)
					if err != nil {
						t.Fatalf("ListFlows(%s): %v", tenantID, err)
					}
					if len(got) != len(wantAges) {
						t.Fatalf("tenant %s remaining flows = %d, want %d (%+v)", tenantID, len(got), len(wantAges), got)
					}
					for i, age := range wantAges {
						want := now.Add(age)
						if !got[i].Start.Equal(want) {
							t.Fatalf("tenant %s flow[%d].Start = %v, want %v", tenantID, i, got[i].Start, want)
						}
					}
				}
				checkFlows("a", tc.wantRemainA)
				checkFlows("b", tc.wantRemainB)

				// Cancelled context stops and returns the context error.
				cctx, cancel := context.WithCancel(ctx)
				cancel()
				if _, err := s.DeleteExpiredFlows(cctx, now, tc.def); !errors.Is(err, context.Canceled) {
					t.Fatalf("cancelled ctx: got %v, want context.Canceled", err)
				}
			})
		})
	}
}

func TestDeleteExpiredExperience(t *testing.T) {
	const day = 24 * time.Hour

	tests := []struct {
		name        string
		retA        TenantRetention
		retB        TenantRetention
		def         time.Duration
		wantDeleted int64
		wantRemainA []time.Duration // expected ages (negative offsets from now), oldest first
		wantRemainB []time.Duration
	}{
		{
			name:        "override shorter than default",
			retA:        TenantRetention{ExperienceDays: 1},
			retB:        TenantRetention{ExperienceDays: 0},
			def:         7 * day,
			wantDeleted: 3,
			wantRemainA: nil,
			wantRemainB: []time.Duration{-2 * day},
		},
		{
			name:        "override longer than default",
			retA:        TenantRetention{FlowDays: 1, ExperienceDays: 30},
			retB:        TenantRetention{ExperienceDays: 0},
			def:         7 * day,
			wantDeleted: 1,
			wantRemainA: []time.Duration{-10 * day, -2 * day},
			wantRemainB: []time.Duration{-2 * day},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runOnBothEngines(t, func(t *testing.T, s *Store) {
				ctx := context.Background()
				now := time.Now().UTC().Truncate(time.Second)

				for _, tn := range []Tenant{{ID: "a", Name: "A"}, {ID: "b", Name: "B"}} {
					if err := s.CreateTenant(ctx, tn); err != nil {
						t.Fatal(err)
					}
				}
				if err := s.PutTenantRetention(ctx, "a", tc.retA); err != nil {
					t.Fatal(err)
				}
				if err := s.PutTenantRetention(ctx, "b", tc.retB); err != nil {
					t.Fatal(err)
				}

				for _, tenantID := range []string{"a", "b"} {
					samples := []api.ExperienceSample{
						{At: now.Add(-10 * day), EdgeID: "e1", RTTms: 20},
						{At: now.Add(-2 * day), EdgeID: "e1", RTTms: 10},
					}
					if err := s.InsertExperience(ctx, tenantID, "d-"+tenantID, samples); err != nil {
						t.Fatal(err)
					}
				}

				deleted, err := s.DeleteExpiredExperience(ctx, now, tc.def)
				if err != nil {
					t.Fatalf("DeleteExpiredExperience: %v", err)
				}
				if deleted != tc.wantDeleted {
					t.Fatalf("deleted = %d, want %d", deleted, tc.wantDeleted)
				}

				// Second call deletes nothing.
				deletedAgain, err := s.DeleteExpiredExperience(ctx, now, tc.def)
				if err != nil {
					t.Fatalf("DeleteExpiredExperience second call: %v", err)
				}
				if deletedAgain != 0 {
					t.Fatalf("second call deleted = %d, want 0", deletedAgain)
				}

				checkSamples := func(tenantID string, wantAges []time.Duration) {
					t.Helper()
					got, err := s.ExperienceSince(ctx, tenantID, now.Add(-30*day), "")
					if err != nil {
						t.Fatalf("ExperienceSince(%s): %v", tenantID, err)
					}
					if len(got) != len(wantAges) {
						t.Fatalf("tenant %s remaining samples = %d, want %d (%+v)", tenantID, len(got), len(wantAges), got)
					}
					for i, age := range wantAges {
						want := now.Add(age)
						if !got[i].At.Equal(want) {
							t.Fatalf("tenant %s sample[%d].At = %v, want %v", tenantID, i, got[i].At, want)
						}
					}
				}
				checkSamples("a", tc.wantRemainA)
				checkSamples("b", tc.wantRemainB)

				// Cancelled context stops and returns the context error.
				cctx, cancel := context.WithCancel(ctx)
				cancel()
				if _, err := s.DeleteExpiredExperience(cctx, now, tc.def); !errors.Is(err, context.Canceled) {
					t.Fatalf("cancelled ctx: got %v, want context.Canceled", err)
				}
			})
		})
	}
}
