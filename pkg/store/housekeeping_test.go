package store

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

// A device that is gone, however it went, leaves its site and its subnets to a replacement.
func TestGoneDevicesReleaseSiteAndRoutes(t *testing.T) {
	ctx := context.Background()
	gone := map[string]func(*Store) error{
		"revoked": func(s *Store) error { return s.RevokeDevice(ctx, "acme", "gw1") },
		"user deprovisioned": func(s *Store) error {
			_, err := s.RevokeUserDevices(ctx, "acme", "u1")
			return err
		},
		"user erased": func(s *Store) error {
			_, err := s.EraseUser(ctx, "acme", "u1")
			return err
		},
	}
	for name, remove := range gone {
		t.Run(name, func(t *testing.T) {
			runOnBothEngines(t, func(t *testing.T, s *Store) { //nolint:contextcheck // test helpers use their own context
				seed(t, s) //nolint:contextcheck // test helper
				if err := s.CreateUser(ctx, User{ID: "u-other", TenantID: "acme", Email: "other@acme", Name: "O"}); err != nil {
					t.Fatal(err)
				}
				now := time.Now()
				office := []netip.Prefix{netip.MustParsePrefix("10.40.0.0/24")}
				lab := []netip.Prefix{netip.MustParsePrefix("10.50.0.0/24")}
				if _, err := s.CreateSite(ctx, Site{ID: "s1", TenantID: "acme", Name: "milan", Subnets: office, Mode: api.SiteModeRouted}, now); err != nil {
					t.Fatal(err)
				}
				if err := enrollIntoSite(t, s, "gw1", "milan", now); err != nil { //nolint:contextcheck // test helper
					t.Fatal(err)
				}
				if err := s.SetDeviceRoutes(ctx, "acme", "gw1", lab); err != nil {
					t.Fatal(err)
				}
				if err := remove(s); err != nil {
					t.Fatal(err)
				}
				st, err := s.GetSite(ctx, "acme", "s1")
				if err != nil || st.Active != "" || len(st.Connectors) != 0 {
					t.Fatalf("site still held: %+v, %v", st, err)
				}
				enrollDeviceInTenant(t, s, "acme", "u-other", "gw2") //nolint:contextcheck // test helper
				if err := s.SetDeviceRoutes(ctx, "acme", "gw2", lab); err != nil {
					t.Fatalf("replacement gateway: %v", err)
				}
			})
		})
	}
}

func TestMeshKeyBelongsToOneDevice(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		seed(t, s)
		now := time.Now()
		const n = 8
		entry := func(i int) MeshEntry {
			return MeshEntry{DeviceID: fmt.Sprintf("d%d", i), TenantID: "acme", WGPublicKey: "same-key", MeshPort: 51821, UpdatedAt: now, ExpiresAt: now.Add(time.Minute)}
		}
		for i := range n {
			enrollDevice(t, s, entry(i).DeviceID)
		}
		errs := make([]error, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() { errs[i] = s.UpsertMeshCandidates(ctx, entry(i)) })
		}
		wg.Wait()
		won := -1
		for i, err := range errs {
			switch {
			case err == nil && won < 0:
				won = i
			case !errors.Is(err, ErrConflict):
				t.Fatalf("device %d: %v (winner %d)", i, err, won)
			}
		}
		if won < 0 {
			t.Fatal("no device could register the key")
		}
		if err := s.UpsertMeshCandidates(ctx, entry(won)); err != nil {
			t.Fatalf("the owner cannot refresh its key: %v", err)
		}
		if err := s.RevokeDevice(ctx, "acme", entry(won).DeviceID); err != nil {
			t.Fatal(err)
		}
		if err := s.UpsertMeshCandidates(ctx, entry((won+1)%n)); err != nil {
			t.Fatalf("the key of a revoked device stays taken: %v", err)
		}
	})
}

func TestDeleteAdminTokensExpiredBefore(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		seed(t, s)
		now := time.Now()
		for i, exp := range []time.Duration{-48 * time.Hour, -time.Hour, time.Hour} {
			h := make([]byte, 32)
			h[0] = byte(i + 1)
			if err := s.CreateAdminToken(ctx, AdminToken{ID: fmt.Sprintf("t%d", i), TenantID: "acme", Name: "n", Hash: h, CreatedAt: now, ExpiresAt: now.Add(exp)}); err != nil {
				t.Fatal(err)
			}
		}
		if n, err := s.DeleteAdminTokensExpiredBefore(ctx, now.Add(-24*time.Hour)); err != nil || n != 1 {
			t.Fatalf("deleted %d, %v; want only the token that expired two days ago", n, err)
		}
		if l, err := s.ListAdminTokens(ctx, "acme"); err != nil || len(l) != 2 {
			t.Fatalf("left %d, %v", len(l), err)
		}
	})
}

// Retention that runs during a check must not look like tampering.
func TestVerifyAuditDuringRetention(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		base := time.Unix(1_800_000_000, 0)
		const n = 120
		for i := range n {
			if err := s.AddAudit(ctx, AuditEntry{At: base.Add(time.Duration(i) * time.Second), Actor: "a", Method: "PUT", Path: "/x", Status: 204}); err != nil {
				t.Fatal(err)
			}
		}
		done := make(chan error, 1)
		go func() {
			for i := range n - 1 {
				if _, err := s.DeleteAuditBefore(ctx, base.Add(time.Duration(i+1)*time.Second)); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
		for {
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
				return
			default:
			}
			v, h, err := s.VerifyAuditAt(ctx, 60)
			if err != nil {
				t.Fatal(err)
			}
			if v.BadID != 0 {
				t.Fatalf("false alarm: %+v", v)
			}
			if (h == nil) != (v.AnchorID >= 60) {
				t.Fatalf("entry 60 found %v with anchor %d: not one snapshot", h != nil, v.AnchorID)
			}
		}
	})
}
