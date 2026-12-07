package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

// enrollIntoSite enrolls deviceID with a provisioning key and joins it to site.
func enrollIntoSite(t *testing.T, s *Store, deviceID, site string, now time.Time) error {
	t.Helper()
	ctx := context.Background()
	h := sha256.Sum256([]byte("key-" + deviceID))
	if err := s.CreateProvisioningKey(ctx, ProvisioningKey{Hash: h[:], TenantID: "acme", UserID: "u1", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	_, err := s.Enroll(ctx, h[:], now, func(Enrollment) (Device, error) {
		return Device{ID: deviceID, Name: "gw-" + deviceID, Platform: "linux", CertSerial: "1", JoinSite: site}, nil
	})
	return err
}

func TestSites(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		seed(t, s)
		now := time.Unix(1_800_000_000, 0)
		pfx := func(ss ...string) []netip.Prefix {
			out := make([]netip.Prefix, len(ss))
			for i, x := range ss {
				out[i] = netip.MustParsePrefix(x)
			}
			return out
		}

		milan, err := s.CreateSite(ctx, Site{ID: "s1", TenantID: "acme", Name: "milan", Subnets: pfx("10.40.0.0/24"), Mode: api.SiteModeRouted}, now)
		if err != nil {
			t.Fatal(err)
		}
		if milan.Active != "" || len(milan.Connectors) != 0 {
			t.Fatalf("new site %+v", milan)
		}

		// Overlapping routed site (any tenant) and overlapping device routes are refused.
		if _, err := s.CreateSite(ctx, Site{ID: "s2", TenantID: "acme", Name: "milan-2", Subnets: pfx("10.40.0.128/25"), Mode: api.SiteModeRouted}, now); !errors.Is(err, ErrRouteOverlap) {
			t.Fatalf("overlapping site: %v", err)
		}
		createTestDevice(t, s, "acme", "u1", "other")
		if err := s.SetDeviceRoutes(ctx, "acme", "other", pfx("10.40.0.0/25")); !errors.Is(err, ErrRouteOverlap) {
			t.Fatalf("device route over a routed site: %v", err)
		}
		// A NAT site may reuse the subnets of another site.
		if _, err := s.CreateSite(ctx, Site{ID: "s3", TenantID: "acme", Name: "paris", Subnets: pfx("10.40.0.0/24"), Mode: api.SiteModeNAT}, now); err != nil {
			t.Fatalf("nat site: %v", err)
		}

		// Enrolment joins by name; the first connector becomes active.
		if err := enrollIntoSite(t, s, "gw1", "milan", now); err != nil {
			t.Fatal(err)
		}
		if err := enrollIntoSite(t, s, "gw2", "s1", now); err != nil {
			t.Fatal(err)
		}
		if err := enrollIntoSite(t, s, "gw3", "milan", now); !errors.Is(err, ErrSiteFull) {
			t.Fatalf("third connector: %v", err)
		}
		if _, err := s.GetDevice(ctx, "gw3"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("refused enrolment created the device: %v", err)
		}
		if err := enrollIntoSite(t, s, "gw4", "nowhere", now); !errors.Is(err, ErrSiteNotFound) {
			t.Fatalf("unknown site: %v", err)
		}
		got, err := s.GetSite(ctx, "acme", "s1")
		if err != nil {
			t.Fatal(err)
		}
		if got.Active != "gw1" || got.Epoch != 1 || !reflect.DeepEqual(got.Connectors, []string{"gw1", "gw2"}) {
			t.Fatalf("site after enrolment %+v", got)
		}
		routes, err := s.ActiveRoutedSiteRoutes(ctx)
		if err != nil || !reflect.DeepEqual(routes, map[string][]netip.Prefix{"gw1": pfx("10.40.0.0/24")}) {
			t.Fatalf("routes %v %v", routes, err)
		}

		// Claims: a non-member is refused, the standby takes over, anti-flap keeps it.
		if _, _, err := s.ClaimSiteActive(ctx, "acme", "s1", "other", now, 5*time.Second, time.Minute); !errors.Is(err, ErrSiteForbidden) {
			t.Fatalf("non-member claim: %v", err)
		}
		later := now.Add(10 * time.Second)
		st, changed, err := s.ClaimSiteActive(ctx, "acme", "s1", "gw2", later, 5*time.Second, time.Minute)
		if err != nil || !changed || st.Active != "gw2" || st.Epoch != 2 {
			t.Fatalf("takeover %+v %v %v", st, changed, err)
		}
		if err := s.CreateEdge(ctx, "edge-1", ""); err != nil {
			t.Fatal(err)
		}
		if err := s.ReportEdgeSessions(ctx, "edge-1", []string{"gw2"}, later, time.Minute); err != nil {
			t.Fatal(err)
		}
		st, changed, err = s.ClaimSiteActive(ctx, "acme", "s1", "gw1", later.Add(2*time.Second), 5*time.Second, time.Minute)
		if err != nil || changed || st.Active != "gw2" {
			t.Fatalf("flap within 5 s with a live active: %+v %v %v", st, changed, err)
		}
		st, changed, err = s.ClaimSiteActive(ctx, "acme", "s1", "gw1", later.Add(6*time.Second), 5*time.Second, time.Minute)
		if err != nil || !changed || st.Active != "gw1" || st.Epoch != 3 {
			t.Fatalf("claim after the anti-flap window %+v %v %v", st, changed, err)
		}
		if _, changed, _ := s.ClaimSiteActive(ctx, "acme", "s1", "gw1", later.Add(7*time.Second), 5*time.Second, time.Minute); changed {
			t.Fatal("repeated claim changed the site")
		}

		// Revoking the active connector removes it from the site and clears active.
		if err := s.RevokeDevice(ctx, "acme", "gw1"); err != nil {
			t.Fatal(err)
		}
		got, err = s.GetSite(ctx, "acme", "s1")
		if err != nil || got.Active != "" || !reflect.DeepEqual(got.Connectors, []string{"gw2"}) {
			t.Fatalf("after revoke %+v %v", got, err)
		}
		if routes, _ := s.ActiveRoutedSiteRoutes(ctx); len(routes) != 0 {
			t.Fatalf("routes without an active connector %v", routes)
		}

		// Update: a revoked or foreign device cannot join; delete keeps the devices.
		if _, err := s.UpdateSite(ctx, Site{ID: "s1", TenantID: "acme", Name: "milan", Subnets: pfx("10.40.0.0/24"), Mode: api.SiteModeRouted, Connectors: []string{"gw1"}}, now); !errors.Is(err, ErrInvalidSiteConnector) {
			t.Fatalf("revoked connector: %v", err)
		}
		if _, err := s.UpdateSite(ctx, Site{ID: "s3", TenantID: "acme", Name: "paris", Subnets: pfx("10.40.0.0/24"), Mode: api.SiteModeNAT, Connectors: []string{"gw2"}}, now); !errors.Is(err, ErrDeviceInOtherSite) {
			t.Fatalf("device in another site: %v", err)
		}
		if err := s.DeleteSite(ctx, "acme", "s1"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetDevice(ctx, "gw2"); err != nil {
			t.Fatalf("connector deleted with its site: %v", err)
		}
		if list, err := s.ListSites(ctx, "acme"); err != nil || len(list) != 1 || list[0].Name != "paris" {
			t.Fatalf("list %+v %v", list, err)
		}
	})
}
