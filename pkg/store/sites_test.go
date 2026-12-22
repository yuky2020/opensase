package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"reflect"
	"strings"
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
		} else if !strings.Contains(err.Error(), "milan") {
			t.Fatalf("the error does not name the tenant's own site: %v", err)
		}
		// Another tenant learns that the subnet is taken, not by whom.
		if _, err := s.CreateSite(ctx, Site{ID: "s9", TenantID: "beta", Name: "rome", Subnets: pfx("10.40.0.128/25"), Mode: api.SiteModeRouted}, now); !errors.Is(err, ErrRouteOverlap) || strings.Contains(err.Error(), "milan") || strings.Contains(err.Error(), "10.40.0.0/24") {
			t.Fatalf("overlapping site of another tenant: %v", err)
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
		if _, _, err := s.ClaimSiteActive(ctx, "acme", "s1", "other", nil, now, 5*time.Second, time.Minute); !errors.Is(err, ErrSiteForbidden) {
			t.Fatalf("non-member claim: %v", err)
		}
		later := now.Add(10 * time.Second)
		st, changed, err := s.ClaimSiteActive(ctx, "acme", "s1", "gw2", nil, later, 5*time.Second, time.Minute)
		if err != nil || !changed || st.Active != "gw2" || st.Epoch != 2 {
			t.Fatalf("takeover %+v %v %v", st, changed, err)
		}
		if err := s.CreateEdge(ctx, "edge-1", ""); err != nil {
			t.Fatal(err)
		}
		if err := s.ReportEdgeSessions(ctx, "edge-1", []string{"gw2"}, later, time.Minute); err != nil {
			t.Fatal(err)
		}
		st, changed, err = s.ClaimSiteActive(ctx, "acme", "s1", "gw1", nil, later.Add(2*time.Second), 5*time.Second, time.Minute)
		if err != nil || changed || st.Active != "gw2" {
			t.Fatalf("flap within 5 s with a live active: %+v %v %v", st, changed, err)
		}
		st, changed, err = s.ClaimSiteActive(ctx, "acme", "s1", "gw1", nil, later.Add(6*time.Second), 5*time.Second, time.Minute)
		if err != nil || !changed || st.Active != "gw1" || st.Epoch != 3 {
			t.Fatalf("claim after the anti-flap window %+v %v %v", st, changed, err)
		}
		if _, changed, _ := s.ClaimSiteActive(ctx, "acme", "s1", "gw1", []SiteMapping{}, later.Add(7*time.Second), 5*time.Second, time.Minute); changed {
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

func TestSiteMappings(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		seed(t, s)
		now := time.Unix(1_800_000_000, 0)
		p := netip.MustParsePrefix
		pfx := func(ss ...string) []netip.Prefix {
			out := make([]netip.Prefix, len(ss))
			for i, x := range ss {
				out[i] = p(x)
			}
			return out
		}

		// Create a routed site with a mapping and read it back.
		m1 := []SiteMapping{{Subnet: p("192.168.1.0/24"), MappedTo: p("10.201.1.0/24")}}
		created, err := s.CreateSite(ctx, Site{
			ID: "s1", TenantID: "acme", Name: "branch-a", Mode: api.SiteModeRouted,
			Subnets: pfx("192.168.1.0/24", "10.50.0.0/24"), Mappings: m1,
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(created.Mappings, m1) {
			t.Fatalf("created mappings %+v, want %+v", created.Mappings, m1)
		}
		if !reflect.DeepEqual(created.Routes(), pfx("10.201.1.0/24", "10.50.0.0/24")) {
			t.Fatalf("created routes %v", created.Routes())
		}
		got, err := s.GetSite(ctx, "acme", "s1")
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got.Mappings, m1) {
			t.Fatalf("read back mappings %+v, want %+v", got.Mappings, m1)
		}

		// Two routed sites with the same LAN subnet and different mappings both succeed.
		m2 := []SiteMapping{{Subnet: p("192.168.1.0/24"), MappedTo: p("10.201.2.0/24")}}
		if _, err := s.CreateSite(ctx, Site{
			ID: "s2", TenantID: "acme", Name: "branch-b", Mode: api.SiteModeRouted,
			Subnets: pfx("192.168.1.0/24"), Mappings: m2,
		}, now); err != nil {
			t.Fatalf("second site with same LAN subnet: %v", err)
		}

		// Overlapping mapped subnets across sites fail with ErrRouteOverlap.
		if _, err := s.CreateSite(ctx, Site{
			ID: "s3", TenantID: "acme", Name: "branch-c", Mode: api.SiteModeRouted,
			Subnets:  pfx("192.168.1.0/25"),
			Mappings: []SiteMapping{{Subnet: p("192.168.1.0/25"), MappedTo: p("10.201.2.0/25")}},
		}, now); !errors.Is(err, ErrRouteOverlap) {
			t.Fatalf("overlapping mapped subnets: %v", err)
		}

		// Device routes conflict with mapped routes, not with the mapped-away LAN subnet.
		createTestDevice(t, s, "acme", "u1", "other")
		if err := s.SetDeviceRoutes(ctx, "acme", "other", pfx("10.201.1.0/25")); !errors.Is(err, ErrRouteOverlap) {
			t.Fatalf("device route over mapped site route: %v", err)
		}
		if err := s.SetDeviceRoutes(ctx, "acme", "other", pfx("192.168.1.0/24")); err != nil {
			t.Fatalf("device route on mapped-away LAN subnet: %v", err)
		}

		// Validation errors.
		badCases := []struct {
			name string
			site Site
			want error
		}{
			{
				name: "mapping on nat site",
				site: Site{
					ID: "bad1", TenantID: "acme", Name: "bad-nat", Mode: api.SiteModeNAT,
					Subnets: pfx("192.168.1.0/24"), Mappings: m1,
				},
				want: ErrInvalidSiteMapping,
			},
			{
				name: "different prefix length",
				site: Site{
					ID: "bad2", TenantID: "acme", Name: "bad-len", Mode: api.SiteModeRouted,
					Subnets:  pfx("192.168.1.0/24"),
					Mappings: []SiteMapping{{Subnet: p("192.168.1.0/24"), MappedTo: p("10.201.3.0/25")}},
				},
				want: ErrInvalidSiteMapping,
			},
			{
				name: "subnet not in site",
				site: Site{
					ID: "bad3", TenantID: "acme", Name: "bad-sub", Mode: api.SiteModeRouted,
					Subnets:  pfx("192.168.2.0/24"),
					Mappings: []SiteMapping{{Subnet: p("192.168.1.0/24"), MappedTo: p("10.201.3.0/24")}},
				},
				want: ErrInvalidSiteMapping,
			},
			{
				name: "different address family",
				site: Site{
					ID: "bad4", TenantID: "acme", Name: "bad-fam", Mode: api.SiteModeRouted,
					Subnets:  pfx("192.168.1.0/24"),
					Mappings: []SiteMapping{{Subnet: p("192.168.1.0/24"), MappedTo: p("fd00::/24")}},
				},
				want: ErrInvalidSiteMapping,
			},
			{
				name: "duplicate mapping for subnet",
				site: Site{
					ID: "bad5", TenantID: "acme", Name: "bad-dup", Mode: api.SiteModeRouted,
					Subnets: pfx("192.168.1.0/24"),
					Mappings: []SiteMapping{
						{Subnet: p("192.168.1.0/24"), MappedTo: p("10.201.3.0/24")},
						{Subnet: p("192.168.1.0/24"), MappedTo: p("10.201.4.0/24")},
					},
				},
				want: ErrInvalidSiteMapping,
			},
			{
				name: "overlapping mapped prefixes in site",
				site: Site{
					ID: "bad6", TenantID: "acme", Name: "bad-ov", Mode: api.SiteModeRouted,
					Subnets: pfx("192.168.1.0/24", "192.168.2.0/24"),
					Mappings: []SiteMapping{
						{Subnet: p("192.168.1.0/24"), MappedTo: p("10.201.3.0/24")},
						{Subnet: p("192.168.2.0/24"), MappedTo: p("10.201.3.0/24")},
					},
				},
				want: ErrInvalidSiteMapping,
			},
			{
				name: "mapped prefix collides with unmapped subnet",
				site: Site{
					ID: "bad7", TenantID: "acme", Name: "bad-col", Mode: api.SiteModeRouted,
					Subnets:  pfx("192.168.1.0/24", "10.201.3.0/24"),
					Mappings: []SiteMapping{{Subnet: p("192.168.1.0/24"), MappedTo: p("10.201.3.0/24")}},
				},
				want: ErrRouteOverlap,
			},
			{
				name: "mapped prefix outside private range",
				site: Site{
					ID: "bad8", TenantID: "acme", Name: "bad-pub", Mode: api.SiteModeRouted,
					Subnets:  pfx("192.168.1.0/24"),
					Mappings: []SiteMapping{{Subnet: p("192.168.1.0/24"), MappedTo: p("8.8.8.0/24")}},
				},
				want: ErrInvalidRoute,
			},
		}
		for _, tc := range badCases {
			if _, err := s.CreateSite(ctx, tc.site, now); !errors.Is(err, tc.want) {
				t.Fatalf("%s: got %v, want %v", tc.name, err, tc.want)
			}
		}

		// ActiveRoutedSiteRoutes returns the mapped prefix, not the LAN subnet.
		if err := enrollIntoSite(t, s, "gw1", "s1", now); err != nil {
			t.Fatal(err)
		}
		if err := enrollIntoSite(t, s, "gw2", "s1", now); err != nil {
			t.Fatal(err)
		}
		routes, err := s.ActiveRoutedSiteRoutes(ctx)
		if err != nil || !reflect.DeepEqual(routes["gw1"], pfx("10.201.1.0/24", "10.50.0.0/24")) {
			t.Fatalf("ActiveRoutedSiteRoutes = %v, %v", routes, err)
		}

		// Claim succeeds with matching mappings (even unmasked) and fails with different ones.
		later := now.Add(10 * time.Second)
		if _, _, err := s.ClaimSiteActive(ctx, "acme", "s1", "gw2", nil, later, 5*time.Second, time.Minute); !errors.Is(err, ErrSiteMappingMismatch) {
			t.Fatalf("claim with empty mappings: %v", err)
		}
		wrong := []SiteMapping{{Subnet: p("192.168.1.0/24"), MappedTo: p("10.201.9.0/24")}}
		if _, _, err := s.ClaimSiteActive(ctx, "acme", "s1", "gw2", wrong, later, 5*time.Second, time.Minute); !errors.Is(err, ErrSiteMappingMismatch) {
			t.Fatalf("claim with wrong mappings: %v", err)
		}
		unmasked := []SiteMapping{{Subnet: p("192.168.1.5/24"), MappedTo: p("10.201.1.9/24")}}
		st, changed, err := s.ClaimSiteActive(ctx, "acme", "s1", "gw2", unmasked, later, 5*time.Second, time.Minute)
		if err != nil || !changed || st.Active != "gw2" {
			t.Fatalf("claim with matching mappings: %+v %v %v", st, changed, err)
		}

		// UpdateSite updates stored mappings and routes.
		m1New := []SiteMapping{{Subnet: p("192.168.1.0/24"), MappedTo: p("10.201.5.0/24")}}
		updated, err := s.UpdateSite(ctx, Site{
			ID: "s1", TenantID: "acme", Name: "branch-a", Mode: api.SiteModeRouted,
			Subnets: pfx("192.168.1.0/24"), Mappings: m1New, Connectors: []string{"gw1", "gw2"},
		}, later.Add(time.Second))
		if err != nil || !reflect.DeepEqual(updated.Mappings, m1New) {
			t.Fatalf("update mappings: %+v %v", updated, err)
		}
		routes, err = s.ActiveRoutedSiteRoutes(ctx)
		if err != nil || !reflect.DeepEqual(routes["gw2"], pfx("10.201.5.0/24")) {
			t.Fatalf("routes after update = %v, %v", routes, err)
		}
	})
}

func TestSiteEgress(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		seed(t, s)
		now := time.Unix(1_800_000_000, 0)
		subnet := []netip.Prefix{netip.MustParsePrefix("10.40.0.0/24")}

		// CreateSite stores Egress (false by default); GetSite and ListSites return it.
		created := []struct {
			id     string
			name   string
			egress bool
		}{
			{id: "s-default", name: "alpha"},
			{id: "s-egress", name: "beta", egress: true},
		}
		for _, tc := range created {
			st, err := s.CreateSite(ctx, Site{
				ID: tc.id, TenantID: "acme", Name: tc.name,
				Subnets: subnet, Mode: api.SiteModeNAT, Egress: tc.egress,
			}, now)
			if err != nil {
				t.Fatalf("CreateSite %s: %v", tc.id, err)
			}
			if st.Egress != tc.egress {
				t.Fatalf("CreateSite %s: egress = %v, want %v", tc.id, st.Egress, tc.egress)
			}
			got, err := s.GetSite(ctx, "acme", tc.id)
			if err != nil {
				t.Fatalf("GetSite %s: %v", tc.id, err)
			}
			if got.Egress != tc.egress {
				t.Fatalf("GetSite %s: egress = %v, want %v", tc.id, got.Egress, tc.egress)
			}
		}

		list, err := s.ListSites(ctx, "acme")
		if err != nil {
			t.Fatalf("ListSites: %v", err)
		}
		if len(list) != 2 || list[0].ID != "s-default" || list[0].Egress || list[1].ID != "s-egress" || !list[1].Egress {
			t.Fatalf("ListSites egress = %+v", list)
		}

		// UpdateSite toggles Egress both ways; GetSite and ListSites return the updated value.
		updates := []struct {
			name   string
			id     string
			site   string
			egress bool
		}{
			{"enable egress", "s-default", "alpha", true},
			{"disable egress", "s-egress", "beta", false},
		}
		for i, tc := range updates {
			st, err := s.UpdateSite(ctx, Site{
				ID: tc.id, TenantID: "acme", Name: tc.site,
				Subnets: subnet, Mode: api.SiteModeNAT, Egress: tc.egress,
			}, now.Add(time.Duration(i+1)*time.Second))
			if err != nil {
				t.Fatalf("%s: UpdateSite: %v", tc.name, err)
			}
			if st.Egress != tc.egress {
				t.Fatalf("%s: UpdateSite egress = %v, want %v", tc.name, st.Egress, tc.egress)
			}
			got, err := s.GetSite(ctx, "acme", tc.id)
			if err != nil {
				t.Fatalf("%s: GetSite: %v", tc.name, err)
			}
			if got.Egress != tc.egress {
				t.Fatalf("%s: GetSite egress = %v, want %v", tc.name, got.Egress, tc.egress)
			}
		}

		list, err = s.ListSites(ctx, "acme")
		if err != nil {
			t.Fatalf("ListSites after update: %v", err)
		}
		if len(list) != 2 || !list[0].Egress || list[1].Egress {
			t.Fatalf("ListSites after update = %+v", list)
		}
	})
}
