package controlplane

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/store"
)

func TestSiteEgress(t *testing.T) {
	dev := store.Device{ID: "gw1"}
	tests := []struct {
		name    string
		sites   []store.Site
		device  store.Device
		version string
		want    string
	}{
		{
			name:    "egress off",
			sites:   []store.Site{{ID: "s1", Egress: false, Active: "gw1", Connectors: []string{"gw1"}}},
			device:  dev,
			version: "1.1.0",
			want:    "",
		},
		{
			name:    "device active",
			sites:   []store.Site{{ID: "s1", Egress: true, Active: "gw1", Connectors: []string{"gw1", "gw2"}}},
			device:  dev,
			version: "1.1.0",
			want:    "s1",
		},
		{
			name:    "device standby",
			sites:   []store.Site{{ID: "s1", Egress: true, Active: "gw2", Connectors: []string{"gw1", "gw2"}}},
			device:  dev,
			version: "1.1.0",
			want:    "",
		},
		{
			name:    "nobody active with one connector",
			sites:   []store.Site{{ID: "s1", Egress: true, Connectors: []string{"gw1"}}},
			device:  dev,
			version: "1.1.0",
			want:    "s1",
		},
		{
			name:    "nobody active with two connectors",
			sites:   []store.Site{{ID: "s1", Egress: true, Connectors: []string{"gw1", "gw2"}}},
			device:  dev,
			version: "1.1.0",
			want:    "",
		},
		{
			name:    "version 1.0.4",
			sites:   []store.Site{{ID: "s1", Egress: true, Active: "gw1", Connectors: []string{"gw1"}}},
			device:  dev,
			version: "1.0.4",
			want:    "",
		},
		{
			name:    "version 1.1.0-rc.1",
			sites:   []store.Site{{ID: "s1", Egress: true, Active: "gw1", Connectors: []string{"gw1"}}},
			device:  dev,
			version: "1.1.0-rc.1",
			want:    "",
		},
		{
			name:    "version 1.1.0-rc.2",
			sites:   []store.Site{{ID: "s1", Egress: true, Active: "gw1", Connectors: []string{"gw1"}}},
			device:  dev,
			version: "1.1.0-rc.2",
			want:    "s1",
		},
		{
			name:    "version v1.1.0-rc.10+build",
			sites:   []store.Site{{ID: "s1", Egress: true, Active: "gw1", Connectors: []string{"gw1"}}},
			device:  dev,
			version: "v1.1.0-rc.10+build",
			want:    "s1",
		},
		{
			name:    "version 1.1.0-beta.3",
			sites:   []store.Site{{ID: "s1", Egress: true, Active: "gw1", Connectors: []string{"gw1"}}},
			device:  dev,
			version: "1.1.0-beta.3",
			want:    "",
		},
		{
			name:    "empty version",
			sites:   []store.Site{{ID: "s1", Egress: true, Active: "gw1", Connectors: []string{"gw1"}}},
			device:  dev,
			version: "",
			want:    "",
		},
		{
			name:    "dev version",
			sites:   []store.Site{{ID: "s1", Egress: true, Active: "gw1", Connectors: []string{"gw1"}}},
			device:  dev,
			version: "dev",
			want:    "",
		},
		{
			name:    "version 1.1.0",
			sites:   []store.Site{{ID: "s1", Egress: true, Active: "gw1", Connectors: []string{"gw1"}}},
			device:  dev,
			version: "1.1.0",
			want:    "s1",
		},
		{
			name:    "version 1.2.0",
			sites:   []store.Site{{ID: "s1", Egress: true, Active: "gw1", Connectors: []string{"gw1"}}},
			device:  dev,
			version: "1.2.0",
			want:    "s1",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := siteEgress(tc.sites, tc.device, tc.version); got != tc.want {
				t.Errorf("siteEgress(%q) = %q, want %q", tc.version, got, tc.want)
			}
		})
	}
}

func TestForwardingSiteValidation(t *testing.T) {
	e := newEnv(t)
	e.setupTenant(1)

	var milan api.Site
	if err := json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/sites", api.Site{
		Name:    "milan",
		Mode:    api.SiteModeRouted,
		Subnets: []string{"10.40.0.0/24"},
	}, http.StatusCreated), &milan); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		setup    func()
		siteID   string
		wantCode int
		wantBody string
	}{
		{
			name:     "unknown site",
			siteID:   "no-such-site",
			wantCode: http.StatusBadRequest,
			wantBody: "forwarding[0].via.site",
		},
		{
			name:     "site egress off",
			siteID:   milan.ID,
			wantCode: http.StatusBadRequest,
			wantBody: "does not allow egress",
		},
		{
			name: "site egress on",
			setup: func() {
				e.adminDo("PUT", "/v1/admin/tenants/acme/sites/"+milan.ID, api.Site{
					Name:    milan.Name,
					Mode:    milan.Mode,
					Subnets: milan.Subnets,
					Egress:  true,
				}, http.StatusOK)
			},
			siteID:   milan.ID,
			wantCode: http.StatusNoContent,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.setup != nil {
				tc.setup()
			}
			p := examplePolicy()
			p.Forwarding = []policy.ForwardingRule{{
				ID:    "via-site",
				Match: policy.Match{Domains: []string{"a.example"}},
				Via:   policy.ForwardingTarget{Kind: policy.ForwardingSite, Site: tc.siteID},
			}}
			body := string(e.adminDo("PUT", "/v1/admin/tenants/acme/policy", p, tc.wantCode))
			if tc.wantBody != "" && !strings.Contains(body, tc.wantBody) {
				t.Errorf("error %s, want %q", body, tc.wantBody)
			}
		})
	}
}

func TestSiteEgressSnapshots(t *testing.T) {
	clk := newMeshClock()
	e := newEnvCfg(t, func(c *Config) { c.Now = clk.Now })
	key := e.setupTenant(10)

	reportVersion := func(c *http.Client, ver string) {
		t.Helper()
		resp, b := e.do(c, http.MethodPost, "/v1/posture", api.Posture{
			OS:            "linux",
			OSVersion:     "6.1",
			ClientVersion: ver,
		}, nil)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("POST /v1/posture: %d %s", resp.StatusCode, b)
		}
	}

	var milan api.Site
	if err := json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/sites", api.Site{
		Name:    "milan",
		Mode:    api.SiteModeRouted,
		Subnets: []string{"10.40.0.0/24"},
		Egress:  true,
	}, http.StatusCreated), &milan); err != nil {
		t.Fatal(err)
	}

	code, gw1, c1 := e.enrollSite(key, milan.ID)
	if code != http.StatusOK {
		t.Fatalf("enroll gw1: %d", code)
	}
	_, otherCert := e.enroll(key)
	other := e.client(&otherCert)

	reportVersion(c1, "1.1.0")
	reportVersion(other, "1.1.0")

	if got := fetchVerifiedSnapshot(t, e, c1).SiteEgress; got != milan.ID {
		t.Fatalf("active connector siteEgress = %q, want %q", got, milan.ID)
	}
	if got := fetchVerifiedSnapshot(t, e, other).SiteEgress; got != "" {
		t.Fatalf("other device siteEgress = %q, want empty", got)
	}

	// Turning egress off clears siteEgress; turning it back on restores it.
	e.adminDo("PUT", "/v1/admin/tenants/acme/sites/"+milan.ID, api.Site{
		Name:       milan.Name,
		Mode:       milan.Mode,
		Subnets:    milan.Subnets,
		Egress:     false,
		Connectors: []string{gw1},
	}, http.StatusOK)
	if got := fetchVerifiedSnapshot(t, e, c1).SiteEgress; got != "" {
		t.Fatalf("after egress off: siteEgress = %q, want empty", got)
	}

	e.adminDo("PUT", "/v1/admin/tenants/acme/sites/"+milan.ID, api.Site{
		Name:       milan.Name,
		Mode:       milan.Mode,
		Subnets:    milan.Subnets,
		Egress:     true,
		Connectors: []string{gw1},
	}, http.StatusOK)
	if got := fetchVerifiedSnapshot(t, e, c1).SiteEgress; got != milan.ID {
		t.Fatalf("after egress on: siteEgress = %q, want %q", got, milan.ID)
	}

	// Second connector claims the site past the anti-flap window; siteEgress moves to it.
	code, gw2, c2 := e.enrollSite(key, milan.ID)
	if code != http.StatusOK {
		t.Fatalf("enroll gw2: %d", code)
	}
	reportVersion(c2, "1.1.0")
	if got := fetchVerifiedSnapshot(t, e, c2).SiteEgress; got != "" {
		t.Fatalf("standby connector siteEgress = %q, want empty", got)
	}

	clk.Advance(siteAntiFlap + time.Second)
	resp, b := e.do(c2, http.MethodPost, "/v1/site/active", api.SiteActiveRequest{SiteID: milan.ID}, nil)
	var sa api.SiteActiveResponse
	if err := json.Unmarshal(b, &sa); err != nil {
		t.Fatalf("decode claim: %v", err)
	}
	if resp.StatusCode != http.StatusOK || sa.Active != gw2 {
		t.Fatalf("claim: %d %+v", resp.StatusCode, sa)
	}
	if got := fetchVerifiedSnapshot(t, e, c1).SiteEgress; got != "" {
		t.Fatalf("old active siteEgress = %q, want empty", got)
	}
	if got := fetchVerifiedSnapshot(t, e, c2).SiteEgress; got != milan.ID {
		t.Fatalf("new active siteEgress = %q, want %q", got, milan.ID)
	}

	// Deleting the site clears siteEgress on its connectors.
	e.adminDo("DELETE", "/v1/admin/tenants/acme/sites/"+milan.ID, nil, http.StatusNoContent)
	if got := fetchVerifiedSnapshot(t, e, c2).SiteEgress; got != "" {
		t.Fatalf("after delete gw2 siteEgress = %q, want empty", got)
	}
	if got := fetchVerifiedSnapshot(t, e, c1).SiteEgress; got != "" {
		t.Fatalf("after delete gw1 siteEgress = %q, want empty", got)
	}
}

func TestSiteEgressRestrictedPosture(t *testing.T) {
	e := newEnv(t)
	key := e.setupTenant(4)

	var milan api.Site
	if err := json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/sites", api.Site{
		Name:    "milan",
		Mode:    api.SiteModeRouted,
		Subnets: []string{"10.40.0.0/24"},
		Egress:  true,
	}, http.StatusCreated), &milan); err != nil {
		t.Fatal(err)
	}

	tp := examplePolicy()
	tp.Posture = api.PosturePolicy{
		Require:  []string{"diskEncryption"},
		Restrict: true,
	}
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", tp, http.StatusNoContent)

	code, _, c1 := e.enrollSite(key, milan.ID)
	if code != http.StatusOK {
		t.Fatalf("enroll gw1: %d", code)
	}

	tests := []struct {
		name           string
		diskEncrypted  bool
		wantAction     policy.Action
		wantSiteEgress string
		wantFailing    bool
	}{
		{
			name:           "compliant",
			diskEncrypted:  true,
			wantAction:     policy.ActionAllow,
			wantSiteEgress: milan.ID,
			wantFailing:    false,
		},
		{
			name:           "failing posture restricted",
			diskEncrypted:  false,
			wantAction:     policy.ActionBlock,
			wantSiteEgress: "",
			wantFailing:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, b := e.do(c1, http.MethodPost, "/v1/posture", api.Posture{
				OS:            "linux",
				OSVersion:     "6.1",
				ClientVersion: "1.1.0",
				DiskEncrypted: boolPtr(tc.diskEncrypted),
			}, nil)
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("POST /v1/posture: %d %s", resp.StatusCode, b)
			}
			snap := fetchVerifiedSnapshot(t, e, c1)
			if snap.Firewall.DefaultAction != tc.wantAction {
				t.Errorf("defaultAction = %q, want %q", snap.Firewall.DefaultAction, tc.wantAction)
			}
			if (len(snap.PostureFailing) > 0) != tc.wantFailing {
				t.Errorf("postureFailing = %v, wantFailing = %v", snap.PostureFailing, tc.wantFailing)
			}
			if snap.SiteEgress != tc.wantSiteEgress {
				t.Errorf("siteEgress = %q, want %q", snap.SiteEgress, tc.wantSiteEgress)
			}
		})
	}
}
