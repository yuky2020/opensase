package controlplane

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/netset"
	"github.com/yuky2020/opensase/pkg/policy"
)

func TestValidateExcludedNetworks(t *testing.T) {
	makeCIDRs := func(n int) []string {
		out := make([]string, n)
		for i := range n {
			out[i] = fmt.Sprintf("192.168.%d.0/24", i)
		}
		return out
	}

	tests := []struct {
		name              string
		cidrs             []string
		enforceFullTunnel bool
		wantField         string
		wantSubstr        string
	}{
		{
			name:  "empty list",
			cidrs: nil,
		},
		{
			name:  "default list",
			cidrs: netset.DefaultExcluded(),
		},
		{
			name:  "link-local and private v4",
			cidrs: []string{"fe80::/10", "192.168.1.0/24"},
		},
		{
			name:  "boundary prefix lengths",
			cidrs: []string{"10.0.0.0/8", "192.168.1.1/32", "2001::/16", "fd00::1/128"},
		},
		{
			name:  "adjacent to tunnel prefixes",
			cidrs: []string{"100.128.0.0/10", "fd7a:5a5f::/32", "100.0.0.0/8", "fd00::/8", "fc00::/7", "fe80::/10"},
		},
		{
			name:  "exactly 64 entries",
			cidrs: makeCIDRs(64),
		},
		{
			name:              "enforceFullTunnel with non-empty valid list",
			cidrs:             []string{"192.168.1.0/24"},
			enforceFullTunnel: true,
		},
		{
			name:      "more than 64 entries",
			cidrs:     makeCIDRs(65),
			wantField: "excludedNetworks",
		},
		{
			name:       "invalid syntax",
			cidrs:      []string{"not-a-cidr"},
			wantField:  "excludedNetworks[0]",
			wantSubstr: "not-a-cidr",
		},
		{
			name:       "bare ip without prefix",
			cidrs:      []string{"192.168.1.1"},
			wantField:  "excludedNetworks[0]",
			wantSubstr: "192.168.1.1",
		},
		{
			name:       "ipv6 zone rejected",
			cidrs:      []string{"fe80::%eth0/10"},
			wantField:  "excludedNetworks[0]",
			wantSubstr: "fe80::%eth0/10",
		},
		{
			name:       "non-canonical host bits",
			cidrs:      []string{"192.168.1.1/24"},
			wantField:  "excludedNetworks[0]",
			wantSubstr: "192.168.1.1/24",
		},
		{
			name:       "non-canonical ipv6 uppercase",
			cidrs:      []string{"FE80::/10"},
			wantField:  "excludedNetworks[0]",
			wantSubstr: "FE80::/10",
		},
		{
			name:       "non-canonical ipv6 leading zero",
			cidrs:      []string{"2001:0db8::/32"},
			wantField:  "excludedNetworks[0]",
			wantSubstr: "2001:0db8::/32",
		},
		{
			name:       "ipv4-mapped ipv6 rejected",
			cidrs:      []string{"::ffff:10.0.0.0/104"},
			wantField:  "excludedNetworks[0]",
			wantSubstr: "::ffff:10.0.0.0/104",
		},
		{
			name:       "ipv4 shorter than /8",
			cidrs:      []string{"10.0.0.0/7"},
			wantField:  "excludedNetworks[0]",
			wantSubstr: "10.0.0.0/7",
		},
		{
			name:       "ipv4 default route rejected",
			cidrs:      []string{"0.0.0.0/0"},
			wantField:  "excludedNetworks[0]",
			wantSubstr: "0.0.0.0/0",
		},
		{
			name:       "ipv6 shorter than /7",
			cidrs:      []string{"fc00::/6"},
			wantField:  "excludedNetworks[0]",
			wantSubstr: "fc00::/6",
		},
		{
			name:       "ipv6 default route rejected",
			cidrs:      []string{"::/0"},
			wantField:  "excludedNetworks[0]",
			wantSubstr: "::/0",
		},
		{
			name:       "overlaps v4 tunnel prefix exact",
			cidrs:      []string{"100.64.0.0/10"},
			wantField:  "excludedNetworks[0]",
			wantSubstr: "100.64.0.0/10",
		},
		{
			name:       "overlaps v4 tunnel prefix sub-prefix",
			cidrs:      []string{"100.64.1.0/24"},
			wantField:  "excludedNetworks[0]",
			wantSubstr: "100.64.1.0/24",
		},
		{
			name:       "overlaps v6 tunnel prefix exact",
			cidrs:      []string{"fd7a:5a5e::/32"},
			wantField:  "excludedNetworks[0]",
			wantSubstr: "fd7a:5a5e::/32",
		},
		{
			name:       "overlaps v6 tunnel prefix sub-prefix",
			cidrs:      []string{"fd7a:5a5e:1::/48"},
			wantField:  "excludedNetworks[0]",
			wantSubstr: "fd7a:5a5e:1::/48",
		},
		{
			name:       "second entry invalid reports index 1",
			cidrs:      []string{"192.168.1.0/24", "100.64.1.0/24"},
			wantField:  "excludedNetworks[1]",
			wantSubstr: "100.64.1.0/24",
		},
		{
			name:              "enforceFullTunnel still validates bad entries",
			cidrs:             []string{"100.64.0.0/10"},
			enforceFullTunnel: true,
			wantField:         "excludedNetworks[0]",
			wantSubstr:        "100.64.0.0/10",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tp := api.TenantPolicy{
				DefaultAction:     policy.ActionAllow,
				ExcludedNetworks:  tc.cidrs,
				EnforceFullTunnel: tc.enforceFullTunnel,
			}
			err := validateTenantPolicy(tp)
			if tc.wantField == "" {
				if err != nil {
					t.Fatalf("validateTenantPolicy(%v) unexpected error: %v", tc.cidrs, err)
				}
				return
			}
			var ve *policy.ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("validateTenantPolicy(%v) err = %v, want *policy.ValidationError", tc.cidrs, err)
			}
			if ve.Field != tc.wantField {
				t.Errorf("field = %q, want %q (err: %v)", ve.Field, tc.wantField, err)
			}
			if tc.wantSubstr != "" && !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Errorf("error %q does not mention %q", err.Error(), tc.wantSubstr)
			}
		})
	}
}

func TestEffectiveExcluded(t *testing.T) {
	tests := []struct {
		name string
		tp   api.TenantPolicy
		want []string
	}{
		{
			name: "absent list uses defaults",
			tp:   api.TenantPolicy{},
			want: netset.DefaultExcluded(),
		},
		{
			name: "empty slice uses defaults",
			tp:   api.TenantPolicy{ExcludedNetworks: []string{}},
			want: netset.DefaultExcluded(),
		},
		{
			name: "custom list",
			tp:   api.TenantPolicy{ExcludedNetworks: []string{"192.168.1.0/24", "fe80::/10"}},
			want: []string{"192.168.1.0/24", "fe80::/10"},
		},
		{
			name: "enforceFullTunnel with absent list",
			tp:   api.TenantPolicy{EnforceFullTunnel: true},
			want: nil,
		},
		{
			name: "enforceFullTunnel ignores custom list",
			tp: api.TenantPolicy{
				ExcludedNetworks:  []string{"192.168.1.0/24"},
				EnforceFullTunnel: true,
			},
			want: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := effectiveExcluded(tc.tp)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("effectiveExcluded() = %v, want %v", got, tc.want)
			}
			if tc.want == nil && got != nil {
				t.Fatalf("effectiveExcluded() = %#v, want nil", got)
			}
		})
	}

	// Returned slice must be a copy so mutating it does not change the policy.
	tp := api.TenantPolicy{ExcludedNetworks: []string{"192.168.1.0/24"}}
	got := effectiveExcluded(tp)
	got[0] = "10.0.0.0/8"
	if tp.ExcludedNetworks[0] != "192.168.1.0/24" {
		t.Fatalf("effectiveExcluded aliased policy slice: %v", tp.ExcludedNetworks)
	}
}

func TestLocalNetworksSnapshot(t *testing.T) {
	e := newEnv(t)
	key := e.setupTenant(5)
	gwER, _ := e.enroll(key)
	_, cliCert := e.enroll(key)
	cli := e.client(&cliCert)

	fetchSnap := func() *policy.Snapshot {
		t.Helper()
		resp, body := e.do(cli, "GET", "/v1/snapshot", nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /v1/snapshot: %d %s", resp.StatusCode, body)
		}
		var envl policy.Envelope
		if err := json.Unmarshal(body, &envl); err != nil {
			t.Fatal(err)
		}
		snap, err := policy.Verify(&envl, e.keys)
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}

	// Set device route 10.30.0.0/24 on the gateway device (recompiles tenant snapshots).
	e.adminDo("PUT", "/v1/admin/tenants/acme/devices/"+gwER.DeviceID+"/routes", api.DeviceRoutes{
		CIDRs: []string{"10.30.0.0/24"},
	}, http.StatusOK)

	// Create a routed site with 10.40.0.0/24 (recompiles tenant snapshots even without mesh site rules).
	var siteMilan api.Site
	if err := json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/sites", api.Site{
		Name:    "milan",
		Mode:    api.SiteModeRouted,
		Subnets: []string{"10.40.0.0/24"},
	}, http.StatusCreated), &siteMilan); err != nil {
		t.Fatal(err)
	}

	// Create a routed site with an ADR-0051 mapping: MappedTo (10.50.0.0/24), not Subnet (192.168.1.0/24), must appear.
	var siteMapped api.Site
	if err := json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/sites", api.Site{
		Name:     "mapped-branch",
		Mode:     api.SiteModeRouted,
		Subnets:  []string{"192.168.1.0/24"},
		Mappings: []api.SiteMapping{{Subnet: "192.168.1.0/24", MappedTo: "10.50.0.0/24"}},
	}, http.StatusCreated), &siteMapped); err != nil {
		t.Fatal(err)
	}

	// NAT site subnets are not routed through the tunnel and must not appear in TunnelNetworks.
	e.adminDo("POST", "/v1/admin/tenants/acme/sites", api.Site{
		Name:    "nat-branch",
		Mode:    api.SiteModeNAT,
		Subnets: []string{"192.168.99.0/24"},
	}, http.StatusCreated)

	snap := fetchSnap()
	if !slices.Equal(snap.Firewall.ExcludedNetworks, netset.DefaultExcluded()) {
		t.Fatalf("ExcludedNetworks = %v, want %v", snap.Firewall.ExcludedNetworks, netset.DefaultExcluded())
	}
	wantTunnel := []string{"10.30.0.0/24", "10.40.0.0/24", "10.50.0.0/24", "100.64.0.0/10", "fd7a:5a5e::/32"} // tunnel prefixes always stay in
	if !slices.Equal(snap.Firewall.TunnelNetworks, wantTunnel) {
		t.Fatalf("TunnelNetworks = %v, want %v", snap.Firewall.TunnelNetworks, wantTunnel)
	}

	// Updating and deleting sites rebuilds TunnelNetworks.
	e.adminDo("PUT", "/v1/admin/tenants/acme/sites/"+siteMilan.ID, api.Site{
		Name:    "milan",
		Mode:    api.SiteModeRouted,
		Subnets: []string{"10.41.0.0/24"},
	}, http.StatusOK)
	e.adminDo("DELETE", "/v1/admin/tenants/acme/sites/"+siteMapped.ID, nil, http.StatusNoContent)

	snap = fetchSnap()
	wantTunnel = []string{"10.30.0.0/24", "10.41.0.0/24", "100.64.0.0/10", "fd7a:5a5e::/32"}
	if !slices.Equal(snap.Firewall.TunnelNetworks, wantTunnel) {
		t.Fatalf("TunnelNetworks after site update/delete = %v, want %v", snap.Firewall.TunnelNetworks, wantTunnel)
	}

	// Restricted posture snapshot keeps ExcludedNetworks and TunnelNetworks.
	tp := examplePolicy()
	tp.Posture = api.PosturePolicy{
		Require:  []string{"diskEncryption"},
		Restrict: true,
	}
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", tp, http.StatusNoContent)
	notEncrypted := false
	resp, body := e.do(cli, "POST", "/v1/posture", api.Posture{
		OS:            "android",
		OSVersion:     "14.0",
		ClientVersion: "1.0",
		DiskEncrypted: &notEncrypted,
	}, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /v1/posture: %d %s", resp.StatusCode, body)
	}
	snap = fetchSnap()
	if snap.Firewall.DefaultAction != policy.ActionBlock {
		t.Fatalf("expected restricted snapshot (default block), got %s", snap.Firewall.DefaultAction)
	}
	if !slices.Equal(snap.Firewall.ExcludedNetworks, netset.DefaultExcluded()) {
		t.Fatalf("restricted ExcludedNetworks = %v, want %v", snap.Firewall.ExcludedNetworks, netset.DefaultExcluded())
	}
	if !slices.Equal(snap.Firewall.TunnelNetworks, wantTunnel) {
		t.Fatalf("restricted TunnelNetworks = %v, want %v", snap.Firewall.TunnelNetworks, wantTunnel)
	}

	// With EnforceFullTunnel, both ExcludedNetworks and TunnelNetworks are empty (on both restricted and normal snapshots).
	tp.EnforceFullTunnel = true
	tp.ExcludedNetworks = []string{"192.168.1.0/24"}
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", tp, http.StatusNoContent)
	snap = fetchSnap()
	if len(snap.Firewall.ExcludedNetworks) != 0 || len(snap.Firewall.TunnelNetworks) != 0 {
		t.Fatalf("restricted EnforceFullTunnel: excluded=%v tunnel=%v, want both empty", snap.Firewall.ExcludedNetworks, snap.Firewall.TunnelNetworks)
	}

	tp.Posture = api.PosturePolicy{}
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", tp, http.StatusNoContent)
	snap = fetchSnap()
	if len(snap.Firewall.ExcludedNetworks) != 0 || len(snap.Firewall.TunnelNetworks) != 0 {
		t.Fatalf("normal EnforceFullTunnel: excluded=%v tunnel=%v, want both empty", snap.Firewall.ExcludedNetworks, snap.Firewall.TunnelNetworks)
	}
}
