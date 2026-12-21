package controlplane

import (
	"slices"
	"strings"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

func TestValidateLocalDomains(t *testing.T) {
	company := api.TenantPolicy{
		DNS:         policy.DNSPolicy{Zone: "corp.example", Forwarders: []policy.DNSForwarder{{Zone: "ad.office.test", Servers: []string{"10.0.0.53"}}}},
		PrivateApps: []api.TenantPrivateApp{{PrivateApp: policy.PrivateApp{ID: "a", Name: "wiki", Domains: []string{"*.intranet.home"}}}},
	}
	many := make([]string, 17)
	for i := range many {
		many[i] = "s" + strings.Repeat("x", i) + ".lan"
	}
	tests := []struct {
		name    string
		list    []string
		wantErr string // substring; "" means valid
	}{
		{"empty means the default", nil, ""},
		{"none", []string{"-"}, ""},
		{"own list", []string{"lan", "fritz.box", "home.arpa", "localdomain"}, ""},
		{"none with others", []string{"-", "lan"}, "only entry"},
		{"too many", many, "at most 16"},
		{"upper case", []string{"LAN"}, "lower case"},
		{"trailing dot", []string{"lan."}, "lower case"},
		{"leading dot", []string{".lan"}, "lower case"},
		{"wildcard", []string{"*.lan"}, "lower case"},
		{"hyphen edge", []string{"-lan"}, "lower case"},
		{"duplicate", []string{"lan", "lan"}, "twice"},
		{"ICANN public suffix", []string{"com"}, "public suffix"},
		{"reverse zone is a public suffix", []string{"in-addr.arpa"}, "public suffix"},
		{"multi-label public suffix", []string{"co.uk"}, "public suffix"},
		{"internal zone", []string{"corp.example"}, "company domain"},
		{"inside the internal zone", []string{"nas.corp.example"}, "company domain"},
		{"contains a forwarder zone", []string{"office.test"}, "company domain"},
		{"contains a private app domain", []string{"home"}, "company domain"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tp := company
			tp.LocalDomains = tc.list
			err := validateLocalDomains(tp)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("error %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestEffectiveLocalNames(t *testing.T) {
	tests := []struct {
		name     string
		tp       api.TenantPolicy
		want     []string
		wantMDNS bool
	}{
		{"default list", api.TenantPolicy{LocalMDNS: true}, []string{"lan", "home", "home.arpa", "localdomain"}, true},
		{"default drops suffixes that hold company names", api.TenantPolicy{DNS: policy.DNSPolicy{Zone: "corp.lan"}}, []string{"home", "home.arpa", "localdomain"}, false},
		{"own list", api.TenantPolicy{LocalDomains: []string{"fritz.box"}}, []string{"fritz.box"}, false},
		{"none keeps mDNS", api.TenantPolicy{LocalDomains: []string{"-"}, LocalMDNS: true}, nil, true},
		{"full tunnel", api.TenantPolicy{EnforceFullTunnel: true, LocalMDNS: true}, nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, mdns := effectiveLocalNames(tc.tp)
			if !slices.Equal(got, tc.want) || mdns != tc.wantMDNS {
				t.Errorf("got %q %v, want %q %v", got, mdns, tc.want, tc.wantMDNS)
			}
		})
	}
}

func TestMergeLayersLocalNames(t *testing.T) {
	fw, _ := MergeLayers(api.TenantPolicy{LocalDomains: []string{"lan"}, LocalMDNS: true}, nil)
	if !slices.Equal(fw.LocalDomains, []string{"lan"}) || !fw.LocalMDNS {
		t.Errorf("snapshot local names: %q %v", fw.LocalDomains, fw.LocalMDNS)
	}
	if err := validateTenantPolicy(api.TenantPolicy{LocalDomains: []string{"com"}}); err == nil {
		t.Error("validateTenantPolicy accepted a public suffix")
	}
}
