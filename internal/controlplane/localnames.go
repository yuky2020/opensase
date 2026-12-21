package controlplane

import (
	"fmt"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

// Local names while connected (ADR-0058).

const (
	maxLocalDomains = 16
	// noLocalDomains, alone in the list, turns local names off.
	noLocalDomains = "-"
)

// defaultLocalDomains are used when the tenant sets no list: the suffixes home and office
// routers hand out, all reserved for or limited to local networks.
func defaultLocalDomains() []string { return []string{"lan", "home", "home.arpa", "localdomain"} }

// validateLocalDomains checks TenantPolicy.LocalDomains.
func validateLocalDomains(tp api.TenantPolicy) error {
	list := tp.LocalDomains
	if len(list) == 1 && list[0] == noLocalDomains {
		return nil
	}
	if len(list) > maxLocalDomains {
		return &policy.ValidationError{Field: "localDomains", Msg: fmt.Sprintf("at most %d suffixes", maxLocalDomains)}
	}
	company := companyDomains(tp)
	for i, s := range list {
		field := fmt.Sprintf("localDomains[%d]", i)
		if s == noLocalDomains {
			return &policy.ValidationError{Field: field, Msg: `"-" must be the only entry`}
		}
		if err := checkDNSSuffix(s); err != nil {
			return &policy.ValidationError{Field: field, Msg: err.Error()}
		}
		if slices.Contains(list[:i], s) {
			return &policy.ValidationError{Field: field, Msg: fmt.Sprintf("%q is listed twice", s)}
		}
		// home.arpa is on the public suffix list, but RFC 8375 reserves it for home networks.
		if ps, icann := publicsuffix.PublicSuffix(s); icann && ps == s && !slices.Contains(defaultLocalDomains(), s) {
			return &policy.ValidationError{Field: field, Msg: fmt.Sprintf("%q is a public suffix: every name under it would leave the tunnel", s)}
		}
		if c, ok := overlapsAny(s, company); ok {
			return &policy.ValidationError{Field: field, Msg: fmt.Sprintf("%q overlaps the company domain %q, which must stay in the tunnel", s, c)}
		}
	}
	return nil
}

// checkDNSSuffix accepts a lower-case DNS name without a leading or trailing dot.
func checkDNSSuffix(s string) error {
	if s == "" || len(s) > 253 {
		return fmt.Errorf("%q is not a DNS name", s)
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("%q is not a DNS name in lower case without leading or trailing dots", s)
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return fmt.Errorf("%q is not a DNS name in lower case without leading or trailing dots", s)
			}
		}
	}
	return nil
}

// companyDomains are the names that always resolve in the tunnel: the internal zone, the
// conditional forwarder zones and the private app domains.
func companyDomains(tp api.TenantPolicy) []string {
	var out []string
	add := func(d string) {
		d = strings.ToLower(strings.Trim(strings.TrimPrefix(strings.TrimSpace(d), "*."), "."))
		if d != "" {
			out = append(out, d)
		}
	}
	add(tp.DNS.Zone)
	for _, f := range tp.DNS.Forwarders {
		add(f.Zone)
	}
	for _, a := range tp.PrivateApps {
		for _, d := range a.Domains {
			add(d)
		}
	}
	return out
}

// overlapsAny reports the first company domain equal to, inside or containing suffix.
func overlapsAny(suffix string, company []string) (string, bool) {
	for _, c := range company {
		if c == suffix || strings.HasSuffix(c, "."+suffix) || strings.HasSuffix(suffix, "."+c) {
			return c, true
		}
	}
	return "", false
}

// effectiveLocalNames returns the snapshot's local suffixes and mDNS switch: none when full
// tunnel is enforced or no network is kept outside the tunnel, the default list (without the
// suffixes that overlap a company domain) when the tenant set none.
func effectiveLocalNames(tp api.TenantPolicy) ([]string, bool) {
	if tp.EnforceFullTunnel || len(effectiveExcluded(tp)) == 0 {
		return nil, false
	}
	switch {
	case len(tp.LocalDomains) == 1 && tp.LocalDomains[0] == noLocalDomains:
		return nil, tp.LocalMDNS
	case len(tp.LocalDomains) > 0:
		return slices.Clone(tp.LocalDomains), tp.LocalMDNS
	}
	company := companyDomains(tp)
	var out []string
	for _, s := range defaultLocalDomains() {
		if _, ok := overlapsAny(s, company); !ok {
			out = append(out, s)
		}
	}
	return out, tp.LocalMDNS
}
