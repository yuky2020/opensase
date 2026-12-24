package controlplane

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

// diffLines renders a comparison as short lines.
func diffLines(t *testing.T, a, b api.TenantPolicy) []string {
	t.Helper()
	d, err := diffPolicies(a, b)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, c := range d.Changes {
		l := c.Kind + " " + c.Section
		if c.ID != "" {
			l += "[" + c.ID + "]"
		}
		if c.Field != "" {
			l += " " + c.Field
		}
		if c.Old != nil || c.New != nil {
			l += fmt.Sprintf(" %s -> %s", c.Old, c.New)
		}
		if c.AddedCount+c.RemovedCount > 0 {
			l += fmt.Sprintf(" +%v -%v", c.Added, c.Removed)
		}
		if c.Hidden {
			l += " hidden"
		}
		out = append(out, l)
	}
	return out
}

func TestDiffPolicies(t *testing.T) {
	rule := func(id string, a policy.Action, domains ...string) policy.Rule {
		return policy.Rule{ID: id, Source: policy.SourceTenant, Action: a, Match: policy.Match{Domains: domains}}
	}
	header := func(domain, value string) api.TenantPolicy {
		return api.TenantPolicy{Web: policy.WebPolicy{Headers: []policy.WebHeader{{Domains: []string{domain}, Name: "X-Org", Value: value}}}}
	}
	list := func(u string) api.TenantPolicy {
		return api.TenantPolicy{CustomLists: []api.CustomList{{ID: "ours", URL: u}}}
	}
	for _, c := range []struct {
		name string
		a, b api.TenantPolicy
		want []string
	}{
		{"equal", examplePolicy(), examplePolicy(), nil},
		{"unset and empty are equal", api.TenantPolicy{Rules: []policy.Rule{}}, api.TenantPolicy{}, nil},
		{"setting", api.TenantPolicy{}, api.TenantPolicy{Lockdown: true}, []string{"changed lockdown null -> true"}},
		{"setting off", api.TenantPolicy{Lockdown: true}, api.TenantPolicy{}, []string{"changed lockdown true -> null"}},
		{
			"rule field", api.TenantPolicy{Rules: []policy.Rule{rule("a", "allow", "x.example", "y.example")}},
			api.TenantPolicy{Rules: []policy.Rule{rule("a", "block", "y.example", "z.example")}},
			[]string{`changed rules[a] action "allow" -> "block"`, "changed rules[a] match.domains +[z.example] -[x.example]"},
		},
		{
			"rules moved, one added", api.TenantPolicy{Rules: []policy.Rule{rule("a", "allow"), rule("b", "block")}},
			api.TenantPolicy{Rules: []policy.Rule{rule("c", "allow"), rule("b", "block"), rule("a", "allow")}},
			[]string{
				`added rules[c] null -> {"action":"allow","id":"c","log":false,"match":{},"priority":0,"source":"tenant"}`,
				`reordered rules ["a","b"] -> ["b","a"]`,
			},
		},
		{
			"rule removed", api.TenantPolicy{Mesh: api.MeshPolicy{Rules: []api.MeshRule{{ID: "m"}}}}, api.TenantPolicy{},
			[]string{`removed mesh.rules[m] {"from":{},"id":"m","to":{}} -> null`},
		},
		{
			"feature switched off", api.TenantPolicy{IPS: policy.IPSPolicy{Mode: "prevent"}, DNS: policy.DNSPolicy{LogQueries: true}}, api.TenantPolicy{},
			[]string{"changed dns.logQueries true -> null", `changed ips.mode "prevent" -> null`},
		},
		{
			"app", api.TenantPolicy{Apps: map[string]policy.AppPolicy{"com.a.b": {WiFi: "allow"}}}, api.TenantPolicy{Apps: map[string]policy.AppPolicy{"com.a.b": {WiFi: "block"}}},
			[]string{`changed apps[com.a.b] wifi "allow" -> "block"`},
		},
		{
			"map setting", api.TenantPolicy{}, api.TenantPolicy{Posture: api.PosturePolicy{MinOSVersion: map[string]string{"android": "14"}}},
			[]string{`changed posture.minOsVersion.android null -> "14"`},
		},
		{"plain list", api.TenantPolicy{Categories: []string{"a", "b"}}, api.TenantPolicy{Categories: []string{"b", "c"}}, []string{"changed categories +[c] -[a]"}},
		{"plain list order", api.TenantPolicy{Categories: []string{"a", "b"}}, api.TenantPolicy{Categories: []string{"b", "a"}}, []string{"reordered categories"}},
		{
			"category rule", api.TenantPolicy{Web: policy.WebPolicy{CategoryRules: []policy.CategoryRule{{Category: "ads", Action: "readonly"}}}},
			api.TenantPolicy{Web: policy.WebPolicy{CategoryRules: []policy.CategoryRule{{Category: "ads", Action: "isolate"}}}},
			[]string{`changed web.categoryRules[ads] action "readonly" -> "isolate"`},
		},
		{
			"DNS records with one name", api.TenantPolicy{DNS: policy.DNSPolicy{Records: []policy.DNSRecord{{Name: "a", Type: "A", Value: "1"}}}},
			api.TenantPolicy{DNS: policy.DNSPolicy{Records: []policy.DNSRecord{{Name: "a", Type: "A", Value: "1"}, {Name: "a", Type: "A", Value: "2"}}}},
			[]string{`changed dns.records [{"name":"a","type":"A","value":"1"}] -> [{"name":"a","type":"A","value":"1"},{"name":"a","type":"A","value":"2"}]`},
		},
		{"header value", header("a.example", "hunter2"), header("a.example", "s3cret"), []string{"changed web.headers[X-Org (a.example)] value hidden"}},
		{
			"header added", api.TenantPolicy{}, header("a.example", "hunter2"),
			[]string{`added web.headers[X-Org (a.example)] null -> {"domains":["a.example"],"name":"X-Org","value":null} hidden`},
		},
		{"list token", list("https://u:hunter2@l.example/x?k=1"), list("https://u:hunter2@l.example/x?k=s3cret"), []string{"changed customLists[ours] urlSecret hidden"}},
		{"list address", list("https://l.example/x"), list("https://l.example/y"), []string{`changed customLists[ours] url "https://l.example/x" -> "https://l.example/y"`}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := strings.Join(diffLines(t, c.a, c.b), "\n")
			if want := strings.Join(c.want, "\n"); got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
			if strings.Contains(got, "hunter2") || strings.Contains(got, "s3cret") {
				t.Error("a secret is in the comparison")
			}
		})
	}
}

// Two headers with one name and one host cannot be told apart, so the list is compared as a
// whole: that way out must hide the values too.
func TestDiffPoliciesHidesDuplicateHeaders(t *testing.T) {
	h := policy.WebHeader{Domains: []string{"a.example"}, Name: "X", Value: "hunter2"}
	d, err := diffPolicies(api.TenantPolicy{}, api.TenantPolicy{Web: policy.WebPolicy{Headers: []policy.WebHeader{h, h}}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(d)
	if len(d.Changes) != 1 || !d.Changes[0].Hidden || strings.Contains(string(b), "hunter2") {
		t.Fatalf("%s", b)
	}
}

func TestDiffPoliciesLimits(t *testing.T) {
	var a, b api.TenantPolicy
	for i := range maxPolicyDiff + 5 {
		b.Rules = append(b.Rules, policy.Rule{ID: fmt.Sprint(i)})
		b.DecideBlockDomains = append(b.DecideBlockDomains, fmt.Sprintf("%d.example", i))
	}
	d, err := diffPolicies(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Changes) != maxPolicyDiff || d.Omitted != 6 {
		t.Fatalf("%d changes, %d omitted", len(d.Changes), d.Omitted)
	}
	if l := d.Changes[0]; l.Section != "decideBlockDomains" || len(l.Added) != maxPolicyDiffList || l.AddedCount != maxPolicyDiff+5 {
		t.Fatalf("list: %d of %d", len(l.Added), l.AddedCount)
	}
}
