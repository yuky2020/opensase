package policy

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestReadOnlyPolicy(t *testing.T) {
	c, err := Compile(webSnapshot(WebPolicy{Inspect: true, ReadOnly: ReadOnlyPolicy{
		Domains:    []string{"*.example.com", "exact.org"},
		Categories: []string{"gambling"},
		Except:     []string{"ok.example.com"},
		FailOpen:   true,
	}}))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host    string
		pattern string
		ok      bool
		except  bool
	}{
		{"a.example.com", "*.example.com", true, false},
		{"A.Example.COM.", "*.example.com", true, false},
		{"exact.org", "exact.org", true, false},
		{"sub.exact.org", "", false, false},
		{"ok.example.com", "", false, true},
		{"other.org", "", false, false},
		{"", "", false, false},
	} {
		p, ok := c.ReadOnlyDomain(tc.host)
		if p != tc.pattern || ok != tc.ok {
			t.Errorf("ReadOnlyDomain(%q) = %q %v, want %q %v", tc.host, p, ok, tc.pattern, tc.ok)
		}
		if got := c.ReadOnlyExcept(tc.host); got != tc.except {
			t.Errorf("ReadOnlyExcept(%q) = %v", tc.host, got)
		}
	}
	if got := c.ReadOnlyCategories(); !reflect.DeepEqual(got, []string{"gambling"}) {
		t.Errorf("categories %v", got)
	}
	if !c.ReadOnlyFailOpen() || !c.HasWebRules() {
		t.Error("fail open / has web rules")
	}

	empty, err := Compile(webSnapshot(WebPolicy{}))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := empty.ReadOnlyDomain("a.example.com"); ok || empty.ReadOnlyFailOpen() || empty.ReadOnlyCategories() != nil || empty.HasWebRules() {
		t.Error("empty policy is read-only")
	}
}

func TestReadOnlyValidation(t *testing.T) {
	many := func(n int, f string) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf(f, i)
		}
		return out
	}
	for name, tc := range map[string]struct {
		w     WebPolicy
		field string
	}{
		"no inspect":     {WebPolicy{ReadOnly: ReadOnlyPolicy{Domains: []string{"a.example"}}}, "web.readOnly"},
		"no inspect cat": {WebPolicy{ReadOnly: ReadOnlyPolicy{Categories: []string{"gambling"}}}, "web.readOnly"},
		"bad domain":     {WebPolicy{Inspect: true, ReadOnly: ReadOnlyPolicy{Domains: []string{"bad domain"}}}, "web.readOnly.domains[0]"},
		"bad except":     {WebPolicy{Inspect: true, ReadOnly: ReadOnlyPolicy{Domains: []string{"a.example"}, Except: []string{"x y"}}}, "web.readOnly.except[0]"},
		"bad category":   {WebPolicy{Inspect: true, ReadOnly: ReadOnlyPolicy{Categories: []string{"Bad Cat"}}}, "web.readOnly.categories[0]"},
		"bypass overlap": {WebPolicy{Inspect: true, Bypass: []string{"*.Bank.example"}, ReadOnly: ReadOnlyPolicy{Domains: []string{"*.bank.example."}}}, "web.readOnly.domains[0]"},
		"too many":       {WebPolicy{Inspect: true, ReadOnly: ReadOnlyPolicy{Domains: many(1001, "d%d.example")}}, "web.readOnly.domains"},
		"too many exc":   {WebPolicy{Inspect: true, ReadOnly: ReadOnlyPolicy{Domains: []string{"a.example"}, Except: many(1001, "d%d.example")}}, "web.readOnly.except"},
		"too many cats":  {WebPolicy{Inspect: true, ReadOnly: ReadOnlyPolicy{Categories: many(257, "c%d")}}, "web.readOnly.categories"},
	} {
		_, err := Compile(webSnapshot(tc.w))
		if err == nil || !strings.Contains(err.Error(), tc.field) {
			t.Errorf("%s: err %v, want field %s", name, err, tc.field)
		}
	}
	// Except alone (no domains, no categories) selects nothing and needs no inspection.
	if _, err := Compile(webSnapshot(WebPolicy{ReadOnly: ReadOnlyPolicy{FailOpen: true}})); err != nil {
		t.Errorf("fail open alone: %v", err)
	}
}

func TestReadOnlyJSON(t *testing.T) {
	in := WebPolicy{Inspect: true, ReadOnly: ReadOnlyPolicy{Domains: []string{"a.example"}, Categories: []string{"gambling"}, Except: []string{"b.example"}, FailOpen: true}}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"readOnly":{"domains":["a.example"],"categories":["gambling"],"except":["b.example"],"failOpen":true}`) {
		t.Fatalf("json %s", b)
	}
	var out WebPolicy
	if err := json.Unmarshal(b, &out); err != nil || !reflect.DeepEqual(in, out) {
		t.Fatalf("round trip %+v %v", out, err)
	}
	if b, _ := json.Marshal(WebPolicy{}); strings.Contains(string(b), "readOnly") {
		t.Fatalf("empty readOnly serialized: %s", b)
	}
}
