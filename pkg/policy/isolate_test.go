package policy

import (
	"reflect"
	"strings"
	"testing"
)

func isoRule(id string, domains ...string) WebRule {
	return WebRule{ID: id, Domains: domains, Action: ActionIsolate}
}

func TestIsolateValidation(t *testing.T) {
	for name, tc := range map[string]struct {
		w   WebPolicy
		err string // "" = compiles
	}{
		"rule":                {WebPolicy{Inspect: true, Rules: []WebRule{isoRule("r", "a.example")}}, ""},
		"rule no inspect":     {WebPolicy{Rules: []WebRule{isoRule("r", "a.example")}}, "web.rules[0].action: isolate requires inspect"},
		"bypass overlap":      {WebPolicy{Inspect: true, Bypass: []string{"a.example"}, Rules: []WebRule{isoRule("r", "a.example")}}, "web.rules[0].domains[0]"},
		"category":            {WebPolicy{Inspect: true, CategoryRules: []CategoryRule{{Category: "unknown", Action: ActionIsolate}}}, ""},
		"category no inspect": {WebPolicy{CategoryRules: []CategoryRule{{Category: "unknown", Action: ActionIsolate}}}, "web.categoryRules"},
		"same category twice": {WebPolicy{Inspect: true, CategoryRules: []CategoryRule{{Category: "gambling", Action: ActionReadOnly}, {Category: "gambling", Action: ActionIsolate}}}, "web.categoryRules[1].category"},
		"category block":      {WebPolicy{Inspect: true, CategoryRules: []CategoryRule{{Category: "gambling", Action: ActionBlock}}}, "web.categoryRules[0].action"},
	} {
		_, err := Compile(webSnapshot(tc.w))
		switch {
		case tc.err == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
			t.Errorf("%s: err %v, want %q", name, err, tc.err)
		}
	}
}

func TestInspectedRule(t *testing.T) {
	c, err := Compile(webSnapshot(WebPolicy{Inspect: true, Rules: []WebRule{
		isoRule("iso", "*.bad.example"),
		roRule("ro", []string{"news.example", "x.bad.example"}),
		{ID: "allow", Domains: []string{"ok.example"}, Action: ActionAllow},
	}, CategoryRules: []CategoryRule{{Category: "gambling", Action: ActionReadOnly}, {Category: "unknown", Action: ActionIsolate}, {Category: "newly-registered", Action: ActionIsolate}}}))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host string
		act  Action
		id   string
		ok   bool
	}{
		{"a.bad.example", ActionIsolate, "iso", true},
		{"x.bad.example", ActionIsolate, "iso", true}, // first match wins
		{"news.example", ActionReadOnly, "ro", true},
		{"ok.example", "", "", false},
		{"other.example", "", "", false},
	} {
		act, id, ok := c.InspectedRule(tc.host)
		if act != tc.act || id != tc.id || ok != tc.ok {
			t.Errorf("InspectedRule(%q) = %q %q %v, want %q %q %v", tc.host, act, id, ok, tc.act, tc.id, tc.ok)
		}
	}
	if got := c.IsolateCategories(); !reflect.DeepEqual(got, []string{"unknown", "newly-registered"}) {
		t.Errorf("IsolateCategories = %v", got)
	}
	if got := c.ReadOnlyCategories(); !reflect.DeepEqual(got, []string{"gambling"}) {
		t.Errorf("ReadOnlyCategories = %v", got)
	}
	// ReadOnlyRule still reports only read-only rules.
	if id, ok := c.ReadOnlyRule("a.bad.example"); ok {
		t.Errorf("ReadOnlyRule(isolated host) = %q", id)
	}
	var empty *Compiled
	if _, _, ok := empty.InspectedRule("a.example"); ok || empty.IsolateCategories() != nil {
		t.Error("nil Compiled reports isolate state")
	}
}
