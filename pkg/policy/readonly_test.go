package policy

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func roRule(id string, domains []string, paths ...string) WebRule {
	return WebRule{ID: id, Domains: domains, PathPrefixes: paths, Action: ActionReadOnly}
}

func TestReadOnlyPolicy(t *testing.T) {
	c, err := Compile(webSnapshot(WebPolicy{Inspect: true,
		Rules: []WebRule{
			{ID: "news-login-ok", Domains: []string{"login.news.example"}, Action: ActionAllow},
			roRule("news", []string{"*.news.example"}),
			roRule("forum-post", []string{"forum.example"}, "/post"),
			{ID: "admin", Domains: []string{"forum.example"}, PathPrefixes: []string{"/admin"}, Action: ActionBlock},
			{ID: "ok-host", Domains: []string{"ok.example"}, Action: ActionAllow},
		},
		CategoryRules:       []CategoryRule{{Category: "gambling", Action: ActionReadOnly}, {Category: "filehosting", Action: ActionReadOnly}},
		FailOpenUninspected: true,
	}))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host string
		id   string
		ok   bool
	}{
		{"a.news.example", "news", true},
		{"A.News.EXAMPLE.", "news", true},
		{"forum.example", "forum-post", true}, // any path: the host needs inspection
		{"login.news.example", "news", true},  // a readonly rule matches the host, even after an allow
		{"other.org", "", false},
		{"", "", false},
	} {
		id, ok := c.ReadOnlyRule(tc.host)
		if id != tc.id || ok != tc.ok {
			t.Errorf("ReadOnlyRule(%q) = %q %v, want %q %v", tc.host, id, ok, tc.id, tc.ok)
		}
	}
	for _, tc := range []struct {
		host string
		act  Action
		id   string
		ok   bool
	}{
		{"ok.example", ActionAllow, "ok-host", true},
		{"login.news.example", ActionAllow, "news-login-ok", true},
		{"a.news.example", ActionReadOnly, "news", true},
		{"forum.example", "", "", false}, // only path rules
		{"other.org", "", "", false},
	} {
		act, id, ok := c.HostRule(tc.host)
		if act != tc.act || id != tc.id || ok != tc.ok {
			t.Errorf("HostRule(%q) = %q %q %v", tc.host, act, id, ok)
		}
	}
	for _, tc := range []struct {
		method, host, path string
		act                Action
		id                 string
	}{
		{"POST", "forum.example", "/post/new", ActionReadOnly, "forum-post"},
		{"GET", "forum.example", "/admin", ActionBlock, "admin"},
		{"GET", "forum.example", "/", ActionAllow, ""},
		{"POST", "login.news.example", "/", ActionAllow, "news-login-ok"},
	} {
		act, id := c.WebDecide(tc.host, tc.method, tc.path)
		if act != tc.act || id != tc.id {
			t.Errorf("WebDecide(%s %s%s) = %q %q", tc.method, tc.host, tc.path, act, id)
		}
	}
	if got := c.ReadOnlyCategories(); !reflect.DeepEqual(got, []string{"gambling", "filehosting"}) {
		t.Errorf("categories %v", got)
	}
	if !c.FailOpenUninspected() || !c.HasWebRules() {
		t.Error("fail open / has web rules")
	}

	empty, err := Compile(webSnapshot(WebPolicy{}))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := empty.ReadOnlyRule("a.example"); ok || empty.FailOpenUninspected() || empty.ReadOnlyCategories() != nil || empty.HasWebRules() {
		t.Error("empty policy is read-only")
	}
	if _, _, ok := empty.HostRule("a.example"); ok {
		t.Error("empty policy has a host rule")
	}
	// Category rules alone turn web rules on.
	cats, err := Compile(webSnapshot(WebPolicy{Inspect: true, CategoryRules: []CategoryRule{{Category: "gambling", Action: ActionReadOnly}}}))
	if err != nil || !cats.HasWebRules() {
		t.Fatalf("category rules only: %v", err)
	}
}

func TestReadOnlyValidation(t *testing.T) {
	cr := func(names ...string) []CategoryRule {
		out := make([]CategoryRule, len(names))
		for i, n := range names {
			out[i] = CategoryRule{Category: n, Action: ActionReadOnly}
		}
		return out
	}
	many := make([]string, 257)
	for i := range many {
		many[i] = fmt.Sprintf("c%d", i)
	}
	for name, tc := range map[string]struct {
		w     WebPolicy
		field string
	}{
		"rule no inspect":     {WebPolicy{Rules: []WebRule{roRule("r", []string{"a.example"})}}, "web.rules[0].action"},
		"category no inspect": {WebPolicy{CategoryRules: cr("gambling")}, "web.categoryRules"},
		"isolate rule":        {WebPolicy{Inspect: true, Rules: []WebRule{{ID: "r", Domains: []string{"a.example"}, Action: ActionIsolate}}}, "web.rules[0].action"},
		"ask rule":            {WebPolicy{Inspect: true, Rules: []WebRule{{ID: "r", Domains: []string{"a.example"}, Action: ActionAsk}}}, "web.rules[0].action"},
		"bypass overlap":      {WebPolicy{Inspect: true, Bypass: []string{"*.Bank.example"}, Rules: []WebRule{roRule("r", []string{"*.bank.example."})}}, "web.rules[0].domains[0]"},
		"bad category":        {WebPolicy{Inspect: true, CategoryRules: cr("Bad Cat")}, "web.categoryRules[0].category"},
		"unknown isolate":     {WebPolicy{Inspect: true, CategoryRules: []CategoryRule{{Category: "unknown", Action: ActionIsolate}}}, "web.categoryRules[0].action"},
		"duplicate category":  {WebPolicy{Inspect: true, CategoryRules: cr("gambling", "gambling")}, "web.categoryRules[1].category"},
		"category isolate":    {WebPolicy{Inspect: true, CategoryRules: []CategoryRule{{Category: "gambling", Action: ActionIsolate}}}, "web.categoryRules[0].action"},
		"category block":      {WebPolicy{Inspect: true, CategoryRules: []CategoryRule{{Category: "gambling", Action: ActionBlock}}}, "web.categoryRules[0].action"},
		"too many categories": {WebPolicy{Inspect: true, CategoryRules: cr(many...)}, "web.categoryRules"},
	} {
		_, err := Compile(webSnapshot(tc.w))
		if err == nil || !strings.Contains(err.Error(), tc.field) {
			t.Errorf("%s: err %v, want field %s", name, err, tc.field)
		}
	}
	// The risk categories are ordinary categories: read-only and blocked.
	risk := WebPolicy{Inspect: true, CategoryRules: cr("unknown", "newly-registered")}
	if _, err := Compile(webSnapshot(risk)); err != nil {
		t.Errorf("risk categories read-only: %v", err)
	}
	blocked := webSnapshot(WebPolicy{})
	blocked.Categories = []string{"unknown", "newly-registered"}
	if _, err := Compile(blocked); err != nil {
		t.Errorf("risk categories blocked: %v", err)
	}
	// Fail-open alone selects nothing and needs no inspection.
	if _, err := Compile(webSnapshot(WebPolicy{FailOpenUninspected: true})); err != nil {
		t.Errorf("fail open alone: %v", err)
	}
}

func TestReadOnlyJSON(t *testing.T) {
	in := WebPolicy{Inspect: true, Rules: []WebRule{roRule("r", []string{"a.example"})},
		CategoryRules: []CategoryRule{{Category: "gambling", Action: ActionReadOnly}}, FailOpenUninspected: true}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"action":"readonly"`, `"categoryRules":[{"category":"gambling","action":"readonly"}]`, `"failOpenUninspected":true`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("json %s lacks %s", b, want)
		}
	}
	var out WebPolicy
	if err := json.Unmarshal(b, &out); err != nil || !reflect.DeepEqual(in, out) {
		t.Fatalf("round trip %+v %v", out, err)
	}
	if b, _ := json.Marshal(WebPolicy{}); strings.Contains(string(b), "categoryRules") || strings.Contains(string(b), "failOpen") {
		t.Fatalf("empty fields serialized: %s", b)
	}
}
