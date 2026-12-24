package policy

import (
	"errors"
	"strings"
	"testing"
)

func mcpSnapshot(w WebPolicy) *Snapshot {
	return &Snapshot{SchemaVersion: CurrentSchemaVersion, TenantID: "t", DeviceID: "d", Firewall: FirewallPolicy{DefaultAction: ActionAllow}, Web: w}
}

func TestMCPValidation(t *testing.T) {
	ok := func() WebPolicy {
		return WebPolicy{Inspect: true, Bypass: []string{"bank.example"}, MCP: []MCPServer{
			{ID: "a", Domains: []string{"a.example"}, PathPrefixes: []string{"/mcp"}, Mode: MCPLog, Default: ActionAllow,
				Tools: []MCPToolRule{{ID: "r", Names: []string{"x", "y_*", "*"}, Action: ActionBlock}}},
			{ID: "b", Domains: []string{"*.b.example"}},
		}}
	}
	if _, err := Compile(mcpSnapshot(ok())); err != nil {
		t.Fatal(err)
	}
	for field, change := range map[string]func(*WebPolicy){
		"web.mcp":                      func(w *WebPolicy) { w.Inspect = false },
		"web.mcp[0].id":                func(w *WebPolicy) { w.MCP[0].ID = "a:b" },
		"web.mcp[1].id":                func(w *WebPolicy) { w.MCP[1].ID = "a" },
		"web.mcp[0].mode":              func(w *WebPolicy) { w.MCP[0].Mode = "on" },
		"web.mcp[0].default":           func(w *WebPolicy) { w.MCP[0].Default = ActionAsk },
		"web.mcp[1].domains":           func(w *WebPolicy) { w.MCP[1].Domains = nil },
		"web.mcp[0].domains[0]":        func(w *WebPolicy) { w.MCP[0].Domains = []string{"bank.example"} },
		"web.mcp[0].pathPrefixes[0]":   func(w *WebPolicy) { w.MCP[0].PathPrefixes = []string{"mcp"} },
		"web.mcp[0].tools[0].id":       func(w *WebPolicy) { w.MCP[0].Tools[0].ID = strings.Repeat("r", maxMCPID+1) },
		"web.mcp[0].tools[0].action":   func(w *WebPolicy) { w.MCP[0].Tools[0].Action = "" },
		"web.mcp[0].tools[0].names":    func(w *WebPolicy) { w.MCP[0].Tools[0].Names = nil },
		"web.mcp[0].tools[0].names[0]": func(w *WebPolicy) { w.MCP[0].Tools[0].Names = []string{"a*b"} },
	} {
		w := ok()
		change(&w)
		_, err := Compile(mcpSnapshot(w))
		var ve *ValidationError
		if !errors.As(err, &ve) || ve.Field != field {
			t.Errorf("%s: got %v", field, err)
		}
	}
}

func TestMCPDecide(t *testing.T) {
	c, err := Compile(mcpSnapshot(WebPolicy{Inspect: true, MCP: []MCPServer{
		{ID: "special", Domains: []string{"a.example"}, PathPrefixes: []string{"/Special/"}, Default: ActionAllow},
		{ID: "rest", Domains: []string{"a.example"}, Mode: MCPEnforce, Tools: []MCPToolRule{
			{ID: "ok", Names: []string{"delete_draft", "get_*"}, Action: ActionAllow},
			{ID: "no", Names: []string{"delete_*"}, Action: ActionBlock},
		}},
	}}))
	if err != nil {
		t.Fatal(err)
	}
	if c.MCPServer("b.example", "/") != nil {
		t.Error("host without an entry")
	}
	for _, p := range []string{"/special", "/x/../special/a", "//SPECIAL/a"} {
		if s := c.MCPServer("a.example", p); s == nil || s.ID != "special" || s.Enforce {
			t.Errorf("%s: %+v", p, s)
		}
	}
	s := c.MCPServer("A.example", "/mcp")
	if s == nil || s.ID != "rest" || !s.Enforce {
		t.Fatalf("server %+v", s)
	}
	for tool, want := range map[string][2]string{
		"delete_draft": {"allow", "ok"}, "delete_repo": {"block", "no"}, "get_": {"allow", "ok"},
		"GET_x": {"block", ""}, "": {"block", ""},
	} {
		if act, id := s.Decide(tool); string(act) != want[0] || id != want[1] {
			t.Errorf("Decide(%q) = %s %q, want %v", tool, act, id, want)
		}
	}
}
