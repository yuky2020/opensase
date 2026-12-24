package policy

import (
	"fmt"
	"strings"
)

// Rules for the tools of MCP servers (ADR-0069).

// Limits of WebPolicy.MCP. IDs are short because "mcp:<server>:<rule>" must fit a flow record.
const (
	maxMCPServers = 100
	maxMCPRules   = 200 // per server
	maxMCPNames   = 200 // per rule
	maxMCPName    = 128
	maxMCPID      = 48
)

// MCPTarget is the compiled form of one MCPServer.
type MCPTarget struct {
	ID       string
	Enforce  bool
	hosts    domainSet
	prefixes []string // lowercase, normalized
	def      Action
	tools    []compiledTool
}

type compiledTool struct {
	id     string
	exact  map[string]bool
	prefix []string
	action Action
}

func compileMCP(w *WebPolicy) ([]MCPTarget, error) {
	if len(w.MCP) > 0 && !w.Inspect {
		return nil, verr("web.mcp", "requires inspect")
	}
	if len(w.MCP) > maxMCPServers {
		return nil, verr("web.mcp", "more than %d servers", maxMCPServers)
	}
	var out []MCPTarget
	seen := map[string]bool{}
	for i, s := range w.MCP {
		field := fmt.Sprintf("web.mcp[%d]", i)
		if err := checkMCPID(field+".id", s.ID, seen); err != nil {
			return nil, err
		}
		t := MCPTarget{ID: s.ID, def: s.Default}
		switch s.Mode {
		case "", MCPLog:
		case MCPEnforce:
			t.Enforce = true
		default:
			return nil, verr(field+".mode", "must be log or enforce, got %q", s.Mode)
		}
		switch s.Default {
		case "":
			t.def = ActionBlock
		case ActionAllow, ActionBlock:
		default:
			return nil, verr(field+".default", "must be allow or block, got %q", s.Default)
		}
		if len(s.Domains) == 0 {
			return nil, verr(field+".domains", "at least one domain required")
		}
		if err := checkNotBypassed(field, s.Domains, w); err != nil {
			return nil, err
		}
		var err error
		if t.hosts, err = buildSet(s.Domains, "", field+".domains"); err != nil {
			return nil, err
		}
		if t.prefixes, err = compilePrefixes(field, s.PathPrefixes); err != nil {
			return nil, err
		}
		if len(s.Tools) > maxMCPRules {
			return nil, verr(field+".tools", "more than %d rules", maxMCPRules)
		}
		seenRule := map[string]bool{}
		for j, r := range s.Tools {
			ct, err := compileTool(fmt.Sprintf("%s.tools[%d]", field, j), r, seenRule)
			if err != nil {
				return nil, err
			}
			t.tools = append(t.tools, ct)
		}
		out = append(out, t)
	}
	return out, nil
}

func compileTool(field string, r MCPToolRule, seen map[string]bool) (compiledTool, error) {
	ct := compiledTool{id: r.ID, action: r.Action, exact: map[string]bool{}}
	if err := checkMCPID(field+".id", r.ID, seen); err != nil {
		return ct, err
	}
	if r.Action != ActionAllow && r.Action != ActionBlock {
		return ct, verr(field+".action", "must be allow or block, got %q", r.Action)
	}
	if len(r.Names) == 0 || len(r.Names) > maxMCPNames {
		return ct, verr(field+".names", "must have 1..%d names", maxMCPNames)
	}
	for k, n := range r.Names {
		pre, wild := strings.CutSuffix(n, "*")
		if n == "" || len(n) > maxMCPName || strings.Contains(pre, "*") {
			return ct, verr(fmt.Sprintf("%s.names[%d]", field, k), "must be a tool name of 1..%d bytes, with '*' only at the end", maxMCPName)
		}
		if wild {
			ct.prefix = append(ct.prefix, pre)
		} else {
			ct.exact[n] = true
		}
	}
	return ct, nil
}

// checkMCPID validates an ID and adds it to seen. No colons: the Edge builds record rule IDs of
// the form "mcp:<server>:<rule>" and "mcp:<server>::<reason>" from them.
func checkMCPID(field, id string, seen map[string]bool) error {
	if id == "" || len(id) > maxMCPID || strings.ContainsAny(id, ": \t\r\n") {
		return verr(field, "must be 1..%d characters without spaces or colons", maxMCPID)
	}
	if seen[id] {
		return verr(field, "duplicate %q", id)
	}
	seen[id] = true
	return nil
}

// MCPServer returns the MCP server entry for a request, nil if the policy lists none.
func (c *Compiled) MCPServer(host, urlPath string) *MCPTarget {
	if c == nil || c.web == nil || len(c.web.mcp) == 0 {
		return nil
	}
	p := strings.ToLower(normalizePath(urlPath, false))
	pSlash := p
	if !strings.HasSuffix(pSlash, "/") {
		pSlash += "/"
	}
	for i := range c.web.mcp {
		t := &c.web.mcp[i]
		if t.hosts.has(host) && (len(t.prefixes) == 0 || matchPrefix(t.prefixes, p, pSlash)) {
			return t
		}
	}
	return nil
}

// Decide returns the action for a tool call and the ID of the rule that decided it, "" for the
// server's default.
func (t *MCPTarget) Decide(tool string) (Action, string) {
	for i := range t.tools {
		r := &t.tools[i]
		if r.exact[tool] {
			return r.action, r.id
		}
		for _, p := range r.prefix {
			if strings.HasPrefix(tool, p) {
				return r.action, r.id
			}
		}
	}
	return t.def, ""
}
