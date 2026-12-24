package controlplane

import (
	"fmt"

	"github.com/yuky2020/opensase/internal/mcp"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

// refuseMCPEnforce keeps MCP rules in log mode for now (ADR-0069, rollout step 1). An Edge that
// does not know web.mcp ignores it, and the Control Plane cannot tell yet which Edges do: an
// admin would believe that a tool is blocked when it is not.
func refuseMCPEnforce(servers []policy.MCPServer) error {
	for i, s := range servers {
		if s.Mode == policy.MCPEnforce {
			return &policy.ValidationError{Field: fmt.Sprintf("web.mcp[%d].mode", i), Msg: "enforce is not available yet, use log"}
		}
	}
	return nil
}

// sanitizeMCP bounds the MCP part of a record from an Edge. Names come from the network.
func sanitizeMCP(m *api.FlowMCP) *api.FlowMCP {
	return &api.FlowMCP{
		Server:     truncate(mcp.LogName(m.Server), maxRuleIDLen),
		Version:    truncate(mcp.LogName(m.Version), maxRuleIDLen),
		Method:     mcp.LogName(m.Method),
		Tool:       mcp.LogName(m.Tool),
		WouldBlock: m.WouldBlock,
	}
}
