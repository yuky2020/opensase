package controlplane

import (
	"errors"
	"net/http"
	"slices"

	"github.com/yuky2020/opensase/internal/mcp"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/store"
)

// filterEdgeFeatures keeps the features this Control Plane knows.
func filterEdgeFeatures(in []string) []string {
	if slices.Contains(in, api.EdgeFeatureMCP) {
		return []string{api.EdgeFeatureMCP}
	}
	return nil
}

// handleGetEdgeFeatures tells a tenant which of its Edges would ignore a part of its policy: an
// admin must not believe that a tool is blocked when it is not (ADR-0069).
func (s *Server) handleGetEdgeFeatures(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	if _, err := s.cfg.Store.GetTenant(r.Context(), t); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "tenant not found")
			return
		}
		s.internalErr(w, r, "get tenant", err)
		return
	}
	edges, err := s.edgesFor(r.Context(), t, false)
	if err != nil {
		s.internalErr(w, r, "edges", err)
		return
	}
	reported, err := s.cfg.Store.EdgeFeaturesSince(r.Context(), s.now().Add(-edgeReportWindow))
	if err != nil {
		s.internalErr(w, r, "edge features", err)
		return
	}
	out := api.TenantEdgeFeatures{Edges: make([]api.EdgeFeatures, 0, len(edges))}
	for _, e := range edges {
		f, reporting := reported[e.ID]
		out.Edges = append(out.Edges, api.EdgeFeatures{EdgeID: e.ID, Region: e.Region, Reporting: reporting, Features: append([]string{}, f...)})
	}
	writeJSON(w, http.StatusOK, out)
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
