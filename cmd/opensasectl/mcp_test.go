package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

func TestMCPCmd(t *testing.T) {
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	rec := func(dev, host string, m *api.FlowMCP) api.FlowRecord {
		at = at.Add(time.Minute)
		return api.FlowRecord{Start: at, DeviceID: dev, Flow: policy.Flow{Domain: host}, MCP: m}
	}
	recs := []api.FlowRecord{
		rec("d1", "b.example", &api.FlowMCP{Version: "2026-07-28"}),
		rec("d1", "a.example", &api.FlowMCP{Server: "code", Tool: "delete_repo", WouldBlock: true}),
		rec("d2", "a.example", &api.FlowMCP{Server: "code", Tool: "delete_repo", WouldBlock: true}),
		rec("d2", "a.example", &api.FlowMCP{Server: "code", Method: "tools/list"}),
		rec("d2", "www.example", nil),
	}
	blocked := rec("d1", "a.example", &api.FlowMCP{Server: "code", Tool: "delete_repo"})
	blocked.Decision.Action = policy.ActionBlock
	recs = append(recs, blocked)
	var edges []api.EdgeFeatures
	f := &fakeSiteDoer{handler: func(_, path string, _ any) (any, error) {
		if path == "/v1/admin/tenants/t1/edge-features" {
			return api.TenantEdgeFeatures{Edges: edges}, nil
		}
		if path != "/v1/admin/tenants/t1/flows?limit=10000" {
			t.Errorf("path %s", path)
		}
		return api.FlowBatch{Records: recs}, nil
	}}
	var out bytes.Buffer
	if err := mcpCmd(context.Background(), f, []string{"-tenant", "t1"}, &out); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n")[1:] {
		got = append(got, strings.Join(strings.Fields(l)[:7], " "))
	}
	want := []string{"a.example code - 1 0 0 1", "a.example code delete_repo 3 1 2 2", "b.example (not in policy) - 1 0"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %q, want %q", got, want)
	}

	recs = nil
	out.Reset()
	if err := mcpCmd(context.Background(), f, []string{"-tenant", "t1"}, &out); err != nil || !strings.HasPrefix(out.String(), "No MCP servers") {
		t.Errorf("no records: %q %v", out.String(), err)
	}

	edges = []api.EdgeFeatures{{EdgeID: "new", Reporting: true, Features: []string{"mcp"}}, {EdgeID: "old", Reporting: true}, {EdgeID: "off"}}
	out.Reset()
	if err := mcpCmd(context.Background(), f, []string{"-tenant", "t1"}, &out); err != nil || strings.Count(out.String(), "WARNING") != 1 || !strings.Contains(out.String(), "Edge old") {
		t.Errorf("old Edge: %q %v", out.String(), err)
	}
}
