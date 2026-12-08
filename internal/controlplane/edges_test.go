package controlplane

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
)

// TestDeviceEdges covers issue #71: a device gets the Edge list ordered by priority, so
// Edges added after enrolment reach it.
func TestDeviceEdges(t *testing.T) {
	e := newEnvCfg(t, func(c *Config) {
		c.Edges = []api.EdgeInfo{
			{ID: "edge-1", SessionURL: "https://edge-1:8443", WGEndpoint: "edge-1:51820", Priority: 2},
			{ID: "edge-2", SessionURL: "https://edge-2:8443", WGEndpoint: "edge-2:51820"},
			{ID: "edge-3", SessionURL: "https://edge-3:8443", WGEndpoint: "edge-3:51820", Priority: 2},
		}
	})
	key := e.setupTenant(1)
	_, cert := e.enroll(key)
	resp, body := e.do(e.client(&cert), "GET", "/v1/edges", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("edges: %d %s", resp.StatusCode, body)
	}
	var de api.DeviceEdges
	if err := json.Unmarshal(body, &de); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, ed := range de.Edges {
		ids = append(ids, ed.ID)
	}
	if len(ids) != 3 || ids[0] != "edge-2" || ids[1] != "edge-1" || ids[2] != "edge-3" {
		t.Fatalf("order %v", ids)
	}
	if resp, _ := e.do(e.client(nil), "GET", "/v1/edges", nil, nil); resp.StatusCode == 200 {
		t.Fatal("edges without a device certificate")
	}
}

func TestDeviceEdgesOmitsBackboneEndpoint(t *testing.T) {
	e := newEnvCfg(t, func(c *Config) {
		c.Edges = []api.EdgeInfo{
			{ID: "edge-1", SessionURL: "https://edge-1:8443", WGEndpoint: "edge-1:51820", BrokerAddr: "edge-1:8444", BackboneEndpoint: "edge-1:51821"},
			{ID: "edge-2", SessionURL: "https://edge-2:8443", WGEndpoint: "edge-2:51820", BrokerAddr: "edge-2:8444", BackboneEndpoint: "edge-2:51821"},
		}
	})
	key := e.setupTenant(1)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-1"}, 201)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-2"}, 201)

	er, cert := e.enroll(key)
	for _, ed := range er.Edges {
		if ed.BackboneEndpoint != "" {
			t.Fatalf("enroll response leaked backboneEndpoint %q on %s", ed.BackboneEndpoint, ed.ID)
		}
	}

	resp, body := e.do(e.client(&cert), "GET", "/v1/edges", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("edges: %d %s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), "backboneEndpoint") {
		t.Fatalf("GET /v1/edges body leaked backboneEndpoint: %s", body)
	}
	var de api.DeviceEdges
	if err := json.Unmarshal(body, &de); err != nil {
		t.Fatal(err)
	}
	if len(de.Edges) != 2 {
		t.Fatalf("got %d edges, want 2", len(de.Edges))
	}
	for _, ed := range de.Edges {
		if ed.BackboneEndpoint != "" {
			t.Fatalf("GET /v1/edges leaked backboneEndpoint %q on %s", ed.BackboneEndpoint, ed.ID)
		}
	}

	created := e.createConnector("acme", "dc1", "")
	_, ccert := e.enrollConnector(created.ProvisioningKey)
	code, _, cfg := e.connectorConfig(e.client(&ccert), nil, "")
	if code != 200 || len(cfg.Edges) != 2 {
		t.Fatalf("connector config: %d %+v", code, cfg.Edges)
	}
	for _, ed := range cfg.Edges {
		if ed.BackboneEndpoint != "" {
			t.Fatalf("connector config leaked backboneEndpoint %q on %s", ed.BackboneEndpoint, ed.ID)
		}
	}

	// Clearing for devices and connectors must not mutate the server's configured Edges.
	if e.s.cfg.Edges[0].BackboneEndpoint != "edge-1:51821" || e.s.cfg.Edges[1].BackboneEndpoint != "edge-2:51821" {
		t.Fatalf("server config mutated: %+v", e.s.cfg.Edges)
	}
}
