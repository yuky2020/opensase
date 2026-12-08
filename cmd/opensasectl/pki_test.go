package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
)

func TestPKIInitBackboneEndpoint(t *testing.T) {
	tests := []struct {
		name             string
		backboneEndpoint string
		wantJSONKey      bool
	}{
		{
			name:             "default omits backboneEndpoint",
			backboneEndpoint: "",
			wantJSONKey:      false,
		},
		{
			name:             "explicit backboneEndpoint written",
			backboneEndpoint: "edge-1:51821",
			wantJSONKey:      true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			args := []string{"-dir", dir, "-edge-id", "edge-1"}
			if tc.backboneEndpoint != "" {
				args = append(args, "-backbone-endpoint", tc.backboneEndpoint)
			}
			if err := pkiInit(args); err != nil {
				t.Fatalf("pkiInit: %v", err)
			}
			raw, err := os.ReadFile(filepath.Join(dir, "edges.json"))
			if err != nil {
				t.Fatalf("read edges.json: %v", err)
			}
			if got := strings.Contains(string(raw), `"backboneEndpoint"`); got != tc.wantJSONKey {
				t.Fatalf("edges.json contains backboneEndpoint = %v, want %v:\n%s", got, tc.wantJSONKey, raw)
			}
			var edges []api.EdgeInfo
			if err := json.Unmarshal(raw, &edges); err != nil {
				t.Fatalf("unmarshal edges.json: %v", err)
			}
			if len(edges) != 1 || edges[0].BackboneEndpoint != tc.backboneEndpoint {
				t.Fatalf("edges = %+v, want BackboneEndpoint %q", edges, tc.backboneEndpoint)
			}
		})
	}
}
