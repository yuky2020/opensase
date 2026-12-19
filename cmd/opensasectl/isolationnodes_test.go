package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
)

func TestIsolationNodesCmd(t *testing.T) {
	f := &fakeSiteDoer{handler: func(method, path string, in any) (any, error) {
		switch {
		case method == http.MethodPost && path == "/v1/admin/isolation-nodes":
			req := in.(api.AdminIsolationNodeRequest)
			return api.AdminIsolationNodeCreated{Node: api.AdminIsolationNode{ID: "n-1", Name: req.Name, Edges: req.Edges}, ProvisioningKey: "osi_secret"}, nil
		case method == http.MethodGet && path == "/v1/admin/isolation-nodes":
			return []api.AdminIsolationNode{{ID: "n-1", Name: "n1", Edges: []string{"edge-1"}, Enrolled: true, Slots: 2, InUse: 1, ChromiumVersion: "140.0"}}, nil
		}
		return nil, nil
	}}
	var out, errOut bytes.Buffer
	ctx := context.Background()
	if err := runIsolationNodesCmd(ctx, f, []string{"add", "-name", "n1", "-edges", "edge-1,edge-2"}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	var body api.AdminIsolationNodeRequest
	_ = json.Unmarshal(f.calls[0].body, &body)
	if body.Name != "n1" || strings.Join(body.Edges, ",") != "edge-1,edge-2" {
		t.Fatalf("request %+v", body)
	}
	if strings.Count(out.String(), "osi_secret") != 1 || !strings.Contains(out.String(), "n-1") {
		t.Fatalf("add output %q", out.String())
	}
	out.Reset()
	if err := runIsolationNodesCmd(ctx, f, []string{"list"}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "n-1") || !strings.Contains(out.String(), "140.0") || !strings.Contains(out.String(), "1/2") {
		t.Fatalf("list output %q", out.String())
	}
	if err := runIsolationNodesCmd(ctx, f, []string{"revoke", "-id", "n-1"}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if last := f.calls[len(f.calls)-1]; last.method != http.MethodPost || last.path != "/v1/admin/isolation-nodes/n-1/revoke" {
		t.Fatalf("revoke call %+v", last)
	}
	for _, bad := range [][]string{nil, {"add", "-name", "n1"}, {"add", "-edges", "edge-1"}, {"revoke"}, {"nope"}} {
		if err := runIsolationNodesCmd(ctx, f, bad, &out, &errOut); err == nil {
			t.Errorf("%v: no error", bad)
		}
	}
}
