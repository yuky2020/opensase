package securitytest

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/yuky2020/opensase/pkg/api"
)

// TestMeshDiscovery covers the direct-link discovery API (ADR-0034, issue #61): only devices
// a mesh rule pairs within the same tenant learn of each other, candidates are validated, and
// nothing is listed while direct links are off.
func TestMeshDiscovery(t *testing.T) {
	f := stack(t)
	base := tenantPolicy(f.run, "a", f.appA)
	defer f.admin("PUT", "/tenants/"+f.tA+"/policy", base)

	setMesh := func(direct bool) error {
		p := base
		p.Mesh = api.MeshPolicy{DirectLinks: direct, Rules: []api.MeshRule{{
			ID: "sectest-direct", From: api.MeshSelector{Devices: []string{f.devA1.id}},
			To: api.MeshSelector{Devices: []string{f.devA2.id}}, Protocol: "tcp",
			Ports: nil,
		}}}
		return want(f.admin("PUT", "/tenants/"+f.tA+"/policy", p), "put mesh policy", http.StatusNoContent)
	}
	report := func(d *ident, req api.MeshCandidatesRequest) resp {
		return do(f.cp(d.cert), "POST", f.cpURL+"/v1/mesh/candidates", req, nil)
	}
	validReq := func(port uint16, addr string) api.MeshCandidatesRequest {
		k := make([]byte, 32)
		_, _ = rand.Read(k)
		return api.MeshCandidatesRequest{WGPublicKey: base64.StdEncoding.EncodeToString(k), MeshPort: port,
			Candidates: []api.MeshCandidate{{Addr: addr, Kind: api.MeshCandidateLAN}}}
	}
	peersOf := func(d *ident) ([]string, error) {
		pr, err := decode[api.MeshPeersResponse](do(f.cp(d.cert), "GET", f.cpURL+"/v1/mesh/peers", nil, nil))
		if err != nil {
			return nil, err
		}
		var ids []string
		for _, p := range pr.Peers {
			ids = append(ids, p.DeviceID)
		}
		return ids, nil
	}

	if err := setMesh(true); err != nil {
		t.Fatal(err)
	}
	for i, d := range []*ident{f.devA1, f.devA2, f.devA3, f.devB1} {
		port := uint16(51821 + 2*i)
		if r := report(d, validReq(port, fmt.Sprintf("192.168.77.%d:%d", 10+i, port))); r.code != http.StatusNoContent {
			t.Fatalf("report candidates: %s", r)
		}
	}

	check(t, "SEC-MESH-001", "a mesh rule pair sees each other in GET /v1/mesh/peers, both directions", "", func(t *testing.T) error {
		a1, err := peersOf(f.devA1)
		if err != nil {
			return err
		}
		a2, err := peersOf(f.devA2)
		if err != nil {
			return err
		}
		if !slices.Equal(a1, []string{f.devA2.id}) || !slices.Equal(a2, []string{f.devA1.id}) {
			return fmt.Errorf("control: peers of A1 %v, of A2 %v; want each other only", a1, a2)
		}
		return nil
	})

	check(t, "SEC-MESH-002", "a same-tenant device outside every mesh rule learns of no peer and is never listed", "", func(t *testing.T) error {
		a3, err := peersOf(f.devA3)
		if err != nil {
			return err
		}
		if len(a3) != 0 {
			return fmt.Errorf("device outside the rules got peers %v", a3)
		}
		for _, d := range []*ident{f.devA1, f.devA2} {
			ps, err := peersOf(d)
			if err != nil {
				return err
			}
			if slices.Contains(ps, f.devA3.id) {
				return fmt.Errorf("device outside the rules listed as a peer of %s", d.id)
			}
		}
		return nil
	})

	check(t, "SEC-MESH-003", "devices of another tenant are never listed, in either direction", "", func(t *testing.T) error {
		b1, err := peersOf(f.devB1)
		if err != nil {
			return err
		}
		if len(b1) != 0 {
			return fmt.Errorf("tenant B device got peers %v", b1)
		}
		for _, d := range []*ident{f.devA1, f.devA2, f.devA3} {
			ps, err := peersOf(d)
			if err != nil {
				return err
			}
			if slices.Contains(ps, f.devB1.id) {
				return fmt.Errorf("tenant B device listed as a peer of %s", d.id)
			}
		}
		return nil
	})

	check(t, "SEC-MESH-004", "POST /v1/mesh/candidates refuses public, loopback, tunnel, link-local, port-mismatched and oversized candidate sets", "", func(t *testing.T) error {
		bad := map[string]api.MeshCandidatesRequest{}
		r := validReq(51821, "192.168.77.10:51821")
		r.Candidates[0].Kind = api.MeshCandidatePublic
		bad["public kind from a device"] = r
		for name, addr := range map[string]string{
			"loopback": "127.0.0.1:51821", "tunnel address": "100.64.0.9:51821", "tunnel IPv6": "[fd7a:5a5e::9]:51821",
			"synthetic address": "100.96.0.9:51821", "link-local": "[fe80::1]:51821", "port mismatch": "192.168.77.10:4444",
		} {
			bad[name] = validReq(51821, addr)
		}
		big := validReq(51821, "192.168.77.10:51821")
		for i := range api.MaxMeshCandidates {
			big.Candidates = append(big.Candidates, api.MeshCandidate{Addr: fmt.Sprintf("10.9.0.%d:51821", i+1), Kind: api.MeshCandidateLAN})
		}
		bad["more than the maximum"] = big
		zero := validReq(51821, "192.168.77.10:51821")
		zero.WGPublicKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
		bad["all-zero key"] = zero
		for name, req := range bad {
			if got := report(f.devA1, req); got.code != http.StatusBadRequest {
				return fmt.Errorf("%s accepted: %s", name, got)
			}
		}
		return nil
	})

	check(t, "SEC-MESH-005", "the discovery API refuses Edge certificates and anonymous callers", "", func(t *testing.T) error {
		if err := refused(do(f.edge(f.pubEdgeCert), "GET", f.cpURL+"/v1/mesh/peers", nil, nil), "edge peers", http.StatusUnauthorized, http.StatusForbidden); err != nil {
			return err
		}
		return refused(do(f.anon(), "GET", f.cpURL+"/v1/mesh/peers", nil, nil), "anonymous peers", http.StatusUnauthorized, http.StatusForbidden)
	})

	check(t, "SEC-MESH-006", "with mesh.directLinks off no device learns of any peer", "", func(t *testing.T) error {
		if err := setMesh(false); err != nil {
			return err
		}
		for _, d := range []*ident{f.devA1, f.devA2} {
			ps, err := peersOf(d)
			if err != nil {
				return err
			}
			if len(ps) != 0 {
				return fmt.Errorf("direct links off, but %s got peers %v", d.id, ps)
			}
		}
		return nil
	})
}
