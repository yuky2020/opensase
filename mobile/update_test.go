package mobile

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/pqsession"
)

func TestStatusClientUpdate(t *testing.T) {
	p := newPKI(t)
	_, signKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var cpURL string
	var update atomic.Pointer[api.ClientUpdate]

	edges := func() []api.EdgeInfo {
		return []api.EdgeInfo{{
			ID:          "edge-1",
			Region:      "test",
			SessionURL:  cpURL,
			WGEndpoint:  "127.0.0.1:1",
			WGPublicKey: base64.StdEncoding.EncodeToString(edgeWGPub(t)),
		}}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/enroll", func(w http.ResponseWriter, r *http.Request) {
		var req api.EnrollRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		blk, _ := pem.Decode([]byte(req.CSRPEM))
		csr, err := x509.ParseCertificateRequest(blk.Bytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		der := p.issue(t, csr.PublicKey, testDevice, false, pki.DeviceURI(testTenant, testDevice))
		_ = json.NewEncoder(w).Encode(api.EnrollResponse{
			TenantID:       testTenant,
			UserID:         "u1",
			DeviceID:       testDevice,
			CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
			CAPEM:          p.caPEM,
			Edges:          edges(),
			SnapshotKeys:   []api.SigningKey{{KeyID: testKeyID, Algorithm: policy.AlgEd25519, PublicKey: signKey.Public().(ed25519.PublicKey)}},
			ControlURL:     cpURL,
		})
	})
	mux.HandleFunc("GET /v1/snapshot", func(w http.ResponseWriter, r *http.Request) {
		snap := &policy.Snapshot{
			SchemaVersion: 1,
			Version:       1,
			TenantID:      testTenant,
			DeviceID:      testDevice,
			IssuedAt:      time.Now(),
			ExpiresAt:     time.Now().Add(time.Hour),
			Firewall:      policy.FirewallPolicy{DefaultAction: policy.ActionAllow},
			DNS:           policy.DNSPolicy{BlockResponse: "nxdomain"},
		}
		env, err := policy.Sign(snap, testKeyID, signKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("ETag", `"1"`)
		_ = json.NewEncoder(w).Encode(env)
	})
	mux.HandleFunc("GET /v1/edges", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "client cert required", http.StatusUnauthorized)
			return
		}
		if err := pqsession.CheckPostQuantum(*r.TLS); err != nil {
			http.Error(w, err.Error(), http.StatusUpgradeRequired)
			return
		}
		_ = json.NewEncoder(w).Encode(api.DeviceEdges{
			Edges:  edges(),
			Update: update.Load(),
		})
	})

	cp := startTLS(t, p, mux, true, pki.ControlPlaneURI())
	cpURL = cp.URL

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, fileBootstrapCA), []byte(p.caPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(dir, &recPlatform{})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Enroll(cp.URL, "pk-good", "pixel"); err != nil {
		t.Fatal(err)
	}

	assertNoUpdate := func(t *testing.T, eng *Engine) {
		t.Helper()
		raw := eng.Status()
		var m map[string]any
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatalf("unmarshal status %q: %v", raw, err)
		}
		if _, ok := m["update"]; ok {
			t.Fatalf("expected update key absent in Status(), got %s", raw)
		}
	}

	// Without an update in /v1/edges, the update key is omitted from Status().
	if err := e.refreshEdges(context.Background(), e.en.Load()); err != nil {
		t.Fatal(err)
	}
	assertNoUpdate(t, e)

	// When /v1/edges includes an update, Status() exposes it and persists it across restarts.
	want := &api.ClientUpdate{
		Version:    "1.2.0",
		ReleaseURL: "https://example.test/releases/v1.2.0/",
		AutoUpdate: "02:00-04:00",
	}
	update.Store(want)
	if err := e.refreshEdges(context.Background(), e.en.Load()); err != nil {
		t.Fatal(err)
	}

	checkUpdate := func(t *testing.T, eng *Engine) {
		t.Helper()
		var st statusJSON
		if err := json.Unmarshal([]byte(eng.Status()), &st); err != nil {
			t.Fatal(err)
		}
		if st.Update == nil || *st.Update != *want {
			t.Fatalf("Status().Update = %+v, want %+v", st.Update, want)
		}
	}
	checkUpdate(t, e)

	e2, err := NewEngine(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkUpdate(t, e2)

	// When a later /v1/edges omits update, Status() drops the update key again.
	update.Store(nil)
	if err := e.refreshEdges(context.Background(), e.en.Load()); err != nil {
		t.Fatal(err)
	}
	assertNoUpdate(t, e)
}
