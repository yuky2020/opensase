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
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"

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

type updateTestCloud struct {
	t       *testing.T
	pki     *testPKI
	signKey ed25519.PrivateKey
	cp      *httptest.Server
	edge    *httptest.Server
	done    chan struct{}

	mu             sync.Mutex
	snap           *policy.Snapshot
	updated        chan struct{}
	update         *api.ClientUpdate
	edgesCalls     int
	edgesHandler   func(w http.ResponseWriter, r *http.Request) bool
	updateStatuses []api.ClientUpdateStatus
	updateAttempts int
	updateHandler  func(w http.ResponseWriter, r *http.Request, st api.ClientUpdateStatus) bool
	sessions       int
}

func newUpdateTestCloud(t *testing.T) *updateTestCloud {
	t.Helper()
	_, signKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &updateTestCloud{
		t:       t,
		pki:     newPKI(t),
		signKey: signKey,
		done:    make(chan struct{}),
		updated: make(chan struct{}),
		snap: &policy.Snapshot{
			SchemaVersion: 1,
			Version:       1,
			TenantID:      testTenant,
			DeviceID:      testDevice,
			IssuedAt:      time.Now(),
			ExpiresAt:     time.Now().Add(time.Hour),
			Firewall:      policy.FirewallPolicy{DefaultAction: policy.ActionAllow},
			DNS:           policy.DNSPolicy{BlockResponse: "nxdomain"},
		},
	}

	edgeMux := http.NewServeMux()
	edgeMux.HandleFunc("POST /v1/session", c.requireCert(func(w http.ResponseWriter, r *http.Request) {
		var req api.SessionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		clientPub, _ := base64.StdEncoding.DecodeString(req.WGPublicKey)
		c.mu.Lock()
		c.sessions++
		n := c.sessions
		c.mu.Unlock()
		sid := req.SessionID
		if sid == "" {
			sid = "sess-" + strconv.Itoa(n)
		}
		if _, err := pqsession.DerivePSK(*r.TLS, clientPub, edgeWGPub(t), sid, req.Epoch); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(api.SessionResponse{
			SessionID:      sid,
			Epoch:          req.Epoch,
			TunnelIPv4:     "100.64.0.7/32",
			TunnelIPv6:     "fd7a:5a5e::7/128",
			DNSServers:     []string{"100.64.0.1"},
			EdgeWGKey:      base64.StdEncoding.EncodeToString(edgeWGPub(t)),
			WGEndpoint:     "127.0.0.1:1",
			RotateAfterSec: 600,
			MTU:            1280,
		})
	}))
	edgeMux.HandleFunc("GET /v1/session/{sid}", c.requireCert(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	c.edge = startTLS(t, c.pki, edgeMux, true, pki.EdgeURI("edge-1"))

	cpMux := http.NewServeMux()
	cpMux.HandleFunc("POST /v1/enroll", func(w http.ResponseWriter, r *http.Request) {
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
		der := c.pki.issue(t, csr.PublicKey, testDevice, false, pki.DeviceURI(testTenant, testDevice))
		_ = json.NewEncoder(w).Encode(api.EnrollResponse{
			TenantID:       testTenant,
			UserID:         "u1",
			DeviceID:       testDevice,
			CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
			CAPEM:          c.pki.caPEM,
			Edges:          c.edgeInfos(),
			SnapshotKeys:   []api.SigningKey{{KeyID: testKeyID, Algorithm: policy.AlgEd25519, PublicKey: c.signKey.Public().(ed25519.PublicKey)}},
			ControlURL:     c.cp.URL,
		})
	})
	cpMux.HandleFunc("GET /v1/snapshot", c.requireCert(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		ver, ch := c.snap.Version, c.updated
		c.mu.Unlock()
		have := strings.Trim(r.Header.Get("If-None-Match"), `"`)
		if have == strconv.FormatUint(ver, 10) {
			waitSec, _ := strconv.Atoi(r.URL.Query().Get("wait"))
			if waitSec <= 0 {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			timer := time.NewTimer(time.Duration(waitSec) * time.Second)
			defer timer.Stop()
			select {
			case <-ch:
			case <-timer.C:
				w.WriteHeader(http.StatusNotModified)
				return
			case <-r.Context().Done():
				return
			case <-c.done:
				return
			}
		}
		env, v := c.envelope()
		w.Header().Set("ETag", `"`+strconv.FormatUint(v, 10)+`"`)
		_ = json.NewEncoder(w).Encode(env)
	}))
	cpMux.HandleFunc("GET /v1/edges", c.requireCert(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		fn := c.edgesHandler
		c.mu.Unlock()
		if fn != nil && fn(w, r) {
			return
		}
		c.mu.Lock()
		c.edgesCalls++
		upd := c.update
		c.mu.Unlock()
		_ = json.NewEncoder(w).Encode(api.DeviceEdges{
			Edges:  c.edgeInfos(),
			Update: upd,
		})
	}))
	cpMux.HandleFunc("POST /v1/update-status", c.requireCert(func(w http.ResponseWriter, r *http.Request) {
		var st api.ClientUpdateStatus
		if err := json.NewDecoder(r.Body).Decode(&st); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		c.mu.Lock()
		c.updateAttempts++
		fn := c.updateHandler
		c.mu.Unlock()
		if fn != nil && fn(w, r, st) {
			return
		}
		c.mu.Lock()
		c.updateStatuses = append(c.updateStatuses, st)
		c.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	cpMux.HandleFunc("POST /v1/flows", c.requireCert(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	cpMux.HandleFunc("POST /v1/posture", c.requireCert(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	c.cp = startTLS(t, c.pki, cpMux, true, pki.ControlPlaneURI())
	// Registered after startTLS so LIFO cleanup unblocks handlers before srv.Close waits.
	t.Cleanup(func() { close(c.done) })
	return c
}

func (c *updateTestCloud) requireCert(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
		if err := pqsession.CheckPostQuantum(*r.TLS); err != nil {
			http.Error(w, err.Error(), http.StatusUpgradeRequired)
			return
		}
		h(w, r)
	}
}

func (c *updateTestCloud) edgeInfos() []api.EdgeInfo {
	return []api.EdgeInfo{{
		ID:          "edge-1",
		Region:      "test",
		SessionURL:  c.edge.URL,
		WGEndpoint:  "127.0.0.1:1",
		WGPublicKey: base64.StdEncoding.EncodeToString(edgeWGPub(c.t)),
	}}
}

func (c *updateTestCloud) envelope() (*policy.Envelope, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	env, err := policy.Sign(c.snap, testKeyID, c.signKey)
	if err != nil {
		c.t.Error(err)
	}
	return env, c.snap.Version
}

func (c *updateTestCloud) publish() uint64 {
	c.mu.Lock()
	cp := *c.snap
	cp.Version++
	cp.IssuedAt = time.Now()
	cp.ExpiresAt = cp.IssuedAt.Add(time.Hour)
	c.snap = &cp
	v := cp.Version
	close(c.updated)
	c.updated = make(chan struct{})
	c.mu.Unlock()
	return v
}

func (c *updateTestCloud) setUpdate(u *api.ClientUpdate) {
	c.mu.Lock()
	c.update = u
	c.mu.Unlock()
}

func (c *updateTestCloud) getEdgesCalls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.edgesCalls
}

func (c *updateTestCloud) getUpdateStatuses() []api.ClientUpdateStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]api.ClientUpdateStatus, len(c.updateStatuses))
	copy(out, c.updateStatuses)
	return out
}

func (c *updateTestCloud) getUpdateAttempts() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.updateAttempts
}

func (c *updateTestCloud) newEnrolledEngine(t *testing.T) (*Engine, *recPlatform) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, fileBootstrapCA), []byte(c.pki.caPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	pl := &recPlatform{}
	e, err := NewEngine(dir, pl)
	if err != nil {
		t.Fatal(err)
	}
	e.pollWait = 1
	e.flowInterval = 100 * time.Millisecond
	e.statsInterval = 100 * time.Millisecond
	if err := e.Enroll(c.cp.URL, "pk-good", "workstation"); err != nil {
		t.Fatal(err)
	}
	return e, pl
}

func countWarnLogs(pl *recPlatform, msg string) int {
	pl.mu.Lock()
	defer pl.mu.Unlock()
	n := 0
	for _, ev := range pl.events {
		raw, ok := strings.CutPrefix(ev, "log ")
		if !ok {
			continue
		}
		var rec struct {
			Level string `json:"level"`
			Msg   string `json:"msg"`
		}
		if json.Unmarshal([]byte(raw), &rec) == nil && rec.Level == "WARN" && rec.Msg == msg {
			n++
		}
	}
	return n
}

func TestReportUpdateValidation(t *testing.T) {
	e, err := NewEngine(t.TempDir(), &recPlatform{})
	if err != nil {
		t.Fatal(err)
	}

	installBy := time.Date(2026, 12, 25, 15, 10, 0, 0, time.UTC)
	tests := []struct {
		name        string
		input       string
		wantErr     bool
		errContains string
		check       func(t *testing.T, st *api.ClientUpdateStatus)
	}{
		{
			name:  "valid full status",
			input: `{"requestId":"req-1","version":"1.4.0","phase":"waiting","error":"none","canInstall":true,"installBy":"2026-12-25T15:10:00Z"}`,
			check: func(t *testing.T, st *api.ClientUpdateStatus) {
				if st.RequestID != "req-1" || st.Version != "1.4.0" || st.Phase != api.UpdatePhaseWaiting || st.Error != "none" || !st.CanInstall {
					t.Fatalf("unexpected status: %+v", st)
				}
				if !st.InstallBy.Equal(installBy) {
					t.Fatalf("InstallBy = %v, want %v", st.InstallBy, installBy)
				}
			},
		},
		{
			name:  "valid minimal status",
			input: `{"phase":"idle"}`,
			check: func(t *testing.T, st *api.ClientUpdateStatus) {
				if st.Phase != api.UpdatePhaseIdle || st.CanInstall {
					t.Fatalf("unexpected status: %+v", st)
				}
			},
		},
		{
			name:        "empty string",
			input:       "",
			wantErr:     true,
			errContains: "invalid JSON",
		},
		{
			name:        "malformed JSON",
			input:       `{"phase":"idle"`,
			wantErr:     true,
			errContains: "invalid JSON",
		},
		{
			name:        "non-object JSON",
			input:       `["idle"]`,
			wantErr:     true,
			errContains: "invalid JSON",
		},
		{
			name:        "wrong phase type",
			input:       `{"phase":123}`,
			wantErr:     true,
			errContains: "invalid JSON",
		},
		{
			name:        "missing phase",
			input:       `{"version":"1.4.0"}`,
			wantErr:     true,
			errContains: "phase is required",
		},
		{
			name:        "empty phase",
			input:       `{"phase":""}`,
			wantErr:     true,
			errContains: "phase is required",
		},
		{
			name:        "whitespace phase",
			input:       `{"phase":"   "}`,
			wantErr:     true,
			errContains: "phase is required",
		},
		{
			name:        "null JSON",
			input:       `null`,
			wantErr:     true,
			errContains: "phase is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := e.ReportUpdate(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if tt.errContains != "" && !strings.Contains(err.Error(), tt.errContains) {
					t.Fatalf("err = %q, want substring %q", err.Error(), tt.errContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			st, seq := e.getUpdateStatus()
			if st == nil || seq == 0 {
				t.Fatalf("expected stored status, got st=%v seq=%d", st, seq)
			}
			if tt.check != nil {
				tt.check(t, st)
			}
		})
	}
}

func TestUpdateStatusLoop_AtStartAndOnChange(t *testing.T) {
	t.Run("sent at start and on change", func(t *testing.T) {
		c := newUpdateTestCloud(t)
		e, _ := c.newEnrolledEngine(t)

		// Stored before Start: sent when the tunnel starts.
		if err := e.ReportUpdate(`{"phase":"idle","canInstall":true}`); err != nil {
			t.Fatal(err)
		}

		ct := tuntest.NewChannelTUN()
		if err := e.StartDevice(ct.TUN(), "wifi"); err != nil {
			t.Fatal(err)
		}
		defer e.Stop()

		waitUntil(t, "initial update status", func() bool {
			return len(c.getUpdateStatuses()) >= 1
		})
		got := c.getUpdateStatuses()
		if got[0].Phase != api.UpdatePhaseIdle || !got[0].CanInstall {
			t.Fatalf("first status = %+v", got[0])
		}

		// A new status while running is sent right away.
		if err := e.ReportUpdate(`{"requestId":"req-1","version":"1.4.0","phase":"downloading","canInstall":true}`); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, "changed update status", func() bool {
			return len(c.getUpdateStatuses()) >= 2
		})
		got = c.getUpdateStatuses()
		if got[1].RequestID != "req-1" || got[1].Version != "1.4.0" || got[1].Phase != api.UpdatePhaseDownloading {
			t.Fatalf("second status = %+v", got[1])
		}
	})

	t.Run("nothing stored waits for notification", func(t *testing.T) {
		c := newUpdateTestCloud(t)
		e, _ := c.newEnrolledEngine(t)

		ct := tuntest.NewChannelTUN()
		if err := e.StartDevice(ct.TUN(), "wifi"); err != nil {
			t.Fatal(err)
		}
		defer e.Stop()

		time.Sleep(40 * time.Millisecond)
		if n := c.getUpdateAttempts(); n != 0 {
			t.Fatalf("expected 0 update status calls when nothing is stored, got %d", n)
		}

		if err := e.ReportUpdate(`{"requestId":"req-2","version":"1.4.0","phase":"waiting"}`); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, "update status after first report", func() bool {
			return len(c.getUpdateStatuses()) >= 1
		})
		got := c.getUpdateStatuses()
		if got[0].RequestID != "req-2" || got[0].Phase != api.UpdatePhaseWaiting {
			t.Fatalf("got status = %+v", got[0])
		}
	})
}

func TestUpdateStatusLoop_NewestWins(t *testing.T) {
	c := newUpdateTestCloud(t)
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	var firstOnce sync.Once
	c.mu.Lock()
	c.updateHandler = func(w http.ResponseWriter, r *http.Request, st api.ClientUpdateStatus) bool {
		if st.Phase == api.UpdatePhaseDownloading {
			firstOnce.Do(func() { close(firstStarted) })
			select {
			case <-releaseFirst:
			case <-r.Context().Done():
				return true
			case <-c.done:
				return true
			}
		}
		return false
	}
	c.mu.Unlock()

	e, _ := c.newEnrolledEngine(t)
	if err := e.ReportUpdate(`{"requestId":"req-1","version":"1.4.0","phase":"downloading"}`); err != nil {
		t.Fatal(err)
	}

	ct := tuntest.NewChannelTUN()
	if err := e.StartDevice(ct.TUN(), "wifi"); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()

	// Wait until the first request is in flight.
	select {
	case <-firstStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for first update status request")
	}

	// Report several newer phases while the first request is still in flight.
	for _, phase := range []string{api.UpdatePhaseVerifying, api.UpdatePhaseInstalling, api.UpdatePhaseDone} {
		if err := e.ReportUpdate(`{"requestId":"req-1","version":"1.4.0","phase":"` + phase + `"}`); err != nil {
			t.Fatal(err)
		}
	}
	close(releaseFirst)

	waitUntil(t, "newest status sent after in-flight request", func() bool {
		return len(c.getUpdateStatuses()) >= 2
	})
	time.Sleep(50 * time.Millisecond)

	got := c.getUpdateStatuses()
	if len(got) != 2 {
		t.Fatalf("expected 2 reports (initial + newest), got %d: %+v", len(got), got)
	}
	if got[0].Phase != api.UpdatePhaseDownloading || got[1].Phase != api.UpdatePhaseDone {
		t.Fatalf("phases = [%s, %s], want [downloading, done]", got[0].Phase, got[1].Phase)
	}
}

func TestUpdateStatusLoop_RetryAfter500(t *testing.T) {
	c := newUpdateTestCloud(t)
	var mu sync.Mutex
	failLeft := 3
	c.mu.Lock()
	c.updateHandler = func(w http.ResponseWriter, r *http.Request, st api.ClientUpdateStatus) bool {
		mu.Lock()
		defer mu.Unlock()
		if failLeft > 0 {
			failLeft--
			http.Error(w, "temporary failure", http.StatusInternalServerError)
			return true
		}
		return false
	}
	c.mu.Unlock()

	e, pl := c.newEnrolledEngine(t)
	e.updateRetryMin = 10 * time.Millisecond
	e.updateRetryMax = 20 * time.Millisecond

	if err := e.ReportUpdate(`{"requestId":"req-1","version":"1.4.0","phase":"downloading"}`); err != nil {
		t.Fatal(err)
	}

	ct := tuntest.NewChannelTUN()
	if err := e.StartDevice(ct.TUN(), "wifi"); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()

	waitUntil(t, "status accepted after retries", func() bool {
		return len(c.getUpdateStatuses()) >= 1
	})
	if attempts := c.getUpdateAttempts(); attempts != 4 {
		t.Fatalf("attempts = %d, want 4", attempts)
	}
	if warns := countWarnLogs(pl, "update status report failed"); warns != 1 {
		t.Fatalf("warn logs = %d, want 1 (once per outage)", warns)
	}

	// A later outage logs Warn once again.
	mu.Lock()
	failLeft = 2
	mu.Unlock()
	if err := e.ReportUpdate(`{"requestId":"req-1","version":"1.4.0","phase":"done"}`); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "second status accepted after retries", func() bool {
		return len(c.getUpdateStatuses()) >= 2
	})
	if attempts := c.getUpdateAttempts(); attempts != 7 {
		t.Fatalf("attempts = %d, want 7", attempts)
	}
	if warns := countWarnLogs(pl, "update status report failed"); warns != 2 {
		t.Fatalf("warn logs = %d, want 2 (once per outage)", warns)
	}
}

// A status refused with 400 is not sent again, and a newer status does not wait for the retry delay.
func TestUpdateStatusLoop_RefusedAndNewerDuringRetry(t *testing.T) {
	for _, code := range []int{http.StatusBadRequest, http.StatusInternalServerError} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			c := newUpdateTestCloud(t)
			c.mu.Lock()
			c.updateHandler = func(w http.ResponseWriter, _ *http.Request, st api.ClientUpdateStatus) bool {
				if st.Phase != api.UpdatePhaseDone {
					http.Error(w, "refused", code)
					return true
				}
				return false
			}
			c.mu.Unlock()

			e, _ := c.newEnrolledEngine(t)
			if code == http.StatusBadRequest {
				e.updateRetryMin, e.updateRetryMax = 5*time.Millisecond, 5*time.Millisecond
			} else {
				e.updateRetryMin, e.updateRetryMax = time.Hour, time.Hour
			}
			if err := e.ReportUpdate(`{"phase":"installing"}`); err != nil {
				t.Fatal(err)
			}
			ct := tuntest.NewChannelTUN()
			if err := e.StartDevice(ct.TUN(), "wifi"); err != nil {
				t.Fatal(err)
			}
			defer e.Stop()
			waitUntil(t, "first attempt", func() bool { return c.getUpdateAttempts() >= 1 })
			time.Sleep(50 * time.Millisecond)
			if n := c.getUpdateAttempts(); n != 1 {
				t.Fatalf("attempts = %d, want 1", n)
			}
			if err := e.ReportUpdate(`{"phase":"done"}`); err != nil {
				t.Fatal(err)
			}
			waitUntil(t, "newer status accepted", func() bool { return len(c.getUpdateStatuses()) == 1 })
		})
	}
}

func TestUpdateStatusLoop_StopOn404And405(t *testing.T) {
	for _, code := range []int{http.StatusNotFound, http.StatusMethodNotAllowed} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			c := newUpdateTestCloud(t)
			var statusCode atomic.Int32
			statusCode.Store(int32(code))
			c.mu.Lock()
			c.updateHandler = func(w http.ResponseWriter, r *http.Request, st api.ClientUpdateStatus) bool {
				if sc := int(statusCode.Load()); sc != 0 {
					http.Error(w, "unsupported", sc)
					return true
				}
				return false
			}
			c.mu.Unlock()

			e, pl := c.newEnrolledEngine(t)
			e.updateRetryMin = 10 * time.Millisecond
			e.updateRetryMax = 20 * time.Millisecond

			if err := e.ReportUpdate(`{"phase":"idle","canInstall":true}`); err != nil {
				t.Fatal(err)
			}

			ct1 := tuntest.NewChannelTUN()
			if err := e.StartDevice(ct1.TUN(), "wifi"); err != nil {
				t.Fatal(err)
			}

			waitUntil(t, "initial 404/405 attempt", func() bool {
				return c.getUpdateAttempts() >= 1
			})

			// Further updates during this run must not be sent after stopping on 404/405.
			if err := e.ReportUpdate(`{"requestId":"req-1","version":"1.4.0","phase":"waiting"}`); err != nil {
				t.Fatal(err)
			}
			time.Sleep(50 * time.Millisecond)
			if attempts := c.getUpdateAttempts(); attempts != 1 {
				t.Fatalf("attempts = %d, want 1 (loop should have stopped)", attempts)
			}
			if warns := countWarnLogs(pl, "update status report failed"); warns != 0 {
				t.Fatalf("warn logs = %d, want 0 for %d", warns, code)
			}

			// Stopping and starting again resumes reporting on an upgraded Control Plane.
			e.Stop()
			statusCode.Store(0)

			ct2 := tuntest.NewChannelTUN()
			if err := e.StartDevice(ct2.TUN(), "wifi"); err != nil {
				t.Fatal(err)
			}
			defer e.Stop()

			waitUntil(t, "status sent on next start", func() bool {
				return len(c.getUpdateStatuses()) >= 1
			})
			got := c.getUpdateStatuses()
			if got[0].Phase != api.UpdatePhaseWaiting || got[0].Version != "1.4.0" {
				t.Fatalf("got status = %+v, want waiting 1.4.0", got[0])
			}
		})
	}
}

func TestEdgeRefreshDelay(t *testing.T) {
	base := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	const (
		refresh = time.Hour
		minGap  = time.Minute
	)

	tests := []struct {
		name            string
		now             time.Time
		lastRefresh     time.Time
		delay           time.Duration
		snapshotPending bool
		want            time.Duration
	}{
		{
			name:        "zero lastRefresh refreshes now",
			now:         base,
			lastRefresh: time.Time{},
			want:        0,
		},
		{
			name:            "no snapshot waits full periodic interval",
			now:             base,
			lastRefresh:     base,
			snapshotPending: false,
			want:            time.Hour,
		},
		{
			name:            "no snapshot waits remaining periodic interval",
			now:             base.Add(20 * time.Minute),
			lastRefresh:     base,
			snapshotPending: false,
			want:            40 * time.Minute,
		},
		{
			name:            "no snapshot overdue refreshes now",
			now:             base.Add(65 * time.Minute),
			lastRefresh:     base,
			snapshotPending: false,
			want:            0,
		},
		{
			name:            "snapshot after minGap uses random delay",
			now:             base.Add(10 * time.Minute),
			lastRefresh:     base,
			delay:           17 * time.Second,
			snapshotPending: true,
			want:            17 * time.Second,
		},
		{
			name:            "snapshot after minGap with zero delay refreshes now",
			now:             base.Add(10 * time.Minute),
			lastRefresh:     base,
			delay:           0,
			snapshotPending: true,
			want:            0,
		},
		{
			name:            "snapshot before minGap waits until minGap",
			now:             base.Add(10 * time.Second),
			lastRefresh:     base,
			delay:           17 * time.Second,
			snapshotPending: true,
			want:            50 * time.Second,
		},
		{
			name:            "snapshot before minGap uses larger random delay",
			now:             base.Add(50 * time.Second),
			lastRefresh:     base,
			delay:           25 * time.Second,
			snapshotPending: true,
			want:            25 * time.Second,
		},
		{
			name:            "snapshot near hourly deadline does not delay periodic refresh",
			now:             base.Add(59*time.Minute + 50*time.Second),
			lastRefresh:     base,
			delay:           25 * time.Second,
			snapshotPending: true,
			want:            10 * time.Second,
		},
		{
			name:            "clock moved back with snapshot waits minGap",
			now:             base.Add(-5 * time.Minute),
			lastRefresh:     base,
			delay:           10 * time.Second,
			snapshotPending: true,
			want:            time.Minute,
		},
		{
			name:            "clock moved back without snapshot waits periodic interval",
			now:             base.Add(-5 * time.Minute),
			lastRefresh:     base,
			snapshotPending: false,
			want:            time.Hour,
		},
		{
			name:            "negative delay clamped to zero",
			now:             base.Add(5 * time.Minute),
			lastRefresh:     base,
			delay:           -10 * time.Second,
			snapshotPending: true,
			want:            0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := edgeRefreshDelay(tt.now, tt.lastRefresh, refresh, minGap, tt.delay, tt.snapshotPending)
			if got != tt.want {
				t.Fatalf("edgeRefreshDelay() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestEdgesLoop_SnapshotRefresh(t *testing.T) {
	t.Run("refresh after a new snapshot", func(t *testing.T) {
		c := newUpdateTestCloud(t)
		e, _ := c.newEnrolledEngine(t)
		e.edgesRefresh = time.Hour
		e.edgesMinGap = 20 * time.Millisecond
		e.edgesJitter = 10 * time.Millisecond

		ct := tuntest.NewChannelTUN()
		if err := e.StartDevice(ct.TUN(), "wifi"); err != nil {
			t.Fatal(err)
		}
		defer e.Stop()

		waitUntil(t, "initial edges refresh", func() bool {
			return c.getEdgesCalls() == 1
		})

		c.setUpdate(&api.ClientUpdate{
			Version:    "1.4.0",
			ReleaseURL: "https://example.test/releases/v1.4.0/",
			Request:    &api.ClientUpdateRequest{ID: "req-1", PostponeHours: 24},
		})
		c.publish()

		waitUntil(t, "edges refresh after new snapshot", func() bool {
			return c.getEdgesCalls() >= 2
		})
		var st statusJSON
		if err := json.Unmarshal([]byte(e.Status()), &st); err != nil {
			t.Fatal(err)
		}
		if st.Update == nil || st.Update.Request == nil || st.Update.Request.ID != "req-1" {
			t.Fatalf("Status().Update = %+v, want request req-1", st.Update)
		}
	})

	t.Run("no refresh for an unchanged snapshot", func(t *testing.T) {
		c := newUpdateTestCloud(t)
		e, _ := c.newEnrolledEngine(t)
		e.edgesRefresh = time.Hour
		e.edgesMinGap = 20 * time.Millisecond
		e.edgesJitter = 10 * time.Millisecond

		ct := tuntest.NewChannelTUN()
		if err := e.StartDevice(ct.TUN(), "wifi"); err != nil {
			t.Fatal(err)
		}
		defer e.Stop()

		waitUntil(t, "initial edges refresh", func() bool {
			return c.getEdgesCalls() == 1
		})

		// Re-installing the same snapshot version and receiving 304 must not trigger a refresh.
		env, _ := c.envelope()
		changed, err := e.installEnvelope(e.en.Load(), env, false)
		if err != nil {
			t.Fatal(err)
		}
		if changed {
			t.Fatal("expected unchanged snapshot to return changed=false")
		}
		if err := e.pollSnapshot(context.Background(), e.en.Load(), 0); err != nil {
			t.Fatal(err)
		}

		time.Sleep(100 * time.Millisecond)
		if calls := c.getEdgesCalls(); calls != 1 {
			t.Fatalf("edgesCalls = %d, want 1 (no refresh for unchanged snapshot)", calls)
		}
	})

	t.Run("several snapshots in a row give one refresh", func(t *testing.T) {
		c := newUpdateTestCloud(t)
		e, _ := c.newEnrolledEngine(t)
		e.edgesRefresh = time.Hour
		e.edgesMinGap = 300 * time.Millisecond
		e.edgesJitter = 20 * time.Millisecond

		ct := tuntest.NewChannelTUN()
		if err := e.StartDevice(ct.TUN(), "wifi"); err != nil {
			t.Fatal(err)
		}
		defer e.Stop()

		waitUntil(t, "initial edges refresh", func() bool {
			return c.getEdgesCalls() == 1
		})

		// Install three newer snapshot versions in a row before the minGap window elapses.
		for range 3 {
			v := c.publish()
			waitUntil(t, "snapshot version installed", func() bool {
				return e.currentVersion() == v
			})
		}

		waitUntil(t, "single edges refresh after snapshot burst", func() bool {
			return c.getEdgesCalls() >= 2
		})
		time.Sleep(400 * time.Millisecond)
		if calls := c.getEdgesCalls(); calls != 2 {
			t.Fatalf("edgesCalls = %d, want 2 (one refresh for the burst)", calls)
		}
	})
}

func TestUpdateAndEdgesLoops_StopQuicklyDuringEveryWait(t *testing.T) {
	assertQuickStop := func(t *testing.T, e *Engine) {
		t.Helper()
		start := time.Now()
		e.Stop()
		if d := time.Since(start); d > time.Second {
			t.Fatalf("Stop took %v, want < 1s", d)
		}
	}

	t.Run("update loop waiting with nothing stored", func(t *testing.T) {
		c := newUpdateTestCloud(t)
		e, _ := c.newEnrolledEngine(t)
		ct := tuntest.NewChannelTUN()
		if err := e.StartDevice(ct.TUN(), "wifi"); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, "initial edges refresh", func() bool { return c.getEdgesCalls() >= 1 })
		assertQuickStop(t, e)
	})

	t.Run("update loop waiting in retry backoff", func(t *testing.T) {
		c := newUpdateTestCloud(t)
		c.mu.Lock()
		c.updateHandler = func(w http.ResponseWriter, r *http.Request, st api.ClientUpdateStatus) bool {
			http.Error(w, "down", http.StatusInternalServerError)
			return true
		}
		c.mu.Unlock()

		e, pl := c.newEnrolledEngine(t)
		e.updateRetryMin = 10 * time.Minute
		e.updateRetryMax = 15 * time.Minute
		if err := e.ReportUpdate(`{"phase":"idle"}`); err != nil {
			t.Fatal(err)
		}

		ct := tuntest.NewChannelTUN()
		if err := e.StartDevice(ct.TUN(), "wifi"); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, "update loop enters retry backoff", func() bool {
			return countWarnLogs(pl, "update status report failed") >= 1
		})
		assertQuickStop(t, e)
	})

	t.Run("update loop in-flight request", func(t *testing.T) {
		c := newUpdateTestCloud(t)
		started := make(chan struct{})
		var once sync.Once
		c.mu.Lock()
		c.updateHandler = func(w http.ResponseWriter, r *http.Request, st api.ClientUpdateStatus) bool {
			once.Do(func() { close(started) })
			select {
			case <-r.Context().Done():
			case <-c.done:
			}
			return true
		}
		c.mu.Unlock()

		e, _ := c.newEnrolledEngine(t)
		if err := e.ReportUpdate(`{"phase":"idle"}`); err != nil {
			t.Fatal(err)
		}

		ct := tuntest.NewChannelTUN()
		if err := e.StartDevice(ct.TUN(), "wifi"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("timeout waiting for update status request")
		}
		assertQuickStop(t, e)
	})

	t.Run("edges loop waiting for periodic refresh", func(t *testing.T) {
		c := newUpdateTestCloud(t)
		e, _ := c.newEnrolledEngine(t)
		e.edgesRefresh = time.Hour

		ct := tuntest.NewChannelTUN()
		if err := e.StartDevice(ct.TUN(), "wifi"); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, "initial edges refresh", func() bool { return c.getEdgesCalls() >= 1 })
		assertQuickStop(t, e)
	})

	t.Run("edges loop waiting for snapshot refresh", func(t *testing.T) {
		c := newUpdateTestCloud(t)
		e, _ := c.newEnrolledEngine(t)
		e.edgesRefresh = time.Hour
		e.edgesMinGap = 10 * time.Minute
		e.edgesJitter = 5 * time.Minute

		ct := tuntest.NewChannelTUN()
		if err := e.StartDevice(ct.TUN(), "wifi"); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, "initial edges refresh", func() bool { return c.getEdgesCalls() >= 1 })
		v := c.publish()
		waitUntil(t, "snapshot installed", func() bool { return e.currentVersion() == v })
		time.Sleep(20 * time.Millisecond)
		assertQuickStop(t, e)
	})

	t.Run("edges loop in-flight request", func(t *testing.T) {
		c := newUpdateTestCloud(t)
		started := make(chan struct{})
		var once sync.Once
		c.mu.Lock()
		c.edgesHandler = func(w http.ResponseWriter, r *http.Request) bool {
			once.Do(func() { close(started) })
			select {
			case <-r.Context().Done():
			case <-c.done:
			}
			return true
		}
		c.mu.Unlock()

		e, _ := c.newEnrolledEngine(t)
		ct := tuntest.NewChannelTUN()
		if err := e.StartDevice(ct.TUN(), "wifi"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("timeout waiting for edges request")
		}
		assertQuickStop(t, e)
	})
}
