package controlplane

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/store"
)

func TestTruncateUTF8(t *testing.T) {
	tests := []struct {
		name string
		in   string
		max  int
		want string
	}{
		{"empty", "", 10, ""},
		{"zero max", "abc", 0, ""},
		{"short ascii", "hello", 10, "hello"},
		{"exact ascii", "hello", 5, "hello"},
		{"cut ascii", "hello world", 5, "hello"},
		{"two-byte fits", "aéb", 3, "aé"},
		{"two-byte split", "aéb", 2, "a"},
		{"three-byte split", "a€b", 3, "a"},
		{"three-byte exact", "a€b", 4, "a€"},
		{"four-byte split", "x\U0001f6e1y", 4, "x"},
		{"four-byte exact", "x\U0001f6e1y", 5, "x\U0001f6e1"},
		{"leading multibyte too wide", "é", 1, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := truncateUTF8(tc.in, tc.max)
			if got != tc.want {
				t.Errorf("truncateUTF8(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
			}
			if len(got) > tc.max {
				t.Errorf("len(%q) = %d > %d", got, len(got), tc.max)
			}
			if !utf8.ValidString(got) {
				t.Errorf("result %q is not valid UTF-8", got)
			}
		})
	}
}

func TestIPSPolicyValidationAndSnapshot(t *testing.T) {
	e := newEnv(t)
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "acme", Name: "Acme"}, 201)
	e.adminDo("POST", "/v1/admin/tenants/acme/users", api.AdminUser{ID: "u1", Email: "u1@acme"}, 201)
	var pk api.ProvisioningKey
	_ = json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/provisioning-keys", api.ProvisioningKeyRequest{UserID: "u1", MaxUses: 1, ValidFor: 3600}, 201), &pk)
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", examplePolicy(), 204)

	_, devCert := e.enroll(pk.Key)
	dev := e.client(&devCert)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-1"}, 201)
	ec := e.edgeCert()
	edge := e.client(&ec)

	badModes := []string{"block", "allow", "PREVENT", "ids", "monitor"}
	for _, mode := range badModes {
		t.Run("invalid_"+mode, func(t *testing.T) {
			p := examplePolicy()
			p.IPS.Mode = mode
			body := e.adminDo("PUT", "/v1/admin/tenants/acme/policy", p, 400)
			var eb errorBody
			if err := json.Unmarshal(body, &eb); err != nil {
				t.Fatalf("decode error body: %v", err)
			}
			if eb.Field != "ips.mode" {
				t.Errorf("field = %q, want ips.mode (body: %s)", eb.Field, body)
			}
		})
	}

	validModes := []struct {
		mode     string
		wantMode string
	}{
		{"", policy.IPSDetect},
		{policy.IPSOff, policy.IPSOff},
		{policy.IPSDetect, policy.IPSDetect},
		{policy.IPSPrevent, policy.IPSPrevent},
	}
	for _, tc := range validModes {
		name := tc.mode
		if name == "" {
			name = "empty"
		}
		t.Run("valid_"+name, func(t *testing.T) {
			p := examplePolicy()
			p.IPS.Mode = tc.mode
			e.adminDo("PUT", "/v1/admin/tenants/acme/policy", p, 204)

			// Verify device snapshot carries the IPS mode.
			resp, body := e.do(dev, "GET", "/v1/snapshot", nil, nil)
			if resp.StatusCode != 200 {
				t.Fatalf("GET /v1/snapshot: %d %s", resp.StatusCode, body)
			}
			var envl policy.Envelope
			if err := json.Unmarshal(body, &envl); err != nil {
				t.Fatal(err)
			}
			snap, err := policy.Verify(&envl, e.keys)
			if err != nil {
				t.Fatal(err)
			}
			if snap.IPS.Mode != tc.mode {
				t.Errorf("snapshot IPS.Mode = %q, want %q", snap.IPS.Mode, tc.mode)
			}
			compiled, err := policy.Compile(snap)
			if err != nil {
				t.Fatal(err)
			}
			if compiled.IPSMode() != tc.wantMode {
				t.Errorf("compiled IPSMode() = %q, want %q", compiled.IPSMode(), tc.wantMode)
			}

			// Verify the Edge peer feed carries the same IPS snapshot.
			resp, body = e.do(edge, "GET", "/v1/edge/peers", nil, nil)
			if resp.StatusCode != 200 {
				t.Fatalf("GET /v1/edge/peers: %d %s", resp.StatusCode, body)
			}
			var peers api.EdgePeers
			if err := json.Unmarshal(body, &peers); err != nil {
				t.Fatal(err)
			}
			if len(peers.Devices) != 1 {
				t.Fatalf("peers = %d, want 1", len(peers.Devices))
			}
			peerSnap, err := policy.Verify(&peers.Devices[0].Snapshot, e.keys)
			if err != nil {
				t.Fatal(err)
			}
			peerCompiled, err := policy.Compile(peerSnap)
			if err != nil {
				t.Fatal(err)
			}
			if peerCompiled.IPSMode() != tc.wantMode {
				t.Errorf("edge peer IPSMode() = %q, want %q", peerCompiled.IPSMode(), tc.wantMode)
			}
		})
	}
}

func TestFlowsIPSAlertSanitizationAndExport(t *testing.T) {
	e := newEnv(t)
	e.adminDo("POST", "/v1/admin/tenants", api.AdminTenant{ID: "acme", Name: "Acme"}, 201)
	e.adminDo("POST", "/v1/admin/tenants/acme/users", api.AdminUser{ID: "u1", Email: "u1@acme"}, 201)
	var pk api.ProvisioningKey
	_ = json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/provisioning-keys", api.ProvisioningKeyRequest{UserID: "u1", MaxUses: 1, ValidFor: 3600}, 201), &pk)
	e.adminDo("PUT", "/v1/admin/tenants/acme/policy", examplePolicy(), 204)

	er, devCert := e.enroll(pk.Key)
	dev := e.client(&devCert)
	e.adminDo("POST", "/v1/admin/edges", AdminEdge{ID: "edge-1"}, 201)
	ec := e.edgeCert()
	edge := e.client(&ec)

	if resp, body := e.do(edge, "POST", "/v1/edge/sessions", EdgeSessions{DeviceIDs: []string{er.DeviceID}}, nil); resp.StatusCode != 204 {
		t.Fatalf("edge sessions: %d %s", resp.StatusCode, body)
	}

	// Set up a log export webhook before posting flows so the exported records include the IPS alert.
	var (
		mu       sync.Mutex
		exported []api.ExportEvent
	)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if line == "" {
				continue
			}
			var ev api.ExportEvent
			if json.Unmarshal([]byte(line), &ev) == nil {
				exported = append(exported, ev)
			}
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	e.s.exportRootCAs = pool
	e.s.exportGuard = func(netip.Addr) error { return nil }
	ctx := context.Background()
	if err := e.s.cfg.Store.CreateExportDestination(ctx, store.ExportDestination{
		ID:        "exp_ips",
		TenantID:  "acme",
		Name:      "SIEM",
		Kind:      api.ExportKindWebhook,
		Streams:   []string{api.ExportStreamFlows},
		Enabled:   true,
		URL:       ts.URL + "/ingest",
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)

	// 1. Device record claiming LayerIPS + Alert: Alert must be stripped.
	devBatch := api.FlowBatch{
		Records: []api.FlowRecord{{
			Start:    now,
			Flow:     policy.Flow{Protocol: "tcp", DstIP: "198.51.100.1", DstPort: 443},
			Decision: policy.Decision{Action: policy.ActionBlock, Layer: policy.LayerIPS, RuleID: "ips:1"},
			Alert:    &api.FlowAlert{SID: 1, Signature: "spoofed by device", Category: "fake", Severity: 1},
		}},
	}
	if resp, body := e.do(dev, "POST", "/v1/flows", devBatch, nil); resp.StatusCode != 202 {
		t.Fatalf("device flows: %d %s", resp.StatusCode, body)
	}

	// 2. Edge records: non-IPS layer Alert stripped; IPS layer Alert kept and truncated on UTF-8 boundaries.
	// Build a Signature whose 256th byte lands inside a 3-byte UTF-8 rune ("€", 0xe2 0x82 0xac):
	// 254 ASCII bytes + "€" (bytes 254..256 -> 257 bytes total) must truncate cleanly to 254 bytes.
	longSig := strings.Repeat("s", 254) + "€extra"
	// Build a Category whose 128th byte lands inside a 2-byte UTF-8 rune ("é", 0xc3 0xa9):
	// 127 ASCII bytes + "é" (bytes 127..128 -> 129 bytes total) must truncate cleanly to 127 bytes.
	longCat := strings.Repeat("c", 127) + "éextra"
	edgeBatch := api.FlowBatch{
		Records: []api.FlowRecord{
			{
				Start:    now.Add(time.Second),
				DeviceID: er.DeviceID,
				Flow:     policy.Flow{Protocol: "tcp", DstIP: "198.51.100.2", DstPort: 80},
				Decision: policy.Decision{Action: policy.ActionBlock, Layer: policy.LayerTenant, RuleID: "r1"},
				Alert:    &api.FlowAlert{SID: 2, Signature: "should be stripped", Category: "cat", Severity: 2},
			},
			{
				Start:    now.Add(2 * time.Second),
				DeviceID: er.DeviceID,
				Flow:     policy.Flow{Protocol: "tcp", SrcIP: "100.64.0.2", DstIP: "198.51.100.3", DstPort: 443, Domain: "bad.example"},
				Decision: policy.Decision{Action: policy.ActionBlock, Layer: policy.LayerIPS, RuleID: "ips:2024897", Log: true},
				Alert:    &api.FlowAlert{SID: 2024897, Signature: longSig, Category: longCat, Severity: 1},
			},
		},
	}
	if resp, body := e.do(edge, "POST", "/v1/flows", edgeBatch, nil); resp.StatusCode != 202 {
		t.Fatalf("edge flows: %d %s", resp.StatusCode, body)
	}

	var fb api.FlowBatch
	if err := json.Unmarshal(e.adminDo("GET", "/v1/admin/tenants/acme/flows?limit=10", nil, 200), &fb); err != nil {
		t.Fatal(err)
	}
	if len(fb.Records) != 3 {
		t.Fatalf("got %d flow records, want 3", len(fb.Records))
	}

	// Records are newest first: [0] edge IPS, [1] edge non-IPS, [2] device.
	ipsRec := fb.Records[0]
	nonIPSRec := fb.Records[1]
	devRec := fb.Records[2]

	if devRec.Alert != nil {
		t.Errorf("device flow kept alert: %+v", devRec.Alert)
	}
	if nonIPSRec.Alert != nil {
		t.Errorf("non-ips edge flow kept alert: %+v", nonIPSRec.Alert)
	}
	if ipsRec.Alert == nil {
		t.Fatal("edge IPS flow lost alert")
	}
	wantSig := strings.Repeat("s", 254)
	wantCat := strings.Repeat("c", 127)
	if ipsRec.Alert.SID != 2024897 || ipsRec.Alert.Severity != 1 {
		t.Errorf("alert metadata = %+v", ipsRec.Alert)
	}
	if ipsRec.Alert.Signature != wantSig || len(ipsRec.Alert.Signature) > 256 || !utf8.ValidString(ipsRec.Alert.Signature) {
		t.Errorf("signature len=%d valid=%v got=%q want=%q", len(ipsRec.Alert.Signature), utf8.ValidString(ipsRec.Alert.Signature), ipsRec.Alert.Signature, wantSig)
	}
	if ipsRec.Alert.Category != wantCat || len(ipsRec.Alert.Category) > 128 || !utf8.ValidString(ipsRec.Alert.Category) {
		t.Errorf("category len=%d valid=%v got=%q want=%q", len(ipsRec.Alert.Category), utf8.ValidString(ipsRec.Alert.Category), ipsRec.Alert.Category, wantCat)
	}

	// Ship log exports and confirm the Alert flows through in the exported FlowRecord JSON.
	e.shipAndWait(ctx)
	mu.Lock()
	gotExported := append([]api.ExportEvent(nil), exported...)
	mu.Unlock()
	if len(gotExported) != 3 {
		t.Fatalf("exported %d events, want 3", len(gotExported))
	}
	var expIPS api.FlowRecord
	if err := json.Unmarshal(gotExported[2].Event, &expIPS); err != nil {
		t.Fatalf("decode exported IPS flow: %v", err)
	}
	if expIPS.Alert == nil || expIPS.Alert.SID != 2024897 || expIPS.Alert.Signature != wantSig || expIPS.Alert.Category != wantCat || expIPS.Alert.Severity != 1 {
		t.Errorf("exported alert = %+v, want SID=2024897 truncated", expIPS.Alert)
	}
}
