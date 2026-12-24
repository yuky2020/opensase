package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

// enrollDevice creates device id with cert serial "1".
func enrollDevice(t *testing.T, s *Store, id string) {
	t.Helper()
	ctx := context.Background()
	h := sha256.Sum256([]byte("key-" + id))
	if err := s.CreateProvisioningKey(ctx, ProvisioningKey{Hash: h[:], TenantID: "acme", UserID: "u1", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enroll(ctx, h[:], time.Now(), func(Enrollment) (Device, error) {
		return Device{ID: id, Name: "phone", Platform: "android", CertSerial: "1"}, nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRenewDeviceCert(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	seed(t, s)
	enrollDevice(t, s, "d1")
	enrollDevice(t, s, "d2")
	if err := s.RevokeDevice(ctx, "acme", "d2"); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name          string
		dev, old, new string
		want          error
	}{
		{"renew", "d1", "1", "2", nil},
		{"retry with the previous cert (lost response)", "d1", "1", "3", nil},
		{"stale serial", "d1", "2", "4", ErrConflict},
		{"renew with the delivered cert", "d1", "3", "5", nil},
		{"superseded twice", "d1", "1", "6", ErrConflict},
		{"revoked", "d2", "1", "2", ErrRevoked},
		{"unknown", "nope", "1", "2", ErrNotFound},
	}
	for _, tc := range tests {
		if err := s.RenewDeviceCert(ctx, tc.dev, tc.old, tc.new, nil); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v want %v", tc.name, err, tc.want)
		}
	}
	if d, _ := s.GetDevice(ctx, "d1"); d.CertSerial != "5" || d.PrevCertSerial != "3" {
		t.Fatalf("serial %q prev %q", d.CertSerial, d.PrevCertSerial)
	}
}

func TestEdgesAndSessions(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	seed(t, s)
	enrollDevice(t, s, "d1")
	enrollDevice(t, s, "d2")
	if err := s.CreateEdge(ctx, "edge-1", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateEdge(ctx, "edge-1", ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("dup edge: %v", err)
	}
	if err := s.CreateEdge(ctx, "edge-2", ""); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := s.ReportEdgeSessions(ctx, "edge-1", []string{"d1", "ghost"}, now, time.Minute); err != nil {
		t.Fatal(err)
	}
	has := func(edge, dev string) bool {
		ok, err := s.EdgeHasSession(ctx, edge, dev, now.Add(-time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !has("edge-1", "d1") || has("edge-1", "d2") || has("edge-2", "d1") || has("edge-1", "ghost") {
		t.Fatal("session scoping")
	}
	// A later report without d1 keeps it only within the keep window.
	if err := s.ReportEdgeSessions(ctx, "edge-1", []string{"d2"}, now.Add(2*time.Minute), time.Minute); err != nil {
		t.Fatal(err)
	}
	if has("edge-1", "d1") {
		t.Fatal("stale session kept")
	}
	if err := s.RevokeEdge(ctx, "edge-1"); err != nil {
		t.Fatal(err)
	}
	if e, err := s.GetEdge(ctx, "edge-1"); err != nil || !e.Revoked {
		t.Fatalf("revoked edge %+v %v", e, err)
	}
	if ok, _ := s.EdgeHasSession(ctx, "edge-1", "d2", time.Time{}); ok {
		t.Fatal("revoked edge kept sessions")
	}
	if err := s.RevokeEdge(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoke unknown: %v", err)
	}
	if es, _ := s.ListEdges(ctx); len(es) != 2 || es[0].ID != "edge-1" {
		t.Fatalf("edges %+v", es)
	}
}

func TestDeleteFlowsBefore(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	seed(t, s)
	now := time.Now()
	recs := []api.FlowRecord{{Start: now.Add(-8 * 24 * time.Hour), DeviceID: "d1"}, {Start: now, DeviceID: "d1"}}
	if err := s.InsertFlows(ctx, "acme", recs); err != nil {
		t.Fatal(err)
	}
	n, err := s.DeleteFlowsBefore(ctx, now.Add(-7*24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("deleted %d %v", n, err)
	}
	if got, _ := s.ListFlows(ctx, "acme", 10); len(got) != 1 {
		t.Fatalf("left %d", len(got))
	}
}

func TestEdgeEndpoints(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	seed(t, s)
	enrollDevice(t, s, "d1")
	enrollDevice(t, s, "d2")
	enrollDevice(t, s, "d3")
	if err := s.CreateEdge(ctx, "edge-1", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateEdge(ctx, "edge-2", ""); err != nil {
		t.Fatal(err)
	}

	base := time.Now().UTC().Truncate(time.Second)
	keep := 10 * time.Minute
	if err := s.ReportEdgeSessions(ctx, "edge-1", []string{"d1", "d2"}, base, keep); err != nil {
		t.Fatal(err)
	}
	if err := s.ReportEdgeSessions(ctx, "edge-2", []string{"d1", "d3"}, base.Add(time.Minute), keep); err != nil {
		t.Fatal(err)
	}

	// Empty map is a no-op.
	if err := s.ReportEdgeEndpoints(ctx, "edge-1", nil); err != nil {
		t.Fatalf("ReportEdgeEndpoints(nil): %v", err)
	}

	// edge-1 updates d1 (its own row), and tries d3 (only on edge-2) and ghost (unknown).
	if err := s.ReportEdgeEndpoints(ctx, "edge-1", map[string]string{
		"d1":    "198.51.100.1:51820",
		"d3":    "198.51.100.3:51820",
		"ghost": "198.51.100.9:51820",
	}); err != nil {
		t.Fatalf("ReportEdgeEndpoints(edge-1): %v", err)
	}
	// edge-2 reports a fresher endpoint for d1.
	if err := s.ReportEdgeEndpoints(ctx, "edge-2", map[string]string{
		"d1": "203.0.113.1:51820",
	}); err != nil {
		t.Fatalf("ReportEdgeEndpoints(edge-2): %v", err)
	}

	// Reporting an endpoint for d3 on edge-1 must not create a session row on edge-1.
	if ok, err := s.EdgeHasSession(ctx, "edge-1", "d3", time.Time{}); err != nil || ok {
		t.Fatalf("edge-1 should not have a session for d3: ok=%v err=%v", ok, err)
	}

	tests := []struct {
		name     string
		deviceID string
		since    time.Time
		want     string
	}{
		{"freshest endpoint wins", "d1", base, "203.0.113.1:51820"},
		{"at exact since boundary", "d1", base.Add(time.Minute), "203.0.113.1:51820"},
		{"older than since returns empty", "d1", base.Add(2 * time.Minute), ""},
		{"empty endpoint returns empty", "d2", base, ""},
		{"other edge row not updated", "d3", base, ""},
		{"unknown device returns empty", "ghost", base, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.DeviceEndpoint(ctx, tc.deviceID, tc.since)
			if err != nil {
				t.Fatalf("DeviceEndpoint: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}

	batchTests := []struct {
		name  string
		ids   []string
		since time.Time
		want  map[string]string
	}{
		{"nil ids", nil, base, map[string]string{}},
		{"freshest per device, devices without endpoint absent", []string{"d1", "d2", "d3", "ghost"}, base,
			map[string]string{"d1": "203.0.113.1:51820"}},
		{"older than since returns none", []string{"d1", "d2"}, base.Add(2 * time.Minute), map[string]string{}},
		{"duplicate ids", []string{"d1", "d1"}, base, map[string]string{"d1": "203.0.113.1:51820"}},
	}
	for _, tc := range batchTests {
		t.Run("batched "+tc.name, func(t *testing.T) {
			got, err := s.DeviceEndpoints(ctx, tc.ids, tc.since)
			if err != nil {
				t.Fatalf("DeviceEndpoints: %v", err)
			}
			if !maps.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			// Agrees with DeviceEndpoint for every requested device.
			for _, id := range tc.ids {
				one, err := s.DeviceEndpoint(ctx, id, tc.since)
				if err != nil {
					t.Fatal(err)
				}
				if got[id] != one {
					t.Fatalf("%s: batched %q, single %q", id, got[id], one)
				}
			}
		})
	}

	// Clearing the fresher edge's endpoint falls back to the older non-empty endpoint when within since.
	if err := s.ReportEdgeEndpoints(ctx, "edge-2", map[string]string{"d1": ""}); err != nil {
		t.Fatalf("ReportEdgeEndpoints clear: %v", err)
	}
	fallbackTests := []struct {
		name  string
		since time.Time
		want  string
	}{
		{"falls back to older non-empty", base, "198.51.100.1:51820"},
		{"older non-empty excluded by since", base.Add(time.Minute), ""},
	}
	for _, tc := range fallbackTests {
		t.Run("batched "+tc.name, func(t *testing.T) {
			got, err := s.DeviceEndpoints(ctx, []string{"d1"}, tc.since)
			if err != nil {
				t.Fatalf("DeviceEndpoints: %v", err)
			}
			if got["d1"] != tc.want {
				t.Fatalf("got %q, want %q", got["d1"], tc.want)
			}
		})
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.DeviceEndpoint(ctx, "d1", tc.since)
			if err != nil {
				t.Fatalf("DeviceEndpoint: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDeviceEndpointsChunked(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	seed(t, s)
	devices := []string{"d1", "d2", "d3"}
	for _, id := range devices {
		enrollDevice(t, s, id)
	}
	if err := s.CreateEdge(ctx, "edge-1", ""); err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC().Truncate(time.Second)
	if err := s.ReportEdgeSessions(ctx, "edge-1", devices, base, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for i, id := range devices {
		want[id] = fmt.Sprintf("198.51.100.%d:51820", i+1)
	}
	if err := s.ReportEdgeEndpoints(ctx, "edge-1", want); err != nil {
		t.Fatal(err)
	}
	// Spread the real devices over the chunks of unknown IDs.
	ids := make([]string, 3*deviceEndpointsChunk+7)
	for i := range ids {
		ids[i] = fmt.Sprintf("ghost-%d", i)
	}
	ids[0], ids[deviceEndpointsChunk+1], ids[len(ids)-1] = devices[0], devices[1], devices[2]
	got, err := s.DeviceEndpoints(ctx, ids, base)
	if err != nil {
		t.Fatalf("DeviceEndpoints: %v", err)
	}
	if !maps.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestEdgeFeatures(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	for id, at := range map[string]time.Time{"new": now, "old": now, "gone": now.Add(-10 * time.Minute)} {
		if err := s.CreateEdge(ctx, id, ""); err != nil {
			t.Fatal(err)
		}
		if err := s.ReportEdgeSessions(ctx, id, nil, at, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetEdgeFeatures(ctx, "new", []string{"a", "b"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.EdgeFeaturesSince(ctx, now.Add(-5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if old, ok := got["old"]; len(got) != 2 || !slices.Equal(got["new"], []string{"a", "b"}) || !ok || len(old) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestEdgeIPS(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	for _, id := range []string{"edge-up", "edge-down", "edge-none", "edge-old"} {
		if err := s.CreateEdge(ctx, id, ""); err != nil {
			t.Fatal(err)
		}
	}

	now := time.Now().UTC().Truncate(time.Second)
	for _, id := range []string{"edge-up", "edge-down", "edge-none"} {
		if err := s.ReportEdgeSessions(ctx, id, nil, now, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.ReportEdgeSessions(ctx, "edge-old", nil, now.Add(-10*time.Minute), time.Minute); err != nil {
		t.Fatal(err)
	}

	for id, state := range map[string]string{
		"edge-up":   "up",
		"edge-down": "down",
		"edge-none": "",
		"edge-old":  "up",
	} {
		if err := s.SetEdgeIPS(ctx, id, state); err != nil {
			t.Fatalf("SetEdgeIPS(%s, %q): %v", id, state, err)
		}
	}

	got, err := s.EdgeIPSSince(ctx, now.Add(-5*time.Minute))
	if err != nil {
		t.Fatalf("EdgeIPSSince: %v", err)
	}
	want := map[string]string{"edge-up": "up", "edge-down": "down"}
	if !maps.Equal(got, want) {
		t.Fatalf("EdgeIPSSince = %v, want %v", got, want)
	}

	// Clearing a state removes it from the result; exact boundary matches reported_at >= since.
	if err := s.SetEdgeIPS(ctx, "edge-up", ""); err != nil {
		t.Fatalf("SetEdgeIPS clear: %v", err)
	}
	got, err = s.EdgeIPSSince(ctx, now)
	if err != nil {
		t.Fatalf("EdgeIPSSince after clear: %v", err)
	}
	want = map[string]string{"edge-down": "down"}
	if !maps.Equal(got, want) {
		t.Fatalf("EdgeIPSSince after clear = %v, want %v", got, want)
	}
}

func TestDeviceLocations(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	seed(t, s)
	for _, d := range []string{"d1", "d2", "d3", "d4"} {
		enrollDevice(t, s, d)
	}
	for _, e := range []string{"edge-1", "edge-2"} {
		if err := s.CreateEdge(ctx, e, ""); err != nil {
			t.Fatal(err)
		}
	}
	base := time.Now().UTC().Truncate(time.Second)
	keep := 10 * time.Minute
	// d1 on both Edges, newer handshake on edge-2 although edge-1 reported later.
	// d2 on both Edges, no handshakes: the most recent report wins.
	// d3 only on edge-1, reported before the window. d4 never reported.
	if err := s.ReportEdgeSessions(ctx, "edge-1", []string{"d3"}, base.Add(-5*time.Minute), keep); err != nil {
		t.Fatal(err)
	}
	if err := s.ReportEdgeSessions(ctx, "edge-2", []string{"d1", "d2"}, base, keep); err != nil {
		t.Fatal(err)
	}
	if err := s.ReportEdgeSessions(ctx, "edge-1", []string{"d1", "d2"}, base.Add(10*time.Second), keep); err != nil {
		t.Fatal(err)
	}
	if err := s.ReportSessionHandshakes(ctx, "edge-1", map[string]int64{"d1": base.Add(-3 * time.Minute).Unix(), "ghost": base.Unix()}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReportSessionHandshakes(ctx, "edge-2", map[string]int64{"d1": base.Unix()}); err != nil {
		t.Fatal(err)
	}
	got, err := s.DeviceLocations(ctx, []string{"d1", "d2", "d3", "d4"}, base.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"d1": "edge-2", "d2": "edge-1"}
	if !maps.Equal(got, want) {
		t.Fatalf("DeviceLocations = %v, want %v", got, want)
	}
	if got, err := s.DeviceLocations(ctx, nil, base); err != nil || len(got) != 0 {
		t.Fatalf("DeviceLocations(nil) = %v, %v", got, err)
	}
}
