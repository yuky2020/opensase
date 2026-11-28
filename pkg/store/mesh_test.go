package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

func enrollDeviceInTenant(t *testing.T, s *Store, tenantID, userID, deviceID string) {
	t.Helper()
	ctx := context.Background()
	h := sha256.Sum256([]byte("mesh-key-" + tenantID + "-" + deviceID))
	if err := s.CreateProvisioningKey(ctx, ProvisioningKey{
		Hash:      h[:],
		TenantID:  tenantID,
		UserID:    userID,
		ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enroll(ctx, h[:], time.Now(), func(Enrollment) (Device, error) {
		return Device{ID: deviceID, Name: deviceID, Platform: "linux", CertSerial: "1"}, nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestMeshCandidatesUpsertAndList(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	seed(t, s)
	enrollDevice(t, s, "d2")
	enrollDevice(t, s, "d1")
	if err := s.CreateTenant(ctx, Tenant{ID: "beta", Name: "Beta"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(ctx, User{ID: "u-beta", TenantID: "beta", Email: "b@beta", Name: "B"}); err != nil {
		t.Fatal(err)
	}
	enrollDeviceInTenant(t, s, "beta", "u-beta", "db1")

	now := time.Now().UTC().Truncate(time.Second)
	ttl := 5 * time.Minute
	cands1 := []api.MeshCandidate{
		{Addr: "192.168.1.10:51821", Kind: api.MeshCandidateLAN},
		{Addr: "[fd00::10]:51821", Kind: api.MeshCandidateLAN},
	}
	e1 := MeshEntry{
		DeviceID:    "d1",
		TenantID:    "acme",
		WGPublicKey: "wg-pub-d1",
		MeshPort:    51821,
		Candidates:  cands1,
		UpdatedAt:   now,
		ExpiresAt:   now.Add(ttl),
	}
	e2 := MeshEntry{
		DeviceID:    "d2",
		TenantID:    "acme",
		WGPublicKey: "wg-pub-d2",
		MeshPort:    51822,
		Candidates:  nil,
		UpdatedAt:   now,
		ExpiresAt:   now.Add(ttl),
	}
	eb := MeshEntry{
		DeviceID:    "db1",
		TenantID:    "beta",
		WGPublicKey: "wg-pub-db1",
		MeshPort:    51821,
		Candidates:  []api.MeshCandidate{{Addr: "10.0.0.5:51821", Kind: api.MeshCandidateLAN}},
		UpdatedAt:   now,
		ExpiresAt:   now.Add(ttl),
	}
	for _, e := range []MeshEntry{e2, e1, eb} {
		if err := s.UpsertMeshCandidates(ctx, e); err != nil {
			t.Fatalf("UpsertMeshCandidates(%s): %v", e.DeviceID, err)
		}
	}

	// List returns ordered entries for each tenant and isolates tenants.
	gotAcme, err := s.ListMeshCandidates(ctx, "acme", now)
	if err != nil {
		t.Fatalf("ListMeshCandidates(acme): %v", err)
	}
	if len(gotAcme) != 2 || gotAcme[0].DeviceID != "d1" || gotAcme[1].DeviceID != "d2" {
		t.Fatalf("got acme entries %+v", gotAcme)
	}
	if gotAcme[0].TenantID != "acme" || gotAcme[0].WGPublicKey != "wg-pub-d1" || gotAcme[0].MeshPort != 51821 {
		t.Fatalf("entry d1 mismatch: %+v", gotAcme[0])
	}
	if !slices.Equal(gotAcme[0].Candidates, cands1) {
		t.Fatalf("d1 candidates: got %+v, want %+v", gotAcme[0].Candidates, cands1)
	}
	if !gotAcme[0].UpdatedAt.Equal(now) || !gotAcme[0].ExpiresAt.Equal(now.Add(ttl)) {
		t.Fatalf("d1 times: updated=%v expires=%v", gotAcme[0].UpdatedAt, gotAcme[0].ExpiresAt)
	}
	if gotAcme[1].Candidates == nil || len(gotAcme[1].Candidates) != 0 {
		t.Fatalf("d2 nil candidates should decode to empty slice, got %#v", gotAcme[1].Candidates)
	}

	// Tenant B sees only its own entry and none of tenant A.
	gotBeta, err := s.ListMeshCandidates(ctx, "beta", now)
	if err != nil {
		t.Fatalf("ListMeshCandidates(beta): %v", err)
	}
	if len(gotBeta) != 1 || gotBeta[0].DeviceID != "db1" || gotBeta[0].TenantID != "beta" {
		t.Fatalf("got beta entries %+v", gotBeta)
	}

	// Upsert again overwrites every column.
	later := now.Add(time.Minute)
	cands1Updated := []api.MeshCandidate{{Addr: "192.168.1.99:51830", Kind: api.MeshCandidateLAN}}
	e1Updated := MeshEntry{
		DeviceID:    "d1",
		TenantID:    "acme",
		WGPublicKey: "wg-pub-d1-v2",
		MeshPort:    51830,
		Candidates:  cands1Updated,
		UpdatedAt:   later,
		ExpiresAt:   later.Add(ttl),
	}
	if err := s.UpsertMeshCandidates(ctx, e1Updated); err != nil {
		t.Fatalf("UpsertMeshCandidates overwrite: %v", err)
	}
	gotAfter, err := s.ListMeshCandidates(ctx, "acme", later)
	if err != nil {
		t.Fatalf("ListMeshCandidates after overwrite: %v", err)
	}
	if len(gotAfter) != 2 || gotAfter[0].DeviceID != "d1" {
		t.Fatalf("entries after overwrite: %+v", gotAfter)
	}
	if gotAfter[0].WGPublicKey != "wg-pub-d1-v2" || gotAfter[0].MeshPort != 51830 || !slices.Equal(gotAfter[0].Candidates, cands1Updated) || !gotAfter[0].UpdatedAt.Equal(later) || !gotAfter[0].ExpiresAt.Equal(later.Add(ttl)) {
		t.Fatalf("overwritten entry mismatch: %+v", gotAfter[0])
	}
}

func TestMeshCandidatesValidationAndAuth(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	seed(t, s)
	enrollDevice(t, s, "d-ok")
	enrollDevice(t, s, "d-revoked")
	if err := s.RevokeDevice(ctx, "acme", "d-revoked"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateTenant(ctx, Tenant{ID: "beta", Name: "Beta"}); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	maxCands := make([]api.MeshCandidate, api.MaxMeshCandidates)
	for i := range maxCands {
		maxCands[i] = api.MeshCandidate{Addr: "192.168.1.10:51821", Kind: api.MeshCandidateLAN}
	}
	tooManyCands := append(slices.Clone(maxCands), api.MeshCandidate{Addr: "192.168.1.11:51821", Kind: api.MeshCandidateLAN})

	tests := []struct {
		name      string
		entry     MeshEntry
		wantErr   bool
		wantIs    error
		wantNotIs error
	}{
		{
			name: "empty wg public key",
			entry: MeshEntry{
				DeviceID:  "d-ok",
				TenantID:  "acme",
				MeshPort:  51821,
				UpdatedAt: now,
				ExpiresAt: now.Add(time.Minute),
			},
			wantErr:   true,
			wantNotIs: ErrNotFound,
		},
		{
			name: "too many candidates",
			entry: MeshEntry{
				DeviceID:    "d-ok",
				TenantID:    "acme",
				WGPublicKey: "wg-pub",
				MeshPort:    51821,
				Candidates:  tooManyCands,
				UpdatedAt:   now,
				ExpiresAt:   now.Add(time.Minute),
			},
			wantErr:   true,
			wantNotIs: ErrNotFound,
		},
		{
			name: "device of another tenant",
			entry: MeshEntry{
				DeviceID:    "d-ok",
				TenantID:    "beta",
				WGPublicKey: "wg-pub",
				MeshPort:    51821,
				UpdatedAt:   now,
				ExpiresAt:   now.Add(time.Minute),
			},
			wantErr: true,
			wantIs:  ErrNotFound,
		},
		{
			name: "unknown device",
			entry: MeshEntry{
				DeviceID:    "d-ghost",
				TenantID:    "acme",
				WGPublicKey: "wg-pub",
				MeshPort:    51821,
				UpdatedAt:   now,
				ExpiresAt:   now.Add(time.Minute),
			},
			wantErr: true,
			wantIs:  ErrNotFound,
		},
		{
			name: "revoked device",
			entry: MeshEntry{
				DeviceID:    "d-revoked",
				TenantID:    "acme",
				WGPublicKey: "wg-pub",
				MeshPort:    51821,
				UpdatedAt:   now,
				ExpiresAt:   now.Add(time.Minute),
			},
			wantErr: true,
			wantIs:  ErrNotFound,
		},
		{
			name: "exact max candidates accepted",
			entry: MeshEntry{
				DeviceID:    "d-ok",
				TenantID:    "acme",
				WGPublicKey: "wg-pub",
				MeshPort:    51821,
				Candidates:  maxCands,
				UpdatedAt:   now,
				ExpiresAt:   now.Add(time.Minute),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := s.UpsertMeshCandidates(ctx, tc.entry)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if tc.wantIs != nil && !errors.Is(err, tc.wantIs) {
					t.Fatalf("got error %v, want %v", err, tc.wantIs)
				}
				if tc.wantNotIs != nil && errors.Is(err, tc.wantNotIs) {
					t.Fatalf("got unexpected %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}

	// Only d-ok was stored (rejected attempts wrote nothing).
	got, err := s.ListMeshCandidates(ctx, "acme", now)
	if err != nil {
		t.Fatalf("ListMeshCandidates: %v", err)
	}
	if len(got) != 1 || got[0].DeviceID != "d-ok" || len(got[0].Candidates) != api.MaxMeshCandidates {
		t.Fatalf("got %+v", got)
	}
}

func TestMeshCandidatesExpiryRevokeDeleteAndCascade(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	seed(t, s)
	for _, id := range []string{"d-past", "d-edge", "d-live", "d-rev", "d-del", "d-cas"} {
		enrollDevice(t, s, id)
	}

	now := time.Now().UTC().Truncate(time.Second)
	rows := []struct {
		id  string
		exp time.Time
	}{
		{"d-past", now.Add(-time.Second)},
		{"d-edge", now},
		{"d-live", now.Add(time.Minute)},
		{"d-rev", now.Add(time.Minute)},
		{"d-del", now.Add(time.Minute)},
		{"d-cas", now.Add(time.Minute)},
	}
	for _, r := range rows {
		if err := s.UpsertMeshCandidates(ctx, MeshEntry{
			DeviceID:    r.id,
			TenantID:    "acme",
			WGPublicKey: "pub-" + r.id,
			MeshPort:    51821,
			UpdatedAt:   now,
			ExpiresAt:   r.exp,
		}); err != nil {
			t.Fatalf("UpsertMeshCandidates(%s): %v", r.id, err)
		}
	}

	// Revoke d-rev: it must no longer be listed, and re-upserting returns ErrNotFound.
	if err := s.RevokeDevice(ctx, "acme", "d-rev"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertMeshCandidates(ctx, MeshEntry{
		DeviceID:    "d-rev",
		TenantID:    "acme",
		WGPublicKey: "pub-new",
		MeshPort:    51821,
		UpdatedAt:   now,
		ExpiresAt:   now.Add(time.Minute),
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("upsert revoked device: got %v, want ErrNotFound", err)
	}

	// DeleteMeshCandidates removes d-del (and is idempotent).
	if err := s.DeleteMeshCandidates(ctx, "d-del"); err != nil {
		t.Fatalf("DeleteMeshCandidates: %v", err)
	}
	if err := s.DeleteMeshCandidates(ctx, "d-del"); err != nil {
		t.Fatalf("DeleteMeshCandidates second call: %v", err)
	}

	// Deleting device d-cas cascades to mesh_candidates.
	if _, err := s.db.ExecContext(ctx, `DELETE FROM devices WHERE id = ?`, "d-cas"); err != nil {
		t.Fatalf("delete device: %v", err)
	}
	var casCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mesh_candidates WHERE device_id = ?`, "d-cas").Scan(&casCount); err != nil {
		t.Fatalf("count cascaded row: %v", err)
	}
	if casCount != 0 {
		t.Fatalf("expected cascade delete of d-cas, still have %d row(s)", casCount)
	}

	// Only d-live is listed at now (d-past and d-edge are expired, d-rev is revoked, d-del/d-cas removed).
	got, err := s.ListMeshCandidates(ctx, "acme", now)
	if err != nil {
		t.Fatalf("ListMeshCandidates: %v", err)
	}
	if len(got) != 1 || got[0].DeviceID != "d-live" {
		t.Fatalf("got %+v, want only d-live", got)
	}

	// DeleteExpiredMeshCandidates removes d-past and d-edge (expires_at <= now).
	deleted, err := s.DeleteExpiredMeshCandidates(ctx, now)
	if err != nil {
		t.Fatalf("DeleteExpiredMeshCandidates: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("deleted %d rows, want 2", deleted)
	}
	deletedAgain, err := s.DeleteExpiredMeshCandidates(ctx, now)
	if err != nil {
		t.Fatalf("DeleteExpiredMeshCandidates second call: %v", err)
	}
	if deletedAgain != 0 {
		t.Fatalf("deleted %d rows on second call, want 0", deletedAgain)
	}

	// Unexpired row survives pruning.
	gotAfter, err := s.ListMeshCandidates(ctx, "acme", now)
	if err != nil {
		t.Fatalf("ListMeshCandidates after prune: %v", err)
	}
	if len(gotAfter) != 1 || gotAfter[0].DeviceID != "d-live" {
		t.Fatalf("got %+v after prune, want only d-live", gotAfter)
	}
}
