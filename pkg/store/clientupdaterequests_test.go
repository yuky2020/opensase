package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

func enrollInTenant(t *testing.T, s *Store, tenantID, userID, deviceID string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	h := sha256.Sum256([]byte("cur-key-" + tenantID + "-" + deviceID))
	if err := s.CreateProvisioningKey(ctx, ProvisioningKey{
		Hash:      h[:],
		TenantID:  tenantID,
		UserID:    userID,
		MaxUses:   1,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enroll(ctx, h[:], now, func(Enrollment) (Device, error) {
		return Device{
			ID:         deviceID,
			Name:       deviceID,
			Platform:   "linux",
			CertSerial: "serial-" + tenantID + "-" + deviceID,
		}, nil
	}); err != nil {
		t.Fatal(err)
	}
}

func seedTwoTenants(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	seed(t, s) // tenant acme, user u1
	if err := s.CreateTenant(ctx, Tenant{ID: "beta", Name: "Beta"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(ctx, User{ID: "u-beta", TenantID: "beta", Email: "b@beta", Name: "Beta"}); err != nil {
		t.Fatal(err)
	}
}

func TestClientUpdateRequests(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
		plus2 := time.FixedZone("UTC+2", 2*3600)
		seedTwoTenants(t, s)

		enrollInTenant(t, s, "acme", "u1", "d1", now)
		enrollInTenant(t, s, "acme", "u1", "d2", now)
		enrollInTenant(t, s, "acme", "u1", "d3", now)
		enrollInTenant(t, s, "beta", "u-beta", "d-beta", now)

		// Empty put and empty reads.
		if err := s.PutClientUpdateRequests(ctx, nil); err != nil {
			t.Fatalf("empty PutClientUpdateRequests: %v", err)
		}
		if _, err := s.ClientUpdateRequest(ctx, "d1", now); !errors.Is(err, ErrNotFound) {
			t.Fatalf("missing request: want ErrNotFound, got %v", err)
		}
		empty, err := s.ClientUpdateRequests(ctx, "acme", now)
		if err != nil {
			t.Fatalf("empty ClientUpdateRequests: %v", err)
		}
		if empty == nil || len(empty) != 0 {
			t.Fatalf("want non-nil empty map, got %#v", empty)
		}

		// Put and get (unsorted input slice must not be mutated; times returned in UTC).
		exp := now.Add(30 * 24 * time.Hour)
		in := []ClientUpdateRequest{
			{
				ID:          "req-2",
				TenantID:    "acme",
				DeviceID:    "d2",
				Version:     "1.4.0",
				RequestedBy: "admin-a",
				CreatedAt:   now.In(plus2),
				ExpiresAt:   exp.In(plus2),
			},
			{
				ID:          "req-1",
				TenantID:    "acme",
				DeviceID:    "d1",
				Version:     "1.4.0",
				RequestedBy: "admin-a",
				CreatedAt:   now.In(plus2),
				ExpiresAt:   exp.In(plus2),
			},
		}
		if err := s.PutClientUpdateRequests(ctx, in); err != nil {
			t.Fatalf("PutClientUpdateRequests: %v", err)
		}
		if in[0].DeviceID != "d2" || in[1].DeviceID != "d1" {
			t.Fatalf("PutClientUpdateRequests mutated input order: %+v", in)
		}

		got, err := s.ClientUpdateRequest(ctx, "d1", now)
		if err != nil {
			t.Fatalf("ClientUpdateRequest d1: %v", err)
		}
		if got.ID != "req-1" || got.TenantID != "acme" || got.DeviceID != "d1" ||
			got.Version != "1.4.0" || got.RequestedBy != "admin-a" {
			t.Fatalf("request mismatch: %+v", got)
		}
		if !got.CreatedAt.Equal(now) || got.CreatedAt.Location() != time.UTC {
			t.Fatalf("createdAt: got %v (%v), want %v UTC", got.CreatedAt, got.CreatedAt.Location(), now)
		}
		if !got.ExpiresAt.Equal(exp) || got.ExpiresAt.Location() != time.UTC {
			t.Fatalf("expiresAt: got %v (%v), want %v UTC", got.ExpiresAt, got.ExpiresAt.Location(), exp)
		}

		// Replace by a new request for the same device.
		later := now.Add(time.Hour)
		exp2 := later.Add(24 * time.Hour)
		if err := s.PutClientUpdateRequests(ctx, []ClientUpdateRequest{{
			ID:          "req-1b",
			TenantID:    "acme",
			DeviceID:    "d1",
			Version:     "1.5.0",
			RequestedBy: "admin-b",
			CreatedAt:   later,
			ExpiresAt:   exp2,
		}}); err != nil {
			t.Fatalf("replace PutClientUpdateRequests: %v", err)
		}
		got, err = s.ClientUpdateRequest(ctx, "d1", later)
		if err != nil {
			t.Fatalf("ClientUpdateRequest after replace: %v", err)
		}
		if got.ID != "req-1b" || got.Version != "1.5.0" || got.RequestedBy != "admin-b" ||
			!got.CreatedAt.Equal(later) || !got.ExpiresAt.Equal(exp2) {
			t.Fatalf("replaced request mismatch: %+v", got)
		}

		// Expiry boundary: open while expires_at > now, expired when expires_at == now.
		boundaryCases := []struct {
			name    string
			at      time.Time
			wantErr error
		}{
			{name: "one second before expiry", at: exp2.Add(-time.Second), wantErr: nil},
			{name: "exact expiry time", at: exp2, wantErr: ErrNotFound},
			{name: "one second after expiry", at: exp2.Add(time.Second), wantErr: ErrNotFound},
		}
		for _, tc := range boundaryCases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := s.ClientUpdateRequest(ctx, "d1", tc.at)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("at %v: got err %v, want %v", tc.at, err, tc.wantErr)
				}
			})
		}

		// List by tenant excludes other tenants and expired requests.
		if err := s.PutClientUpdateRequests(ctx, []ClientUpdateRequest{
			{
				ID:          "req-3-expired",
				TenantID:    "acme",
				DeviceID:    "d3",
				Version:     "1.4.0",
				RequestedBy: "admin-a",
				CreatedAt:   now.Add(-time.Hour),
				ExpiresAt:   now, // expires_at == now is expired
			},
			{
				ID:          "req-beta",
				TenantID:    "beta",
				DeviceID:    "d-beta",
				Version:     "1.4.0",
				RequestedBy: "admin-beta",
				CreatedAt:   now,
				ExpiresAt:   exp,
			},
		}); err != nil {
			t.Fatalf("put extra requests: %v", err)
		}

		acmeReqs, err := s.ClientUpdateRequests(ctx, "acme", now)
		if err != nil {
			t.Fatalf("ClientUpdateRequests acme: %v", err)
		}
		if len(acmeReqs) != 2 {
			t.Fatalf("want 2 open acme requests, got %d: %+v", len(acmeReqs), acmeReqs)
		}
		if acmeReqs["d1"].ID != "req-1b" || acmeReqs["d2"].ID != "req-2" {
			t.Fatalf("unexpected acme requests: %+v", acmeReqs)
		}
		if _, ok := acmeReqs["d3"]; ok {
			t.Fatalf("expired request d3 should be excluded")
		}
		if _, ok := acmeReqs["d-beta"]; ok {
			t.Fatalf("other tenant request d-beta should be excluded")
		}

		// DeleteClientUpdateRequest: wrong tenant keeps row, right tenant deletes and returns deviceID.
		deleteCases := []struct {
			name      string
			tenantID  string
			reqID     string
			wantDev   string
			wantErr   error
			stillOpen bool
		}{
			{name: "wrong tenant", tenantID: "beta", reqID: "req-1b", wantErr: ErrNotFound, stillOpen: true},
			{name: "unknown id", tenantID: "acme", reqID: "req-unknown", wantErr: ErrNotFound, stillOpen: true},
			{name: "matching tenant and id", tenantID: "acme", reqID: "req-1b", wantDev: "d1", stillOpen: false},
			{name: "already deleted", tenantID: "acme", reqID: "req-1b", wantErr: ErrNotFound, stillOpen: false},
		}
		for _, tc := range deleteCases {
			t.Run(tc.name, func(t *testing.T) {
				devID, err := s.DeleteClientUpdateRequest(ctx, tc.tenantID, tc.reqID)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("DeleteClientUpdateRequest: got err %v, want %v", err, tc.wantErr)
				}
				if devID != tc.wantDev {
					t.Fatalf("DeleteClientUpdateRequest: got deviceID %q, want %q", devID, tc.wantDev)
				}
				_, checkErr := s.ClientUpdateRequest(ctx, "d1", now)
				if tc.stillOpen && checkErr != nil {
					t.Fatalf("row should still exist, got %v", checkErr)
				}
				if !tc.stillOpen && !errors.Is(checkErr, ErrNotFound) {
					t.Fatalf("row should be gone, got %v", checkErr)
				}
			})
		}

		// DeleteExpiredClientUpdateRequests count: expires_at <= now deleted, expires_at > now kept.
		if err := s.PutClientUpdateRequests(ctx, []ClientUpdateRequest{
			{
				ID:          "req-d1-past",
				TenantID:    "acme",
				DeviceID:    "d1",
				Version:     "1.4.0",
				RequestedBy: "admin-a",
				CreatedAt:   now.Add(-2 * time.Hour),
				ExpiresAt:   now.Add(-time.Second),
			},
		}); err != nil {
			t.Fatalf("put past request: %v", err)
		}
		// Currently expired at now: d1 (now-1s) and d3 (now). Open: d2 (exp) and d-beta (exp).
		deleted, err := s.DeleteExpiredClientUpdateRequests(ctx, now)
		if err != nil {
			t.Fatalf("DeleteExpiredClientUpdateRequests: %v", err)
		}
		if deleted != 2 {
			t.Fatalf("deleted count: got %d, want 2", deleted)
		}
		deletedAgain, err := s.DeleteExpiredClientUpdateRequests(ctx, now)
		if err != nil {
			t.Fatalf("DeleteExpiredClientUpdateRequests second call: %v", err)
		}
		if deletedAgain != 0 {
			t.Fatalf("second deleted count: got %d, want 0", deletedAgain)
		}
		if _, err := s.ClientUpdateRequest(ctx, "d2", now); err != nil {
			t.Fatalf("open request d2 should remain: %v", err)
		}
		if _, err := s.ClientUpdateRequest(ctx, "d-beta", now); err != nil {
			t.Fatalf("open request d-beta should remain: %v", err)
		}
	})
}

func TestClientUpdateStatus(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
		plus2 := time.FixedZone("UTC+2", 2*3600)
		seedTwoTenants(t, s)

		enrollInTenant(t, s, "acme", "u1", "d1", now)
		enrollInTenant(t, s, "acme", "u1", "d2", now)
		enrollInTenant(t, s, "beta", "u-beta", "d-beta", now)

		if _, err := s.ClientUpdateStatus(ctx, "d1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("missing status: want ErrNotFound, got %v", err)
		}
		empty, err := s.ClientUpdateStatuses(ctx, "acme")
		if err != nil {
			t.Fatalf("empty ClientUpdateStatuses: %v", err)
		}
		if empty == nil || len(empty) != 0 {
			t.Fatalf("want non-nil empty map, got %#v", empty)
		}

		// Round trip; input ReportedAt is zeroed before storage and read from reported_at in UTC.
		installBy := now.Add(24 * time.Hour)
		st1 := api.ClientUpdateStatus{
			RequestID:  "req-1",
			Version:    "1.4.0",
			Phase:      api.UpdatePhaseWaiting,
			CanInstall: true,
			InstallBy:  installBy,
			ReportedAt: now.Add(-5 * time.Hour),
		}
		if err := s.SetClientUpdateStatus(ctx, "acme", "d1", st1, now.In(plus2)); err != nil {
			t.Fatalf("SetClientUpdateStatus d1: %v", err)
		}

		var rawReport string
		if err := s.db.QueryRowContext(ctx, `SELECT report FROM client_update_status WHERE device_id = ?`, "d1").Scan(&rawReport); err != nil {
			t.Fatalf("read raw status report: %v", err)
		}
		if strings.Contains(rawReport, "reportedAt") {
			t.Fatalf("stored report JSON should omit reportedAt, got %s", rawReport)
		}

		got, err := s.ClientUpdateStatus(ctx, "d1")
		if err != nil {
			t.Fatalf("ClientUpdateStatus d1: %v", err)
		}
		if got.RequestID != "req-1" || got.Version != "1.4.0" || got.Phase != api.UpdatePhaseWaiting ||
			!got.CanInstall || !got.InstallBy.Equal(installBy) {
			t.Fatalf("status mismatch: %+v", got)
		}
		if !got.ReportedAt.Equal(now) || got.ReportedAt.Location() != time.UTC {
			t.Fatalf("reportedAt: got %v (%v), want %v UTC", got.ReportedAt, got.ReportedAt.Location(), now)
		}

		// Replace with a newer status.
		later := now.Add(10 * time.Minute)
		st2 := api.ClientUpdateStatus{
			RequestID:  "req-1",
			Version:    "1.4.0",
			Phase:      api.UpdatePhaseFailed,
			Error:      "checksum mismatch",
			CanInstall: true,
		}
		if err := s.SetClientUpdateStatus(ctx, "acme", "d1", st2, later); err != nil {
			t.Fatalf("SetClientUpdateStatus replace: %v", err)
		}
		got, err = s.ClientUpdateStatus(ctx, "d1")
		if err != nil {
			t.Fatalf("ClientUpdateStatus after replace: %v", err)
		}
		if got.Phase != api.UpdatePhaseFailed || got.Error != "checksum mismatch" ||
			!got.InstallBy.IsZero() || !got.ReportedAt.Equal(later) {
			t.Fatalf("replaced status mismatch: %+v", got)
		}

		// List by tenant excludes other tenants and devices without a status.
		if err := s.SetClientUpdateStatus(ctx, "beta", "d-beta", api.ClientUpdateStatus{
			Phase:      api.UpdatePhaseIdle,
			CanInstall: false,
		}, later); err != nil {
			t.Fatalf("SetClientUpdateStatus beta: %v", err)
		}
		acmeStatuses, err := s.ClientUpdateStatuses(ctx, "acme")
		if err != nil {
			t.Fatalf("ClientUpdateStatuses acme: %v", err)
		}
		if len(acmeStatuses) != 1 || acmeStatuses["d1"].Phase != api.UpdatePhaseFailed {
			t.Fatalf("unexpected acme statuses: %+v", acmeStatuses)
		}
		if _, ok := acmeStatuses["d2"]; ok {
			t.Fatalf("device d2 without status should be absent")
		}
		if _, ok := acmeStatuses["d-beta"]; ok {
			t.Fatalf("other tenant device d-beta should be excluded")
		}
	})
}

func TestDevicePosturesByTenant(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
		plus2 := time.FixedZone("UTC+2", 2*3600)
		seedTwoTenants(t, s)

		enrollInTenant(t, s, "acme", "u1", "d1", now)
		enrollInTenant(t, s, "acme", "u1", "d2", now)
		enrollInTenant(t, s, "acme", "u1", "d3", now)
		enrollInTenant(t, s, "beta", "u-beta", "d-beta", now)

		empty, err := s.DevicePostures(ctx, "acme")
		if err != nil {
			t.Fatalf("empty DevicePostures: %v", err)
		}
		if empty == nil || len(empty) != 0 {
			t.Fatalf("want non-nil empty map, got %#v", empty)
		}

		if err := s.SetDevicePosture(ctx, "acme", "d1", api.Posture{
			OS:            "linux",
			ClientVersion: "1.3.0",
			CollectedAt:   now,
		}, []string{"managed"}, now.In(plus2)); err != nil {
			t.Fatalf("SetDevicePosture d1: %v", err)
		}
		later := now.Add(5 * time.Minute)
		if err := s.SetDevicePosture(ctx, "acme", "d2", api.Posture{
			OS:            "windows",
			ClientVersion: "1.4.0",
			CollectedAt:   later,
		}, nil, later); err != nil {
			t.Fatalf("SetDevicePosture d2: %v", err)
		}
		if err := s.SetDevicePosture(ctx, "beta", "d-beta", api.Posture{
			OS:            "macos",
			ClientVersion: "1.2.0",
			CollectedAt:   now,
		}, nil, now); err != nil {
			t.Fatalf("SetDevicePosture d-beta: %v", err)
		}

		acmePostures, err := s.DevicePostures(ctx, "acme")
		if err != nil {
			t.Fatalf("DevicePostures acme: %v", err)
		}
		if len(acmePostures) != 2 {
			t.Fatalf("want 2 acme postures, got %d: %+v", len(acmePostures), acmePostures)
		}
		p1 := acmePostures["d1"]
		if p1.ClientVersion != "1.3.0" || !slices.Equal(p1.Failing, []string{"managed"}) ||
			!p1.ReportedAt.Equal(now) || p1.ReportedAt.Location() != time.UTC {
			t.Fatalf("d1 posture mismatch: %+v", p1)
		}
		p2 := acmePostures["d2"]
		if p2.ClientVersion != "1.4.0" || p2.Failing == nil || len(p2.Failing) != 0 ||
			!p2.ReportedAt.Equal(later) {
			t.Fatalf("d2 posture mismatch: %+v", p2)
		}
		if _, ok := acmePostures["d3"]; ok {
			t.Fatalf("device d3 without posture should be absent")
		}
		if _, ok := acmePostures["d-beta"]; ok {
			t.Fatalf("other tenant device d-beta should be excluded")
		}
	})
}

func TestClientUpdatesExportAndEraseUser(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
		seed(t, s) // tenant acme, user u1
		if err := s.CreateUser(ctx, User{ID: "u2", TenantID: "acme", Email: "b@acme", Name: "B"}); err != nil {
			t.Fatal(err)
		}

		enrollInTenant(t, s, "acme", "u1", "d1", now)
		enrollInTenant(t, s, "acme", "u1", "d1-nostatus", now)
		enrollInTenant(t, s, "acme", "u2", "d2", now)

		// Before any status report, ExportUser returns a non-nil empty UpdateStatus map.
		before, err := s.ExportUser(ctx, "acme", "u1")
		if err != nil {
			t.Fatalf("ExportUser before status: %v", err)
		}
		if before.UpdateStatus == nil || len(before.UpdateStatus) != 0 {
			t.Fatalf("want non-nil empty UpdateStatus, got %#v", before.UpdateStatus)
		}

		exp := now.Add(24 * time.Hour)
		if err := s.PutClientUpdateRequests(ctx, []ClientUpdateRequest{
			{
				ID:          "req-d1",
				TenantID:    "acme",
				DeviceID:    "d1",
				Version:     "1.4.0",
				RequestedBy: "admin",
				CreatedAt:   now,
				ExpiresAt:   exp,
			},
			{
				ID:          "req-d2",
				TenantID:    "acme",
				DeviceID:    "d2",
				Version:     "1.4.0",
				RequestedBy: "admin",
				CreatedAt:   now,
				ExpiresAt:   exp,
			},
		}); err != nil {
			t.Fatalf("PutClientUpdateRequests: %v", err)
		}
		if err := s.SetClientUpdateStatus(ctx, "acme", "d1", api.ClientUpdateStatus{
			RequestID:  "req-d1",
			Version:    "1.4.0",
			Phase:      api.UpdatePhaseDownloading,
			CanInstall: true,
		}, now); err != nil {
			t.Fatalf("SetClientUpdateStatus d1: %v", err)
		}
		if err := s.SetClientUpdateStatus(ctx, "acme", "d2", api.ClientUpdateStatus{
			RequestID:  "req-d2",
			Version:    "1.4.0",
			Phase:      api.UpdatePhaseDone,
			CanInstall: true,
		}, now); err != nil {
			t.Fatalf("SetClientUpdateStatus d2: %v", err)
		}

		exported, err := s.ExportUser(ctx, "acme", "u1")
		if err != nil {
			t.Fatalf("ExportUser: %v", err)
		}
		if len(exported.UpdateStatus) != 1 {
			t.Fatalf("want 1 update status in export, got %+v", exported.UpdateStatus)
		}
		st, ok := exported.UpdateStatus["d1"]
		if !ok {
			t.Fatalf("missing d1 in ExportUser.UpdateStatus: %+v", exported.UpdateStatus)
		}
		if st.RequestID != "req-d1" || st.Phase != api.UpdatePhaseDownloading || !st.ReportedAt.Equal(now) {
			t.Fatalf("exported status mismatch: %+v", st)
		}
		if _, ok := exported.UpdateStatus["d1-nostatus"]; ok {
			t.Fatalf("device without report should be absent from ExportUser.UpdateStatus")
		}

		// EraseUser cascades to both client_update_requests and client_update_status.
		if _, err := s.EraseUser(ctx, "acme", "u1"); err != nil {
			t.Fatalf("EraseUser: %v", err)
		}
		if _, err := s.ClientUpdateRequest(ctx, "d1", now); !errors.Is(err, ErrNotFound) {
			t.Fatalf("d1 request still present after EraseUser: %v", err)
		}
		if _, err := s.ClientUpdateStatus(ctx, "d1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("d1 status still present after EraseUser: %v", err)
		}
		// Other user's rows are untouched.
		if _, err := s.ClientUpdateRequest(ctx, "d2", now); err != nil {
			t.Fatalf("d2 request affected by EraseUser: %v", err)
		}
		if _, err := s.ClientUpdateStatus(ctx, "d2"); err != nil {
			t.Fatalf("d2 status affected by EraseUser: %v", err)
		}
	})
}
