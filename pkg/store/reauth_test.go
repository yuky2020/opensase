package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"
)

func TestDeviceAuthAt(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		now := time.Unix(1700000000, 0).UTC()
		signIn := now.Add(-3 * time.Minute)

		if err := s.CreateTenant(ctx, Tenant{ID: "acme", Name: "Acme"}); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateUser(ctx, User{ID: "u1", TenantID: "acme", Email: "alice@acme.test", Name: "Alice"}); err != nil {
			t.Fatal(err)
		}

		// Static provisioning key leaves AuthAt zero.
		staticHash := sha256.Sum256([]byte("static-key"))
		if err := s.CreateProvisioningKey(ctx, ProvisioningKey{
			Hash:      staticHash[:],
			TenantID:  "acme",
			UserID:    "u1",
			MaxUses:   1,
			ExpiresAt: now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("CreateProvisioningKey(static): %v", err)
		}
		dStatic, err := s.Enroll(ctx, staticHash[:], now, func(e Enrollment) (Device, error) {
			return Device{ID: "dev-static", Name: "Laptop", Platform: "linux", CertSerial: "101"}, nil
		})
		if err != nil {
			t.Fatalf("Enroll(static): %v", err)
		}
		if !dStatic.AuthAt.IsZero() {
			t.Fatalf("static device AuthAt = %v, want zero", dStatic.AuthAt)
		}
		gotStatic, err := s.GetDevice(ctx, "dev-static")
		if err != nil {
			t.Fatalf("GetDevice(static): %v", err)
		}
		if !gotStatic.AuthAt.IsZero() {
			t.Fatalf("GetDevice(static).AuthAt = %v, want zero", gotStatic.AuthAt)
		}

		// SSO provisioning key carries AuthAt and Enroll copies it to the device.
		ssoHash := sha256.Sum256([]byte("sso-key"))
		if err := s.CreateProvisioningKey(ctx, ProvisioningKey{
			Hash:      ssoHash[:],
			TenantID:  "acme",
			UserID:    "u1",
			MaxUses:   1,
			ExpiresAt: now.Add(5 * time.Minute),
			AuthAt:    signIn,
		}); err != nil {
			t.Fatalf("CreateProvisioningKey(sso): %v", err)
		}
		dSSO, err := s.Enroll(ctx, ssoHash[:], now, func(e Enrollment) (Device, error) {
			return Device{ID: "dev-sso", Name: "Phone", Platform: "android", CertSerial: "102"}, nil
		})
		if err != nil {
			t.Fatalf("Enroll(sso): %v", err)
		}
		if !dSSO.AuthAt.Equal(signIn) {
			t.Fatalf("sso device AuthAt = %v, want %v", dSSO.AuthAt, signIn)
		}
		gotSSO, err := s.GetDevice(ctx, "dev-sso")
		if err != nil {
			t.Fatalf("GetDevice(sso): %v", err)
		}
		if !gotSSO.AuthAt.Equal(signIn) {
			t.Fatalf("GetDevice(sso).AuthAt = %v, want %v", gotSSO.AuthAt, signIn)
		}

		// SetDeviceAuthAt updates the device and is reflected in GetDevice, ListDevices and ActiveSnapshots.
		reauthAt := now.Add(2 * time.Minute)
		if err := s.SetDeviceAuthAt(ctx, "dev-static", reauthAt); err != nil {
			t.Fatalf("SetDeviceAuthAt: %v", err)
		}
		gotUpdated, err := s.GetDevice(ctx, "dev-static")
		if err != nil {
			t.Fatalf("GetDevice(updated): %v", err)
		}
		if !gotUpdated.AuthAt.Equal(reauthAt) {
			t.Fatalf("GetDevice(updated).AuthAt = %v, want %v", gotUpdated.AuthAt, reauthAt)
		}

		if err := s.SetDeviceAuthAt(ctx, "no-such-device", reauthAt); !errors.Is(err, ErrNotFound) {
			t.Fatalf("SetDeviceAuthAt(missing) = %v, want ErrNotFound", err)
		}

		// ActiveSnapshots preserves AuthAt.
		if _, err := s.SaveSnapshot(ctx, "dev-static", now, now.Add(time.Hour), func(uint64) ([]byte, error) {
			return []byte(`{}`), nil
		}); err != nil {
			t.Fatalf("SaveSnapshot: %v", err)
		}
		snaps, err := s.ActiveSnapshotsForTenant(ctx, "acme")
		if err != nil {
			t.Fatalf("ActiveSnapshotsForTenant: %v", err)
		}
		if len(snaps) != 1 || !snaps[0].Device.AuthAt.Equal(reauthAt) {
			t.Fatalf("ActiveSnapshotsForTenant = %+v, want dev-static AuthAt %v", snaps, reauthAt)
		}
	})
}

func TestReauthRequests(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		now := time.Unix(1700000000, 0).UTC()

		if err := s.CreateTenant(ctx, Tenant{ID: "acme", Name: "Acme"}); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateUser(ctx, User{ID: "u1", TenantID: "acme", Email: "alice@acme.test", Name: "Alice"}); err != nil {
			t.Fatal(err)
		}
		keyHash := sha256.Sum256([]byte("dev-key"))
		if err := s.CreateProvisioningKey(ctx, ProvisioningKey{
			Hash:      keyHash[:],
			TenantID:  "acme",
			UserID:    "u1",
			MaxUses:   1,
			ExpiresAt: now.Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Enroll(ctx, keyHash[:], now, func(e Enrollment) (Device, error) {
			return Device{ID: "dev-1", Name: "Phone", Platform: "android", CertSerial: "201"}, nil
		}); err != nil {
			t.Fatal(err)
		}

		// Unknown device fails FK with ErrNotFound.
		err := s.PutReauthRequest(ctx, ReauthRequest{
			ID:        "req-missing-dev",
			DeviceID:  "no-such-device",
			ReturnTo:  "opensase://reauth",
			ExpiresAt: now.Add(10 * time.Minute),
		}, now, 100)
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("PutReauthRequest(missing device) = %v, want ErrNotFound", err)
		}

		// Unknown ID returns ErrNotFound.
		if _, err := s.GetReauthRequest(ctx, "req-unknown", now); !errors.Is(err, ErrNotFound) {
			t.Fatalf("GetReauthRequest(unknown) = %v, want ErrNotFound", err)
		}
		if _, err := s.TakeReauthRequest(ctx, "req-unknown", now); !errors.Is(err, ErrNotFound) {
			t.Fatalf("TakeReauthRequest(unknown) = %v, want ErrNotFound", err)
		}

		// Put, Get (non-consuming), then Take once (consuming).
		req := ReauthRequest{
			ID:        "req-1",
			DeviceID:  "dev-1",
			ReturnTo:  "opensase://reauth",
			ExpiresAt: now.Add(10 * time.Minute),
		}
		if err := s.PutReauthRequest(ctx, req, now, 100); err != nil {
			t.Fatalf("PutReauthRequest: %v", err)
		}
		got, err := s.GetReauthRequest(ctx, req.ID, now.Add(time.Minute))
		if err != nil {
			t.Fatalf("GetReauthRequest: %v", err)
		}
		if got != req {
			t.Fatalf("GetReauthRequest = %+v, want %+v", got, req)
		}
		taken, err := s.TakeReauthRequest(ctx, req.ID, now.Add(time.Minute))
		if err != nil {
			t.Fatalf("TakeReauthRequest: %v", err)
		}
		if taken != req {
			t.Fatalf("TakeReauthRequest = %+v, want %+v", taken, req)
		}
		// Second take fails (take-once semantics).
		if _, err := s.TakeReauthRequest(ctx, req.ID, now.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("TakeReauthRequest(second) = %v, want ErrNotFound", err)
		}

		// Expired request is rejected on Get and deleted/rejected on Take.
		expReq := ReauthRequest{
			ID:        "req-expired",
			DeviceID:  "dev-1",
			ReturnTo:  "http://127.0.0.1:8123/cb",
			ExpiresAt: now.Add(time.Minute),
		}
		if err := s.PutReauthRequest(ctx, expReq, now, 100); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetReauthRequest(ctx, expReq.ID, now.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("GetReauthRequest(at expiry) = %v, want ErrNotFound", err)
		}
		if _, err := s.TakeReauthRequest(ctx, expReq.ID, now.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("TakeReauthRequest(at expiry) = %v, want ErrNotFound", err)
		}

		// Capacity limit enforced and expired rows pruned by DeleteExpiredReauthRequests.
		for i, id := range []string{"req-cap-1", "req-cap-2"} {
			err := s.PutReauthRequest(ctx, ReauthRequest{
				ID:        id,
				DeviceID:  "dev-1",
				ReturnTo:  "opensase://reauth",
				ExpiresAt: now.Add(time.Duration(i+1) * time.Minute),
			}, now, 2)
			if err != nil {
				t.Fatalf("PutReauthRequest(%s): %v", id, err)
			}
		}
		if err := s.PutReauthRequest(ctx, ReauthRequest{
			ID:        "req-cap-3",
			DeviceID:  "dev-1",
			ReturnTo:  "opensase://reauth",
			ExpiresAt: now.Add(5 * time.Minute),
		}, now, 2); !errors.Is(err, ErrCapacity) {
			t.Fatalf("PutReauthRequest(over limit) = %v, want ErrCapacity", err)
		}

		removed, err := s.DeleteExpiredReauthRequests(ctx, now.Add(90*time.Second))
		if err != nil {
			t.Fatalf("DeleteExpiredReauthRequests: %v", err)
		}
		if removed != 1 {
			t.Fatalf("DeleteExpiredReauthRequests removed %d, want 1", removed)
		}
		if _, err := s.TakeReauthRequest(ctx, "req-cap-1", now); !errors.Is(err, ErrNotFound) {
			t.Fatalf("req-cap-1 should be gone, got %v", err)
		}
		if _, err := s.TakeReauthRequest(ctx, "req-cap-2", now.Add(90*time.Second)); err != nil {
			t.Fatalf("req-cap-2 should remain valid, got %v", err)
		}
	})
}
