package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"
)

func TestReturnCert(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		now := time.Unix(1_800_000_000, 0).UTC()
		if err := s.CreateTenant(ctx, Tenant{ID: "acme", Name: "Acme"}); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateUser(ctx, User{ID: "u1", TenantID: "acme", Email: "a@acme.test"}); err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256([]byte("key"))
		if err := s.CreateProvisioningKey(ctx, ProvisioningKey{Hash: hash[:], TenantID: "acme", UserID: "u1", MaxUses: 1, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Enroll(ctx, hash[:], now, func(Enrollment) (Device, error) {
			return Device{ID: "d1", Name: "Laptop", Platform: "linux", CertSerial: "1"}, nil
		}); err != nil {
			t.Fatal(err)
		}
		ret := func(presented, next, code string, inWindow bool, at time.Time) (string, error) {
			return s.ReturnCert(ctx, CertReturn{Kind: ReturnDevice, TenantID: "acme", ID: "d1", Presented: presented, NewSerial: next, Now: at, InWindow: inWindow, CodeHash: code})
		}
		check := func(what, how string, err error, wantHow string, wantErr error) {
			t.Helper()
			if how != wantHow || !errors.Is(err, wantErr) {
				t.Fatalf("%s: %q %v, want %q %v", what, how, err, wantHow, wantErr)
			}
		}
		serials := func(cur, prev string) {
			t.Helper()
			if d, err := s.GetDevice(ctx, "d1"); err != nil || d.CertSerial != cur || d.PrevCertSerial != prev {
				t.Fatalf("serials %q %q (%v), want %q %q", d.CertSerial, d.PrevCertSerial, err, cur, prev)
			}
		}

		how, err := ret("1", "2", "", false, now)
		check("nothing allows it", how, err, "", ErrNotAllowed)
		serials("1", "") // a refused return changes nothing
		how, err = ret("9", "2", "", true, now)
		check("unknown serial", how, err, "", ErrConflict)
		how, err = ret("1", "2", "", true, now)
		check("window", how, err, ReturnByWindow, nil)
		serials("2", "1")
		if err := s.ForgetPrevDeviceSerial(ctx, "d1", "2"); err != nil {
			t.Fatal(err)
		}

		// Readmission: until its time, for one return that can be repeated for an hour.
		if err := s.Readmit(ctx, ReturnDevice, "other", "d1", now.Add(time.Hour)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("readmit in another tenant: %v", err)
		}
		if err := s.Readmit(ctx, ReturnDevice, "acme", "d1", now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		how, err = ret("2", "3", "", false, now.Add(time.Hour))
		check("readmission over", how, err, "", ErrNotAllowed)
		how, err = ret("2", "3", "", false, now)
		check("readmission", how, err, ReturnByReadmit, nil)
		how, err = ret("2", "4", "", false, now.Add(59*time.Minute))
		check("lost response", how, err, ReturnByRetry, nil)
		serials("4", "2")
		how, err = ret("2", "5", "", false, now.Add(time.Hour))
		check("lost response, too late", how, err, "", ErrNotAllowed)
		how, err = ret("4", "5", "", false, now)
		check("second return with one readmission", how, err, "", ErrNotAllowed)

		// Sign-in codes: for one device and purpose; a later one replaces the earlier.
		authAt := now.Add(-time.Minute)
		for _, h := range []string{"old", "new"} {
			if err := s.PutReauthCode(ctx, h, "d1", ReauthReturn, authAt, now.Add(5*time.Minute)); err != nil {
				t.Fatal(err)
			}
		}
		how, err = ret("4", "5", "old", false, now)
		check("replaced code", how, err, "", ErrNotAllowed)
		how, err = ret("4", "5", "new", false, now.Add(5*time.Minute))
		check("expired code", how, err, "", ErrNotAllowed)
		how, err = ret("4", "5", "new", false, now)
		check("code", how, err, ReturnBySignIn, nil)
		if d, _ := s.GetDevice(ctx, "d1"); !d.AuthAt.Equal(authAt) {
			t.Fatalf("auth_at %v, want %v", d.AuthAt, authAt)
		}
		if err := s.PutReauthCode(ctx, "step", "d1", ReauthStepUp, authAt, now.Add(5*time.Minute)); err != nil {
			t.Fatal(err)
		}
		how, err = ret("5", "6", "step", false, now)
		check("code for another purpose", how, err, "", ErrNotAllowed)

		// What administrators see, and its end.
		if err := s.NoteReturnAsked(ctx, ReturnDevice, "acme", "d1", now); err != nil {
			t.Fatal(err)
		}
		if err := s.DeleteStaleReturns(ctx, now.Add(89*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if st, err := s.ReturnStates(ctx, ReturnDevice, "acme"); err != nil || !st["d1"].AskedAt.Equal(now) {
			t.Fatalf("states %+v %v", st, err)
		}
		if err := s.DeleteStaleReturns(ctx, now.Add(90*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if st, err := s.ReturnStates(ctx, ReturnDevice, "acme"); err != nil || len(st) != 0 {
			t.Fatalf("stale states %+v %v", st, err)
		}

		if err := s.Readmit(ctx, ReturnDevice, "acme", "d1", now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := s.RevokeDevice(ctx, "acme", "d1"); err != nil {
			t.Fatal(err)
		}
		if st, err := s.ReturnState(ctx, ReturnDevice, "d1"); err != nil || st != (ReturnState{}) {
			t.Fatalf("state after the revocation: %+v %v", st, err)
		}
		how, err = ret("5", "6", "", true, now)
		check("revoked", how, err, "", ErrRevoked)
		if err := s.Readmit(ctx, ReturnDevice, "acme", "d1", now.Add(time.Hour)); !errors.Is(err, ErrRevoked) {
			t.Fatalf("readmit a revoked device: %v", err)
		}
	})
}

func TestReturnWindowDays(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		if err := s.CreateTenant(ctx, Tenant{ID: "acme", Name: "Acme"}); err != nil {
			t.Fatal(err)
		}
		if n, err := s.ReturnWindowDays(ctx, "acme"); err != nil || n != 30 {
			t.Fatalf("default %d %v", n, err)
		}
		if err := s.SetReturnWindowDays(ctx, "acme", 0); err != nil {
			t.Fatal(err)
		}
		if n, err := s.ReturnWindowDays(ctx, "acme"); err != nil || n != 0 {
			t.Fatalf("after the change %d %v", n, err)
		}
		if err := s.SetReturnWindowDays(ctx, "nope", 1); !errors.Is(err, ErrNotFound) {
			t.Fatalf("unknown tenant: %v", err)
		}
	})
}
