package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"
)

func sha256Bytes(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func seedLocalTenants(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	for _, tn := range []Tenant{
		{ID: "acme", Name: "Acme"},
		{ID: "beta", Name: "Beta"},
	} {
		if err := s.CreateTenant(ctx, tn); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []User{
		{ID: "u1", TenantID: "acme", Email: "u1@acme", Name: "U1"},
		{ID: "u2", TenantID: "acme", Email: "u2@acme", Name: "U2"},
		{ID: "u3", TenantID: "acme", Email: "u3@acme", Name: "U3"},
		{ID: "u4", TenantID: "acme", Email: "u4@acme", Name: "U4"},
		{ID: "ub1", TenantID: "beta", Email: "ub1@beta", Name: "UB1"},
	} {
		if err := s.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLocalAccountCreateGetList(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		seedLocalTenants(t, s)
		now := time.Unix(1_800_000_000, 0).UTC()

		createCases := []struct {
			name    string
			account LocalAccount
			wantErr error
		}{
			{
				name: "full account with setup token",
				account: LocalAccount{
					UserID:           "u2",
					TenantID:         "acme",
					PortalRole:       "admin",
					Devices:          true,
					AllowedCIDRs:     []string{"10.0.0.0/8", "2001:db8::/32"},
					AllowedCountries: []string{"IT", "DE"},
					SetupHash:        sha256Bytes("setup-u2"),
					SetupExpires:     now.Add(72 * time.Hour),
					CreatedAt:        now.Add(10 * time.Second),
					UpdatedAt:        now.Add(10 * time.Second),
				},
			},
			{
				name: "minimal account with nil slices and null setup hash",
				account: LocalAccount{
					UserID:     "u1",
					TenantID:   "acme",
					PortalRole: "viewer",
					CreatedAt:  now.Add(10 * time.Second),
				},
			},
			{
				name: "earlier created_at with null setup hash",
				account: LocalAccount{
					UserID:     "u3",
					TenantID:   "acme",
					PortalRole: "policy-editor",
					CreatedAt:  now,
					UpdatedAt:  now,
				},
			},
			{
				name: "other tenant account",
				account: LocalAccount{
					UserID:     "ub1",
					TenantID:   "beta",
					PortalRole: "admin",
					CreatedAt:  now,
				},
			},
			{
				name: "duplicate user_id",
				account: LocalAccount{
					UserID:   "u1",
					TenantID: "acme",
				},
				wantErr: ErrConflict,
			},
			{
				name: "duplicate setup_hash",
				account: LocalAccount{
					UserID:    "u4",
					TenantID:  "acme",
					SetupHash: sha256Bytes("setup-u2"),
				},
				wantErr: ErrConflict,
			},
			{
				name: "missing user fails foreign key",
				account: LocalAccount{
					UserID:   "ghost",
					TenantID: "acme",
				},
				wantErr: ErrNotFound,
			},
		}

		for _, tc := range createCases {
			t.Run("create/"+tc.name, func(t *testing.T) {
				err := s.CreateLocalAccount(ctx, tc.account)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("CreateLocalAccount = %v, want %v", err, tc.wantErr)
				}
			})
		}

		// GetLocalAccount and tenant isolation.
		getCases := []struct {
			name     string
			tenantID string
			userID   string
			wantErr  error
			wantRole string
		}{
			{name: "own tenant u2", tenantID: "acme", userID: "u2", wantRole: "admin"},
			{name: "own tenant u1", tenantID: "acme", userID: "u1", wantRole: "viewer"},
			{name: "other tenant rejected", tenantID: "beta", userID: "u2", wantErr: ErrNotFound},
			{name: "unknown user", tenantID: "acme", userID: "ghost", wantErr: ErrNotFound},
		}
		for _, tc := range getCases {
			t.Run("get/"+tc.name, func(t *testing.T) {
				got, err := s.GetLocalAccount(ctx, tc.tenantID, tc.userID)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("GetLocalAccount = %v, want %v", err, tc.wantErr)
				}
				if tc.wantErr != nil {
					return
				}
				if got.PortalRole != tc.wantRole {
					t.Fatalf("PortalRole = %q, want %q", got.PortalRole, tc.wantRole)
				}
			})
		}

		// Verify all fields on full account and minimal account.
		u2, err := s.LocalAccountByUser(ctx, "u2")
		if err != nil {
			t.Fatalf("LocalAccountByUser(u2): %v", err)
		}
		if u2.TenantID != "acme" || !u2.Devices || u2.Disabled ||
			!slices.Equal(u2.AllowedCIDRs, []string{"10.0.0.0/8", "2001:db8::/32"}) ||
			!slices.Equal(u2.AllowedCountries, []string{"IT", "DE"}) ||
			!bytes.Equal(u2.SetupHash, sha256Bytes("setup-u2")) ||
			!u2.SetupExpires.Equal(now.Add(72*time.Hour)) ||
			!u2.CreatedAt.Equal(now.Add(10*time.Second)) ||
			!u2.UpdatedAt.Equal(now.Add(10*time.Second)) ||
			!u2.LastLogin.IsZero() || !u2.LockedUntil.IsZero() ||
			u2.TOTPSecret != nil || u2.TOTPPending != nil {
			t.Fatalf("u2 mismatch: %+v", u2)
		}

		u1, err := s.LocalAccountByUser(ctx, "u1")
		if err != nil {
			t.Fatalf("LocalAccountByUser(u1): %v", err)
		}
		if u1.AllowedCIDRs == nil || len(u1.AllowedCIDRs) != 0 ||
			u1.AllowedCountries == nil || len(u1.AllowedCountries) != 0 ||
			u1.SetupHash != nil || !u1.SetupExpires.IsZero() || !u1.UpdatedAt.IsZero() {
			t.Fatalf("u1 defaults mismatch: %+v", u1)
		}
		if _, err := s.LocalAccountByUser(ctx, "ghost"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("LocalAccountByUser(ghost) = %v, want ErrNotFound", err)
		}

		// ListLocalAccounts orders by created_at, then user_id, and filters by tenant.
		listCases := []struct {
			name     string
			tenantID string
			wantIDs  []string
		}{
			{name: "acme ordered", tenantID: "acme", wantIDs: []string{"u3", "u1", "u2"}},
			{name: "beta isolated", tenantID: "beta", wantIDs: []string{"ub1"}},
			{name: "unknown tenant empty", tenantID: "ghost", wantIDs: []string{}},
		}
		for _, tc := range listCases {
			t.Run("list/"+tc.name, func(t *testing.T) {
				got, err := s.ListLocalAccounts(ctx, tc.tenantID)
				if err != nil {
					t.Fatalf("ListLocalAccounts: %v", err)
				}
				ids := make([]string, len(got))
				for i, a := range got {
					ids[i] = a.UserID
				}
				if !slices.Equal(ids, tc.wantIDs) {
					t.Fatalf("ids = %v, want %v", ids, tc.wantIDs)
				}
			})
		}
	})
}

func TestLocalAccountSetupFlow(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		seedLocalTenants(t, s)
		now := time.Unix(1_800_000_000, 0).UTC()
		exp := now.Add(72 * time.Hour)
		setupHash1 := sha256Bytes("setup-1")
		setupHash2 := sha256Bytes("setup-2")

		if err := s.CreateLocalAccount(ctx, LocalAccount{
			UserID:       "u1",
			TenantID:     "acme",
			PortalRole:   "admin",
			SetupHash:    setupHash1,
			SetupExpires: exp,
			CreatedAt:    now,
			UpdatedAt:    now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateLocalAccount(ctx, LocalAccount{
			UserID:       "u2",
			TenantID:     "acme",
			SetupHash:    setupHash2,
			SetupExpires: exp,
			CreatedAt:    now,
			UpdatedAt:    now,
		}); err != nil {
			t.Fatal(err)
		}

		// LocalAccountBySetupHash checks hash match and expiry boundary.
		lookupCases := []struct {
			name    string
			hash    []byte
			at      time.Time
			wantID  string
			wantErr error
		}{
			{name: "valid before expiry", hash: setupHash1, at: now, wantID: "u1"},
			{name: "valid one second before expiry", hash: setupHash1, at: exp.Add(-time.Second), wantID: "u1"},
			{name: "expired at boundary", hash: setupHash1, at: exp, wantErr: ErrNotFound},
			{name: "expired after boundary", hash: setupHash1, at: exp.Add(time.Second), wantErr: ErrNotFound},
			{name: "unknown hash", hash: sha256Bytes("unknown"), at: now, wantErr: ErrNotFound},
			{name: "nil hash", hash: nil, at: now, wantErr: ErrNotFound},
		}
		for _, tc := range lookupCases {
			t.Run("bySetupHash/"+tc.name, func(t *testing.T) {
				got, err := s.LocalAccountBySetupHash(ctx, tc.hash, tc.at)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("LocalAccountBySetupHash = %v, want %v", err, tc.wantErr)
				}
				if tc.wantErr == nil && got.UserID != tc.wantID {
					t.Fatalf("UserID = %q, want %q", got.UserID, tc.wantID)
				}
			})
		}

		// SetLocalPending stores and clears the pending TOTP seed.
		pending := []byte("sealed-pending-seed")
		if err := s.SetLocalPending(ctx, "ghost", pending); !errors.Is(err, ErrNotFound) {
			t.Fatalf("SetLocalPending(ghost) = %v, want ErrNotFound", err)
		}
		if err := s.SetLocalPending(ctx, "u1", pending); err != nil {
			t.Fatalf("SetLocalPending(u1): %v", err)
		}
		got, err := s.LocalAccountByUser(ctx, "u1")
		if err != nil || !bytes.Equal(got.TOTPPending, pending) {
			t.Fatalf("pending = %x, err = %v", got.TOTPPending, err)
		}

		// Record a failure before setup completion to verify CompleteLocalSetup clears it.
		if err := s.ReserveLocalAttempt(ctx, "u1", now, 1, 15*time.Minute); err != nil {
			t.Fatal(err)
		}

		// CompleteLocalSetup stores credentials and clears setup/pending/lockout state.
		secret := []byte("sealed-totp-secret")
		completedAt := now.Add(5 * time.Minute)
		if err := s.CompleteLocalSetup(ctx, "ghost", setupHash1, "pbkdf2$1$s$h", secret, 42, completedAt); !errors.Is(err, ErrNotFound) {
			t.Fatalf("CompleteLocalSetup(ghost) = %v, want ErrNotFound", err)
		}
		// Another account's link, or no link, does not complete u1's setup.
		for _, h := range [][]byte{setupHash2, nil} {
			if err := s.CompleteLocalSetup(ctx, "u1", h, "pbkdf2$1$s$h", secret, 42, completedAt); !errors.Is(err, ErrNotFound) {
				t.Fatalf("CompleteLocalSetup(u1, %x) = %v, want ErrNotFound", h, err)
			}
		}
		if err := s.CompleteLocalSetup(ctx, "u1", setupHash1, "pbkdf2$1$s$h", secret, 42, completedAt); err != nil {
			t.Fatalf("CompleteLocalSetup(u1): %v", err)
		}
		// The link works once.
		if err := s.CompleteLocalSetup(ctx, "u1", setupHash1, "pbkdf2$1$s$h", secret, 43, completedAt); !errors.Is(err, ErrNotFound) {
			t.Fatalf("CompleteLocalSetup twice = %v, want ErrNotFound", err)
		}
		got, err = s.LocalAccountByUser(ctx, "u1")
		if err != nil {
			t.Fatal(err)
		}
		if got.PasswordHash != "pbkdf2$1$s$h" || !bytes.Equal(got.TOTPSecret, secret) ||
			got.TOTPLastStep != 42 || got.TOTPPending != nil ||
			got.SetupHash != nil || !got.SetupExpires.IsZero() ||
			got.Failed != 0 || !got.LockedUntil.IsZero() ||
			!got.UpdatedAt.Equal(completedAt) {
			t.Fatalf("after CompleteLocalSetup: %+v", got)
		}
		if _, err := s.LocalAccountBySetupHash(ctx, setupHash1, now); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cleared setup hash still matched: %v", err)
		}

		// SetLocalSetup resets credentials and lockout state and sets a fresh setup token.
		if err := s.SetLocalPending(ctx, "u1", pending); err != nil {
			t.Fatal(err)
		}
		if err := s.ReserveLocalAttempt(ctx, "u1", completedAt, 1, 15*time.Minute); err != nil {
			t.Fatal(err)
		}
		resetAt := now.Add(time.Hour)
		resetExp := resetAt.Add(72 * time.Hour)
		resetHash := sha256Bytes("setup-reset")

		if err := s.SetLocalSetup(ctx, "ghost", resetHash, resetExp, resetAt); !errors.Is(err, ErrNotFound) {
			t.Fatalf("SetLocalSetup(ghost) = %v, want ErrNotFound", err)
		}
		if err := s.SetLocalSetup(ctx, "u1", setupHash2, resetExp, resetAt); !errors.Is(err, ErrConflict) {
			t.Fatalf("SetLocalSetup(colliding hash) = %v, want ErrConflict", err)
		}
		if err := s.SetLocalSetup(ctx, "u1", resetHash, resetExp, resetAt); err != nil {
			t.Fatalf("SetLocalSetup(u1): %v", err)
		}
		got, err = s.LocalAccountByUser(ctx, "u1")
		if err != nil {
			t.Fatal(err)
		}
		if got.PasswordHash != "" || got.TOTPSecret != nil || got.TOTPPending != nil ||
			got.TOTPLastStep != 0 || got.Failed != 0 || !got.LockedUntil.IsZero() ||
			!bytes.Equal(got.SetupHash, resetHash) || !got.SetupExpires.Equal(resetExp) ||
			!got.UpdatedAt.Equal(resetAt) {
			t.Fatalf("after SetLocalSetup: %+v", got)
		}
		byHash, err := s.LocalAccountBySetupHash(ctx, resetHash, resetAt)
		if err != nil || byHash.UserID != "u1" {
			t.Fatalf("LocalAccountBySetupHash(reset) = %+v, %v", byHash, err)
		}
	})
}

func TestLocalAccountUpdateDeleteAndCascade(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		seedLocalTenants(t, s)
		now := time.Unix(1_800_000_000, 0).UTC()
		secret := []byte("sealed-secret")

		for _, id := range []string{"u1", "u2"} {
			if err := s.CreateLocalAccount(ctx, LocalAccount{
				UserID:       id,
				TenantID:     "acme",
				PortalRole:   "viewer",
				PasswordHash: "hash-" + id,
				TOTPSecret:   secret,
				TOTPLastStep: 10,
				CreatedAt:    now,
				UpdatedAt:    now,
				LastLogin:    now,
			}); err != nil {
				t.Fatal(err)
			}
		}

		updateCases := []struct {
			name    string
			in      LocalAccount
			wantErr error
		}{
			{
				name: "update all settings",
				in: LocalAccount{
					UserID:           "u1",
					TenantID:         "acme",
					PortalRole:       "admin",
					Devices:          true,
					AllowedCIDRs:     []string{"192.0.2.0/24"},
					AllowedCountries: []string{"FR"},
					Disabled:         true,
					UpdatedAt:        now.Add(time.Minute),
				},
			},
			{
				name: "clear slices and re-enable",
				in: LocalAccount{
					UserID:           "u1",
					TenantID:         "acme",
					PortalRole:       "policy-editor",
					Devices:          false,
					AllowedCIDRs:     nil,
					AllowedCountries: nil,
					Disabled:         false,
					UpdatedAt:        now.Add(2 * time.Minute),
				},
			},
			{
				name: "wrong tenant rejected",
				in: LocalAccount{
					UserID:     "u1",
					TenantID:   "beta",
					PortalRole: "viewer",
					UpdatedAt:  now.Add(3 * time.Minute),
				},
				wantErr: ErrNotFound,
			},
			{
				name: "unknown user rejected",
				in: LocalAccount{
					UserID:     "ghost",
					TenantID:   "acme",
					PortalRole: "viewer",
					UpdatedAt:  now.Add(3 * time.Minute),
				},
				wantErr: ErrNotFound,
			},
		}

		for _, tc := range updateCases {
			t.Run("update/"+tc.name, func(t *testing.T) {
				err := s.UpdateLocalAccountSettings(ctx, tc.in)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("UpdateLocalAccountSettings = %v, want %v", err, tc.wantErr)
				}
				if tc.wantErr != nil {
					return
				}
				got, err := s.GetLocalAccount(ctx, tc.in.TenantID, tc.in.UserID)
				if err != nil {
					t.Fatal(err)
				}
				wantCIDRs := tc.in.AllowedCIDRs
				if wantCIDRs == nil {
					wantCIDRs = []string{}
				}
				wantCountries := tc.in.AllowedCountries
				if wantCountries == nil {
					wantCountries = []string{}
				}
				if got.PortalRole != tc.in.PortalRole || got.Devices != tc.in.Devices ||
					!slices.Equal(got.AllowedCIDRs, wantCIDRs) ||
					!slices.Equal(got.AllowedCountries, wantCountries) ||
					got.Disabled != tc.in.Disabled || !got.UpdatedAt.Equal(tc.in.UpdatedAt) {
					t.Fatalf("settings mismatch: got %+v", got)
				}
				// Credentials and login metadata must be preserved.
				if got.PasswordHash != "hash-u1" || !bytes.Equal(got.TOTPSecret, secret) ||
					got.TOTPLastStep != 10 || !got.CreatedAt.Equal(now) || !got.LastLogin.Equal(now) {
					t.Fatalf("credentials altered by settings update: %+v", got)
				}
			})
		}

		// DeleteLocalAccount enforces tenant isolation and returns ErrNotFound when absent.
		deleteCases := []struct {
			name     string
			tenantID string
			userID   string
			wantErr  error
		}{
			{name: "wrong tenant", tenantID: "beta", userID: "u1", wantErr: ErrNotFound},
			{name: "unknown user", tenantID: "acme", userID: "ghost", wantErr: ErrNotFound},
			{name: "own tenant", tenantID: "acme", userID: "u1"},
			{name: "already deleted", tenantID: "acme", userID: "u1", wantErr: ErrNotFound},
		}
		for _, tc := range deleteCases {
			t.Run("delete/"+tc.name, func(t *testing.T) {
				err := s.DeleteLocalAccount(ctx, tc.tenantID, tc.userID)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("DeleteLocalAccount = %v, want %v", err, tc.wantErr)
				}
			})
		}
		if _, err := s.LocalAccountByUser(ctx, "u1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("deleted account still found: %v", err)
		}

		// Deleting the parent user cascades to local_accounts.
		if _, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, "u2"); err != nil {
			t.Fatalf("delete user u2: %v", err)
		}
		if _, err := s.LocalAccountByUser(ctx, "u2"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("local account survived user deletion: %v", err)
		}
	})
}

func TestLocalAccountFailuresLockoutAndSuccess(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		seedLocalTenants(t, s)
		base := time.Unix(1_800_000_000, 0).UTC()
		const maxFailures = 5
		const lockDur = 15 * time.Minute

		if err := s.CreateLocalAccount(ctx, LocalAccount{
			UserID:    "u1",
			TenantID:  "acme",
			CreatedAt: base,
			UpdatedAt: base,
		}); err != nil {
			t.Fatal(err)
		}

		if err := s.ReserveLocalAttempt(ctx, "ghost", base, maxFailures, lockDur); !errors.Is(err, ErrNotFound) {
			t.Fatalf("ReserveLocalAttempt(ghost) = %v, want ErrNotFound", err)
		}
		if err := s.RecordLocalSuccess(ctx, "ghost", 1, base); !errors.Is(err, ErrNotFound) {
			t.Fatalf("RecordLocalSuccess(ghost) = %v, want ErrNotFound", err)
		}

		failCases := []struct {
			name       string
			at         time.Time
			wantFailed int
			wantLocked time.Time
		}{
			{name: "failure 1", at: base.Add(1 * time.Second), wantFailed: 1},
			{name: "failure 2", at: base.Add(2 * time.Second), wantFailed: 2},
			{name: "failure 3", at: base.Add(3 * time.Second), wantFailed: 3},
			{name: "failure 4", at: base.Add(4 * time.Second), wantFailed: 4},
			{name: "failure 5 triggers lockout", at: base.Add(5 * time.Second), wantFailed: 0, wantLocked: base.Add(5*time.Second + lockDur)},
		}
		for _, tc := range failCases {
			t.Run(tc.name, func(t *testing.T) {
				if err := s.ReserveLocalAttempt(ctx, "u1", tc.at, maxFailures, lockDur); err != nil {
					t.Fatalf("ReserveLocalAttempt: %v", err)
				}
				got, err := s.LocalAccountByUser(ctx, "u1")
				if err != nil {
					t.Fatal(err)
				}
				if got.Failed != tc.wantFailed || !got.LockedUntil.Equal(tc.wantLocked) {
					t.Fatalf("got failed=%d locked=%v, want failed=%d locked=%v",
						got.Failed, got.LockedUntil, tc.wantFailed, tc.wantLocked)
				}
			})
		}

		// A locked account grants no attempt; it does again when the lock ends.
		if err := s.ReserveLocalAttempt(ctx, "u1", base.Add(6*time.Second), maxFailures, lockDur); !errors.Is(err, ErrNotFound) {
			t.Fatalf("attempt while locked = %v, want ErrNotFound", err)
		}
		if err := s.ReserveLocalAttempt(ctx, "u1", base.Add(5*time.Second+lockDur), maxFailures, lockDur); err != nil {
			t.Fatalf("attempt after the lock: %v", err)
		}

		// RecordLocalSuccess resets failures and lockout and records step and last login.
		loginAt := base.Add(time.Hour)
		if err := s.RecordLocalSuccess(ctx, "u1", 99, loginAt); err != nil {
			t.Fatalf("RecordLocalSuccess: %v", err)
		}
		got, err := s.LocalAccountByUser(ctx, "u1")
		if err != nil {
			t.Fatal(err)
		}
		if got.Failed != 0 || !got.LockedUntil.IsZero() || got.TOTPLastStep != 99 || !got.LastLogin.Equal(loginAt) {
			t.Fatalf("after RecordLocalSuccess: %+v", got)
		}
		// A step at or before the last accepted one is refused: a code works once.
		for _, step := range []int64{99, 98} {
			if err := s.RecordLocalSuccess(ctx, "u1", step, loginAt); !errors.Is(err, ErrNotFound) {
				t.Fatalf("RecordLocalSuccess(step %d) = %v, want ErrNotFound", step, err)
			}
		}
	})
}

func TestTenantHasLocalDeviceUsers(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		seedLocalTenants(t, s)
		now := time.Unix(1_800_000_000, 0).UTC()

		steps := []struct {
			name     string
			setup    func(t *testing.T)
			wantAcme bool
			wantBeta bool
		}{
			{
				name:     "no local accounts",
				setup:    func(t *testing.T) {},
				wantAcme: false,
				wantBeta: false,
			},
			{
				name: "account without devices permission",
				setup: func(t *testing.T) {
					if err := s.CreateLocalAccount(ctx, LocalAccount{
						UserID: "u1", TenantID: "acme", Devices: false, Disabled: false, CreatedAt: now,
					}); err != nil {
						t.Fatal(err)
					}
				},
				wantAcme: false,
				wantBeta: false,
			},
			{
				name: "disabled account with devices permission",
				setup: func(t *testing.T) {
					if err := s.CreateLocalAccount(ctx, LocalAccount{
						UserID: "u2", TenantID: "acme", Devices: true, Disabled: true, CreatedAt: now,
					}); err != nil {
						t.Fatal(err)
					}
				},
				wantAcme: false,
				wantBeta: false,
			},
			{
				name: "enabled account with devices permission in acme only",
				setup: func(t *testing.T) {
					if err := s.CreateLocalAccount(ctx, LocalAccount{
						UserID: "u3", TenantID: "acme", Devices: true, Disabled: false, CreatedAt: now,
					}); err != nil {
						t.Fatal(err)
					}
				},
				wantAcme: true,
				wantBeta: false,
			},
			{
				name: "disabling the device user turns flag back off",
				setup: func(t *testing.T) {
					if err := s.UpdateLocalAccountSettings(ctx, LocalAccount{
						UserID: "u3", TenantID: "acme", Devices: true, Disabled: true, UpdatedAt: now.Add(time.Minute),
					}); err != nil {
						t.Fatal(err)
					}
				},
				wantAcme: false,
				wantBeta: false,
			},
		}

		for _, tc := range steps {
			t.Run(tc.name, func(t *testing.T) {
				tc.setup(t)
				gotAcme, err := s.TenantHasLocalDeviceUsers(ctx, "acme")
				if err != nil || gotAcme != tc.wantAcme {
					t.Fatalf("acme = (%v, %v), want %v", gotAcme, err, tc.wantAcme)
				}
				gotBeta, err := s.TenantHasLocalDeviceUsers(ctx, "beta")
				if err != nil || gotBeta != tc.wantBeta {
					t.Fatalf("beta = (%v, %v), want %v", gotBeta, err, tc.wantBeta)
				}
			})
		}
	})
}

func TestLocalSessionsAndAdminTokenLocalUserID(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		seedLocalTenants(t, s)
		now := time.Unix(1_800_000_000, 0).UTC()
		exp := now.Add(time.Hour)

		tokens := []AdminToken{
			{ID: "tok-manual", TenantID: "acme", Name: "manual", Hash: sha256Bytes("manual"), CreatedAt: now, ExpiresAt: exp, Role: "admin"},
			{ID: "tok-u1-a", TenantID: "acme", Name: "u1-a", Hash: sha256Bytes("u1-a"), CreatedAt: now.Add(time.Second), ExpiresAt: exp, Role: "admin", LocalUserID: "u1"},
			{ID: "tok-u1-b", TenantID: "acme", Name: "u1-b", Hash: sha256Bytes("u1-b"), CreatedAt: now.Add(2 * time.Second), ExpiresAt: exp, Role: "viewer", LocalUserID: "u1"},
			{ID: "tok-u2", TenantID: "acme", Name: "u2", Hash: sha256Bytes("u2"), CreatedAt: now.Add(3 * time.Second), ExpiresAt: exp, Role: "policy-editor", LocalUserID: "u2"},
		}
		for _, tok := range tokens {
			if err := s.CreateAdminToken(ctx, tok); err != nil {
				t.Fatalf("CreateAdminToken(%s): %v", tok.ID, err)
			}
		}

		// LocalUserID round-trips through AuthAdminToken and ListAdminTokens.
		for _, tok := range tokens {
			got, err := s.AuthAdminToken(ctx, tok.Hash, now)
			if err != nil {
				t.Fatalf("AuthAdminToken(%s): %v", tok.ID, err)
			}
			if got.ID != tok.ID || got.LocalUserID != tok.LocalUserID || got.Role != tok.Role {
				t.Fatalf("AuthAdminToken(%s) = %+v, want LocalUserID=%q Role=%q", tok.ID, got, tok.LocalUserID, tok.Role)
			}
		}
		listed, err := s.ListAdminTokens(ctx, "acme")
		if err != nil {
			t.Fatalf("ListAdminTokens: %v", err)
		}
		byID := make(map[string]AdminToken, len(listed))
		for _, tok := range listed {
			byID[tok.ID] = tok
		}
		for _, want := range tokens {
			got, ok := byID[want.ID]
			if !ok || got.LocalUserID != want.LocalUserID {
				t.Fatalf("ListAdminTokens[%s] = %+v (ok=%v), want LocalUserID=%q", want.ID, got, ok, want.LocalUserID)
			}
		}

		// Revoking for an empty user ID or a user with no sessions is a no-op.
		if err := s.RevokeLocalSessions(ctx, ""); err != nil {
			t.Fatalf("RevokeLocalSessions(empty): %v", err)
		}
		if err := s.RevokeLocalSessions(ctx, "u3"); err != nil {
			t.Fatalf("RevokeLocalSessions(u3): %v", err)
		}

		// RevokeLocalSessions revokes only u1's tokens.
		if err := s.RevokeLocalSessions(ctx, "u1"); err != nil {
			t.Fatalf("RevokeLocalSessions(u1): %v", err)
		}

		afterCases := []struct {
			id          string
			hash        []byte
			wantRevoked bool
		}{
			{id: "tok-manual", hash: sha256Bytes("manual"), wantRevoked: false},
			{id: "tok-u1-a", hash: sha256Bytes("u1-a"), wantRevoked: true},
			{id: "tok-u1-b", hash: sha256Bytes("u1-b"), wantRevoked: true},
			{id: "tok-u2", hash: sha256Bytes("u2"), wantRevoked: false},
		}
		for _, tc := range afterCases {
			t.Run("afterRevoke/"+tc.id, func(t *testing.T) {
				_, err := s.AuthAdminToken(ctx, tc.hash, now.Add(time.Minute))
				if tc.wantRevoked {
					if !errors.Is(err, ErrNotFound) {
						t.Fatalf("AuthAdminToken(%s) = %v, want ErrNotFound", tc.id, err)
					}
					return
				}
				if err != nil {
					t.Fatalf("AuthAdminToken(%s) unexpected error: %v", tc.id, err)
				}
			})
		}
	})
}
