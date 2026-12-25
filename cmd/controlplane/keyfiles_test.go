package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/store"
)

func TestCheckKeyFiles(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name              string
		device, ca        bool
		haveSign, haveKEK bool
		ok                bool
	}{
		{name: "new installation", ok: true},
		{name: "initialised, both present", device: true, ca: true, haveSign: true, haveKEK: true, ok: true},
		{name: "signing key missing with devices", device: true, ca: true, haveKEK: true},
		{name: "key encryption key missing with sealed CAs", device: true, ca: true, haveSign: true},
		{name: "older than the key encryption key", device: true, haveSign: true, ok: true},
		{name: "no devices yet, signing key missing", ca: true, haveKEK: true, ok: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			st, err := store.Open(ctx, filepath.Join(dir, "cp.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			if err := st.CreateTenant(ctx, store.Tenant{ID: "acme", Name: "Acme"}); err != nil {
				t.Fatal(err)
			}
			if tc.ca {
				if err := st.InsertCA(ctx, pki.StoredCA{TenantID: "acme", Kind: pki.CAKindTenant, CertPEM: []byte("c"), SealedKey: []byte("k")}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.device {
				addDevice(ctx, t, st)
			}
			sign, kek := filepath.Join(dir, "snapshot.key"), filepath.Join(dir, "ca-kek.key")
			for p, have := range map[string]bool{sign: tc.haveSign, kek: tc.haveKEK} {
				if have {
					if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := checkKeyFiles(ctx, st, sign, kek); (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

func addDevice(ctx context.Context, t *testing.T, st *store.Store) {
	t.Helper()
	now, hash := time.Now(), []byte("0123456789abcdef0123456789abcdef")
	if err := st.CreateUser(ctx, store.User{ID: "u1", TenantID: "acme", Email: "u@acme", Name: "U"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateProvisioningKey(ctx, store.ProvisioningKey{Hash: hash, TenantID: "acme", UserID: "u1", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Enroll(ctx, hash, now, func(store.Enrollment) (store.Device, error) {
		return store.Device{ID: "d1", Name: "phone", Platform: "android", CertSerial: "1"}, nil
	}); err != nil {
		t.Fatal(err)
	}
}
