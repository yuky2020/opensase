package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/store"
)

// TestStoreRotateKEK runs `store rotate-kek` on a SQLite database (ADR-0062): afterwards
// only the new key opens the stored secret; the same key twice and a wrong current key
// are refused and change nothing.
func TestStoreRotateKEK(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db := filepath.Join(dir, "cp.db")
	oldPath, newPath, wrongPath := filepath.Join(dir, "old.key"), filepath.Join(dir, "new.key"), filepath.Join(dir, "wrong.key")
	oldKey, err := pki.LoadOrCreateKEK(oldPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pki.LoadOrCreateKEK(wrongPath); err != nil {
		t.Fatal(err)
	}
	sealer := func(k []byte) *pki.KeySealer {
		t.Helper()
		s, err := pki.NewKeySealer(k)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	st, err := store.Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	st.UseSealer(sealer(oldKey))
	if err := st.CreateTenant(ctx, store.Tenant{ID: "acme", Name: "Acme"}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutTenantOIDC(ctx, store.TenantOIDC{TenantID: "acme", Issuer: "https://idp.example", ClientID: "c", ClientSecret: "oidc-secret", GroupRoles: map[string]string{}, UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	secretWith := func(k []byte) (string, error) {
		t.Helper()
		st, err := store.Open(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		st.UseSealer(sealer(k))
		o, err := st.GetTenantOIDC(ctx, "acme")
		return o.ClientSecret, err
	}

	if err := storeRotateKEK(ctx, []string{"-db", db, "-kek", oldPath, "-new-kek", oldPath}); err == nil {
		t.Fatal("rotated to the same key")
	}
	if err := storeRotateKEK(ctx, []string{"-db", db, "-kek", wrongPath, "-new-kek", newPath}); err == nil {
		t.Fatal("rotated with a wrong current key")
	}
	if got, err := secretWith(oldKey); err != nil || got != "oidc-secret" {
		t.Fatalf("a refused rotation changed the database: %q %v", got, err)
	}
	if err := os.Remove(newPath); err != nil {
		t.Fatal(err)
	}

	if err := storeRotateKEK(ctx, []string{"-db", db, "-kek", oldPath, "-new-kek", newPath}); err != nil {
		t.Fatal(err)
	}
	newKey, err := os.ReadFile(newPath) //nolint:gosec // G304: test temp file
	if err != nil || len(newKey) != 32 || bytes.Equal(newKey, oldKey) {
		t.Fatalf("new key file: %d bytes, err %v", len(newKey), err)
	}
	if fi, err := os.Stat(newPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("new key file mode: %v %v", fi.Mode().Perm(), err)
	}
	if got, err := secretWith(newKey); err != nil || got != "oidc-secret" {
		t.Fatalf("new key: %q %v", got, err)
	}
	if _, err := secretWith(oldKey); err == nil {
		t.Fatal("the old key still opens the secret")
	}
}
