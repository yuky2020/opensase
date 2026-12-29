package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
)

// fakeSealer XORs plaintext with key and appends a delimiter and aad so OpenSecret checks
// both key and AAD binding without real cryptography.
type fakeSealer struct {
	key byte
}

func (f fakeSealer) SealSecret(aad string, pt []byte) ([]byte, error) {
	if f.key == 0 {
		return nil, errors.New("fakeSealer: zero key")
	}
	out := make([]byte, len(pt)+1+len(aad))
	for i, b := range pt {
		out[i] = b ^ f.key
	}
	out[len(pt)] = 0x00 ^ f.key
	for i := 0; i < len(aad); i++ {
		out[len(pt)+1+i] = aad[i] ^ f.key
	}
	return out, nil
}

func (f fakeSealer) OpenSecret(aad string, ct []byte) ([]byte, error) {
	if f.key == 0 {
		return nil, errors.New("fakeSealer: zero key")
	}
	if len(ct) < 1+len(aad) {
		return nil, errors.New("fakeSealer: ciphertext too short")
	}
	plain := make([]byte, len(ct))
	for i, b := range ct {
		plain[i] = b ^ f.key
	}
	sep := len(plain) - 1 - len(aad)
	if plain[sep] != 0x00 || string(plain[sep+1:]) != aad {
		return nil, errors.New("fakeSealer: wrong key or aad")
	}
	return plain[:sep], nil
}

func TestSealRoundTripAndNoSealer(t *testing.T) {
	cases := []struct {
		name       string
		sealer     Sealer
		wantSealed bool
	}{
		{name: "with sealer", sealer: fakeSealer{key: 0x5a}, wantSealed: true},
		{name: "no sealer", sealer: nil, wantSealed: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runOnBothEngines(t, func(t *testing.T, s *Store) {
				ctx := context.Background()
				now := time.Unix(1_800_000_000, 0).UTC()
				s.UseSealer(tc.sealer)

				for _, tn := range []Tenant{
					{ID: "acme", Name: "Acme"},
					{ID: "empty", Name: "Empty"},
				} {
					if err := s.CreateTenant(ctx, tn); err != nil {
						t.Fatal(err)
					}
				}

				// OIDC client_secret round trip.
				const oidcSecret = "oidc-client-secret-value"
				if err := s.PutTenantOIDC(ctx, TenantOIDC{
					TenantID:     "acme",
					Issuer:       "https://idp.example.com",
					ClientID:     "client-1",
					ClientSecret: oidcSecret,
					GroupRoles:   map[string]string{"admins": "admin"},
					UpdatedAt:    now,
				}); err != nil {
					t.Fatalf("PutTenantOIDC: %v", err)
				}
				gotOIDC, err := s.GetTenantOIDC(ctx, "acme")
				if err != nil {
					t.Fatalf("GetTenantOIDC: %v", err)
				}
				if gotOIDC.ClientSecret != oidcSecret {
					t.Fatalf("OIDC ClientSecret = %q, want %q", gotOIDC.ClientSecret, oidcSecret)
				}
				var rawOIDC string
				if err := s.db.QueryRowContext(ctx, `SELECT client_secret FROM tenant_oidc WHERE tenant_id = ?`, "acme").Scan(&rawOIDC); err != nil {
					t.Fatal(err)
				}
				checkRawText(t, "tenant_oidc.client_secret", rawOIDC, oidcSecret, tc.wantSealed)

				// Empty OIDC secret stays empty in storage.
				if err := s.PutTenantOIDC(ctx, TenantOIDC{
					TenantID:  "empty",
					Issuer:    "https://idp.example.com",
					ClientID:  "public-client",
					UpdatedAt: now,
				}); err != nil {
					t.Fatalf("PutTenantOIDC(empty): %v", err)
				}
				var rawEmptyOIDC string
				if err := s.db.QueryRowContext(ctx, `SELECT client_secret FROM tenant_oidc WHERE tenant_id = ?`, "empty").Scan(&rawEmptyOIDC); err != nil {
					t.Fatal(err)
				}
				if rawEmptyOIDC != "" {
					t.Fatalf("empty client_secret stored as %q, want empty", rawEmptyOIDC)
				}

				// SAML sp_key round trip.
				samlKey := []byte("-----BEGIN PRIVATE KEY-----\nsaml-secret-bytes\n-----END PRIVATE KEY-----")
				if err := s.PutTenantSAML(ctx, TenantSAML{
					TenantID:       "acme",
					IDPMetadata:    "<EntityDescriptor/>",
					GroupAttribute: "groups",
					GroupRoles:     map[string]string{"admins": "admin"},
					SPKey:          samlKey,
					SPCert:         []byte("cert-pem"),
					UpdatedAt:      now,
				}); err != nil {
					t.Fatalf("PutTenantSAML: %v", err)
				}
				gotSAML, err := s.GetTenantSAML(ctx, "acme")
				if err != nil {
					t.Fatalf("GetTenantSAML: %v", err)
				}
				if !bytes.Equal(gotSAML.SPKey, samlKey) {
					t.Fatalf("SAML SPKey mismatch")
				}
				var rawSAMLKey []byte
				if err := s.db.QueryRowContext(ctx, `SELECT sp_key FROM tenant_saml WHERE tenant_id = ?`, "acme").Scan(&rawSAMLKey); err != nil {
					t.Fatal(err)
				}
				checkRawBytes(t, "tenant_saml.sp_key", rawSAMLKey, samlKey, tc.wantSealed)

				// Export destination Create, Get, List, ListEnabled and Update round trip.
				const (
					auth1    = "Bearer export-auth-1"
					signing1 = "export-signing-secret-1"
					auth2    = "Bearer export-auth-2"
					signing2 = "export-signing-secret-2"
				)
				dest := ExportDestination{
					ID:            "exp_1",
					TenantID:      "acme",
					Name:          "SIEM",
					Kind:          api.ExportKindWebhook,
					Streams:       []string{api.ExportStreamFlows},
					Enabled:       true,
					URL:           "https://siem.example/events",
					Authorization: auth1,
					SigningSecret: signing1,
					CreatedAt:     now,
					UpdatedAt:     now,
				}
				if err := s.CreateExportDestination(ctx, dest); err != nil {
					t.Fatalf("CreateExportDestination: %v", err)
				}
				checkExportRead := func(wantAuth, wantSigning string) {
					t.Helper()
					got, err := s.GetExportDestination(ctx, "acme", "exp_1")
					if err != nil {
						t.Fatalf("GetExportDestination: %v", err)
					}
					if got.Authorization != wantAuth || got.SigningSecret != wantSigning {
						t.Fatalf("GetExportDestination secrets = (%q, %q), want (%q, %q)", got.Authorization, got.SigningSecret, wantAuth, wantSigning)
					}
					list, err := s.ListExportDestinations(ctx, "acme")
					if err != nil || len(list) != 1 || list[0].Authorization != wantAuth || list[0].SigningSecret != wantSigning {
						t.Fatalf("ListExportDestinations = (%+v, %v)", list, err)
					}
					enabled, err := s.ListEnabledExportDestinations(ctx)
					if err != nil || len(enabled) != 1 || enabled[0].Authorization != wantAuth || enabled[0].SigningSecret != wantSigning {
						t.Fatalf("ListEnabledExportDestinations = (%+v, %v)", enabled, err)
					}
					var rawAuth, rawSigning string
					if err := s.db.QueryRowContext(ctx, `SELECT auth_header, signing_secret FROM export_destinations WHERE id = ?`, "exp_1").Scan(&rawAuth, &rawSigning); err != nil {
						t.Fatal(err)
					}
					checkRawText(t, "export_destinations.auth_header", rawAuth, wantAuth, tc.wantSealed)
					checkRawText(t, "export_destinations.signing_secret", rawSigning, wantSigning, tc.wantSealed)
				}
				checkExportRead(auth1, signing1)

				// Update with new plaintext must not double-seal.
				dest.Authorization = auth2
				dest.SigningSecret = signing2
				dest.UpdatedAt = now.Add(time.Minute)
				if err := s.UpdateExportDestination(ctx, dest); err != nil {
					t.Fatalf("UpdateExportDestination: %v", err)
				}
				checkExportRead(auth2, signing2)

				// Export destination with empty secrets stays empty.
				if err := s.CreateExportDestination(ctx, ExportDestination{
					ID:        "exp_empty",
					TenantID:  "empty",
					Name:      "No Secrets",
					Kind:      api.ExportKindWebhook,
					Streams:   []string{api.ExportStreamFlows},
					Enabled:   false,
					URL:       "https://siem.example/open",
					CreatedAt: now,
					UpdatedAt: now,
				}); err != nil {
					t.Fatalf("CreateExportDestination(empty): %v", err)
				}
				var rawEmptyAuth, rawEmptySigning string
				if err := s.db.QueryRowContext(ctx, `SELECT auth_header, signing_secret FROM export_destinations WHERE id = ?`, "exp_empty").Scan(&rawEmptyAuth, &rawEmptySigning); err != nil {
					t.Fatal(err)
				}
				if rawEmptyAuth != "" || rawEmptySigning != "" {
					t.Fatalf("empty export secrets stored as (%q, %q), want empty", rawEmptyAuth, rawEmptySigning)
				}
			})
		})
	}
}

func checkRawText(t *testing.T, col, raw, pt string, wantSealed bool) {
	t.Helper()
	if wantSealed {
		if !strings.HasPrefix(raw, sealedPrefix) {
			t.Fatalf("%s = %q, want prefix %q", col, raw, sealedPrefix)
		}
		if strings.Contains(raw, pt) {
			t.Fatalf("%s contains plaintext", col)
		}
		return
	}
	if raw != pt {
		t.Fatalf("%s = %q, want plaintext %q", col, raw, pt)
	}
}

func checkRawBytes(t *testing.T, col string, raw, pt []byte, wantSealed bool) {
	t.Helper()
	if wantSealed {
		if !bytes.HasPrefix(raw, []byte(sealedPrefix)) {
			t.Fatalf("%s does not start with %q", col, sealedPrefix)
		}
		if bytes.Contains(raw, pt) {
			t.Fatalf("%s contains plaintext", col)
		}
		return
	}
	if !bytes.Equal(raw, pt) {
		t.Fatalf("%s != plaintext", col)
	}
}

func TestSealLegacySecrets(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		now := time.Unix(1_800_000_000, 0).UTC()

		for _, tn := range []Tenant{
			{ID: "acme", Name: "Acme"},
			{ID: "beta", Name: "Beta"},
		} {
			if err := s.CreateTenant(ctx, tn); err != nil {
				t.Fatal(err)
			}
		}

		// Write legacy plaintext rows without a sealer.
		const (
			oidcPlain  = "legacy-oidc-secret"
			authPlain1 = "Bearer legacy-auth-1"
			signPlain1 = "legacy-signing-1"
			authPlain2 = "Bearer legacy-auth-2"
		)
		samlPlain := []byte("legacy-saml-private-key")

		if err := s.PutTenantOIDC(ctx, TenantOIDC{
			TenantID:     "acme",
			Issuer:       "https://idp.acme.example",
			ClientID:     "c1",
			ClientSecret: oidcPlain,
			UpdatedAt:    now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.PutTenantOIDC(ctx, TenantOIDC{
			TenantID:  "beta",
			Issuer:    "https://idp.beta.example",
			ClientID:  "c2",
			UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.PutTenantSAML(ctx, TenantSAML{
			TenantID:       "acme",
			IDPMetadata:    "<EntityDescriptor/>",
			GroupAttribute: "groups",
			SPKey:          samlPlain,
			SPCert:         []byte("cert"),
			UpdatedAt:      now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateExportDestination(ctx, ExportDestination{
			ID:            "exp_1",
			TenantID:      "acme",
			Name:          "D1",
			Kind:          api.ExportKindWebhook,
			Streams:       []string{api.ExportStreamFlows},
			Enabled:       true,
			URL:           "https://siem.example/1",
			Authorization: authPlain1,
			SigningSecret: signPlain1,
			CreatedAt:     now,
			UpdatedAt:     now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateExportDestination(ctx, ExportDestination{
			ID:            "exp_2",
			TenantID:      "beta",
			Name:          "D2",
			Kind:          api.ExportKindWebhook,
			Streams:       []string{api.ExportStreamFlows},
			Enabled:       true,
			URL:           "https://siem.example/2",
			Authorization: authPlain2,
			CreatedAt:     now,
			UpdatedAt:     now,
		}); err != nil {
			t.Fatal(err)
		}

		// With nil sealer, SealLegacySecrets is a no-op.
		if n, err := s.SealLegacySecrets(ctx); err != nil || n != 0 {
			t.Fatalf("SealLegacySecrets(nil) = (%d, %v), want (0, nil)", n, err)
		}

		// Enable sealer and migrate legacy rows.
		s.UseSealer(fakeSealer{key: 0x5a})
		n, err := s.SealLegacySecrets(ctx)
		if err != nil {
			t.Fatalf("SealLegacySecrets: %v", err)
		}
		if n != 5 {
			t.Fatalf("SealLegacySecrets count = %d, want 5", n)
		}

		// Second call is idempotent and seals nothing.
		if n2, err := s.SealLegacySecrets(ctx); err != nil || n2 != 0 {
			t.Fatalf("second SealLegacySecrets = (%d, %v), want (0, nil)", n2, err)
		}

		// Raw columns are sealed and empty columns remain empty.
		var rawOIDC, rawEmptyOIDC, rawAuth1, rawSign1, rawAuth2, rawEmptySign2 string
		var rawSAML []byte
		if err := s.db.QueryRowContext(ctx, `SELECT client_secret FROM tenant_oidc WHERE tenant_id = ?`, "acme").Scan(&rawOIDC); err != nil {
			t.Fatal(err)
		}
		if err := s.db.QueryRowContext(ctx, `SELECT client_secret FROM tenant_oidc WHERE tenant_id = ?`, "beta").Scan(&rawEmptyOIDC); err != nil {
			t.Fatal(err)
		}
		if err := s.db.QueryRowContext(ctx, `SELECT sp_key FROM tenant_saml WHERE tenant_id = ?`, "acme").Scan(&rawSAML); err != nil {
			t.Fatal(err)
		}
		if err := s.db.QueryRowContext(ctx, `SELECT auth_header, signing_secret FROM export_destinations WHERE id = ?`, "exp_1").Scan(&rawAuth1, &rawSign1); err != nil {
			t.Fatal(err)
		}
		if err := s.db.QueryRowContext(ctx, `SELECT auth_header, signing_secret FROM export_destinations WHERE id = ?`, "exp_2").Scan(&rawAuth2, &rawEmptySign2); err != nil {
			t.Fatal(err)
		}
		checkRawText(t, "oidc", rawOIDC, oidcPlain, true)
		if rawEmptyOIDC != "" {
			t.Fatalf("empty oidc secret became %q", rawEmptyOIDC)
		}
		checkRawBytes(t, "saml", rawSAML, samlPlain, true)
		checkRawText(t, "exp_1.auth", rawAuth1, authPlain1, true)
		checkRawText(t, "exp_1.signing", rawSign1, signPlain1, true)
		checkRawText(t, "exp_2.auth", rawAuth2, authPlain2, true)
		if rawEmptySign2 != "" {
			t.Fatalf("empty signing_secret became %q", rawEmptySign2)
		}

		// Reads return original plaintext.
		if got, err := s.GetTenantOIDC(ctx, "acme"); err != nil || got.ClientSecret != oidcPlain {
			t.Fatalf("GetTenantOIDC = (%q, %v)", got.ClientSecret, err)
		}
		if got, err := s.GetTenantSAML(ctx, "acme"); err != nil || !bytes.Equal(got.SPKey, samlPlain) {
			t.Fatalf("GetTenantSAML err = %v", err)
		}
		if got, err := s.GetExportDestination(ctx, "acme", "exp_1"); err != nil || got.Authorization != authPlain1 || got.SigningSecret != signPlain1 {
			t.Fatalf("GetExportDestination(exp_1) = (%q, %q, %v)", got.Authorization, got.SigningSecret, err)
		}
		if got, err := s.GetExportDestination(ctx, "beta", "exp_2"); err != nil || got.Authorization != authPlain2 || got.SigningSecret != "" {
			t.Fatalf("GetExportDestination(exp_2) = (%q, %q, %v)", got.Authorization, got.SigningSecret, err)
		}
	})
}

func TestSealAADBinding(t *testing.T) {
	cases := []struct {
		name   string
		tamper func(t *testing.T, ctx context.Context, s *Store) (secret, sealed string)
		read   func(ctx context.Context, s *Store) error
	}{
		{
			name: "oidc secret copied across tenants",
			tamper: func(t *testing.T, ctx context.Context, s *Store) (string, string) {
				var raw string
				if err := s.db.QueryRowContext(ctx, `SELECT client_secret FROM tenant_oidc WHERE tenant_id = ?`, "acme").Scan(&raw); err != nil {
					t.Fatal(err)
				}
				if _, err := s.db.ExecContext(ctx, `UPDATE tenant_oidc SET client_secret = ? WHERE tenant_id = ?`, raw, "beta"); err != nil {
					t.Fatal(err)
				}
				return "acme-oidc-secret", raw
			},
			read: func(ctx context.Context, s *Store) error {
				_, err := s.GetTenantOIDC(ctx, "beta")
				return err
			},
		},
		{
			name: "saml sp_key copied across tenants",
			tamper: func(t *testing.T, ctx context.Context, s *Store) (string, string) {
				var raw []byte
				if err := s.db.QueryRowContext(ctx, `SELECT sp_key FROM tenant_saml WHERE tenant_id = ?`, "acme").Scan(&raw); err != nil {
					t.Fatal(err)
				}
				if _, err := s.db.ExecContext(ctx, `UPDATE tenant_saml SET sp_key = ? WHERE tenant_id = ?`, raw, "beta"); err != nil {
					t.Fatal(err)
				}
				return "acme-saml-key", string(raw)
			},
			read: func(ctx context.Context, s *Store) error {
				_, err := s.GetTenantSAML(ctx, "beta")
				return err
			},
		},
		{
			name: "export auth_header copied across destinations",
			tamper: func(t *testing.T, ctx context.Context, s *Store) (string, string) {
				var raw string
				if err := s.db.QueryRowContext(ctx, `SELECT auth_header FROM export_destinations WHERE id = ?`, "exp_acme").Scan(&raw); err != nil {
					t.Fatal(err)
				}
				if _, err := s.db.ExecContext(ctx, `UPDATE export_destinations SET auth_header = ? WHERE id = ?`, raw, "exp_beta"); err != nil {
					t.Fatal(err)
				}
				return "Bearer acme-auth", raw
			},
			read: func(ctx context.Context, s *Store) error {
				_, err := s.GetExportDestination(ctx, "beta", "exp_beta")
				return err
			},
		},
		{
			name: "export signing_secret copied across destinations",
			tamper: func(t *testing.T, ctx context.Context, s *Store) (string, string) {
				var raw string
				if err := s.db.QueryRowContext(ctx, `SELECT signing_secret FROM export_destinations WHERE id = ?`, "exp_acme").Scan(&raw); err != nil {
					t.Fatal(err)
				}
				if _, err := s.db.ExecContext(ctx, `UPDATE export_destinations SET signing_secret = ? WHERE id = ?`, raw, "exp_beta"); err != nil {
					t.Fatal(err)
				}
				return "acme-signing", raw
			},
			read: func(ctx context.Context, s *Store) error {
				_, err := s.GetExportDestination(ctx, "beta", "exp_beta")
				return err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runOnBothEngines(t, func(t *testing.T, s *Store) {
				ctx := context.Background()
				now := time.Unix(1_800_000_000, 0).UTC()
				s.UseSealer(fakeSealer{key: 0x5a})

				for _, tn := range []Tenant{
					{ID: "acme", Name: "Acme"},
					{ID: "beta", Name: "Beta"},
				} {
					if err := s.CreateTenant(ctx, tn); err != nil {
						t.Fatal(err)
					}
				}
				if err := s.PutTenantOIDC(ctx, TenantOIDC{TenantID: "acme", Issuer: "https://a", ClientID: "a", ClientSecret: "acme-oidc-secret", UpdatedAt: now}); err != nil {
					t.Fatal(err)
				}
				if err := s.PutTenantOIDC(ctx, TenantOIDC{TenantID: "beta", Issuer: "https://b", ClientID: "b", ClientSecret: "beta-oidc-secret", UpdatedAt: now}); err != nil {
					t.Fatal(err)
				}
				if err := s.PutTenantSAML(ctx, TenantSAML{TenantID: "acme", IDPMetadata: "<a/>", GroupAttribute: "g", SPKey: []byte("acme-saml-key"), SPCert: []byte("c"), UpdatedAt: now}); err != nil {
					t.Fatal(err)
				}
				if err := s.PutTenantSAML(ctx, TenantSAML{TenantID: "beta", IDPMetadata: "<b/>", GroupAttribute: "g", SPKey: []byte("beta-saml-key"), SPCert: []byte("c"), UpdatedAt: now}); err != nil {
					t.Fatal(err)
				}
				if err := s.CreateExportDestination(ctx, ExportDestination{
					ID: "exp_acme", TenantID: "acme", Name: "A", Kind: api.ExportKindWebhook,
					Streams: []string{api.ExportStreamFlows}, Enabled: true, URL: "https://a.example",
					Authorization: "Bearer acme-auth", SigningSecret: "acme-signing", CreatedAt: now, UpdatedAt: now,
				}); err != nil {
					t.Fatal(err)
				}
				if err := s.CreateExportDestination(ctx, ExportDestination{
					ID: "exp_beta", TenantID: "beta", Name: "B", Kind: api.ExportKindWebhook,
					Streams: []string{api.ExportStreamFlows}, Enabled: true, URL: "https://b.example",
					Authorization: "Bearer beta-auth", SigningSecret: "beta-signing", CreatedAt: now, UpdatedAt: now,
				}); err != nil {
					t.Fatal(err)
				}

				plain, sealed := tc.tamper(t, ctx, s)
				err := tc.read(ctx, s)
				if err == nil {
					t.Fatal("expected error opening copied secret, got nil")
				}
				if strings.Contains(err.Error(), plain) || strings.Contains(err.Error(), sealed) {
					t.Fatalf("error leaked secret material: %v", err)
				}
			})
		})
	}
}

func TestSealNilSealerFailsClosed(t *testing.T) {
	cases := []struct {
		name string
		read func(ctx context.Context, s *Store) error
	}{
		{
			name: "GetTenantOIDC",
			read: func(ctx context.Context, s *Store) error {
				_, err := s.GetTenantOIDC(ctx, "acme")
				return err
			},
		},
		{
			name: "GetTenantSAML",
			read: func(ctx context.Context, s *Store) error {
				_, err := s.GetTenantSAML(ctx, "acme")
				return err
			},
		},
		{
			name: "GetExportDestination",
			read: func(ctx context.Context, s *Store) error {
				_, err := s.GetExportDestination(ctx, "acme", "exp_1")
				return err
			},
		},
		{
			name: "ListExportDestinations",
			read: func(ctx context.Context, s *Store) error {
				_, err := s.ListExportDestinations(ctx, "acme")
				return err
			},
		},
		{
			name: "ListEnabledExportDestinations",
			read: func(ctx context.Context, s *Store) error {
				_, err := s.ListEnabledExportDestinations(ctx)
				return err
			},
		},
	}

	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		now := time.Unix(1_800_000_000, 0).UTC()
		s.UseSealer(fakeSealer{key: 0x5a})

		if err := s.CreateTenant(ctx, Tenant{ID: "acme", Name: "Acme"}); err != nil {
			t.Fatal(err)
		}
		if err := s.PutTenantOIDC(ctx, TenantOIDC{
			TenantID: "acme", Issuer: "https://idp.example", ClientID: "c1", ClientSecret: "secret-oidc", UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.PutTenantSAML(ctx, TenantSAML{
			TenantID: "acme", IDPMetadata: "<EntityDescriptor/>", GroupAttribute: "groups",
			SPKey: []byte("secret-saml"), SPCert: []byte("cert"), UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateExportDestination(ctx, ExportDestination{
			ID: "exp_1", TenantID: "acme", Name: "SIEM", Kind: api.ExportKindWebhook,
			Streams: []string{api.ExportStreamFlows}, Enabled: true, URL: "https://siem.example",
			Authorization: "Bearer secret-auth", SigningSecret: "secret-sign", CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}

		// Drop the sealer: every read of a sealed row must fail closed.
		s.UseSealer(nil)
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := tc.read(ctx, s)
				if err == nil {
					t.Fatal("expected error with nil sealer, got nil")
				}
				if !strings.Contains(err.Error(), "no sealer") {
					t.Fatalf("unexpected error: %v", err)
				}
				for _, leak := range []string{"secret-oidc", "secret-saml", "secret-auth", "secret-sign", sealedPrefix} {
					if strings.Contains(err.Error(), leak) {
						t.Fatalf("error leaked %q: %v", leak, err)
					}
				}
			})
		}
	})
}

func TestRekeySecrets(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		now := time.Unix(1_800_000_000, 0).UTC()

		for _, tn := range []Tenant{
			{ID: "acme", Name: "Acme"},
			{ID: "beta", Name: "Beta"},
		} {
			if err := s.CreateTenant(ctx, tn); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.CreateUser(ctx, User{ID: "u1", TenantID: "acme", Email: "u1@acme", Name: "U1"}); err != nil {
			t.Fatal(err)
		}

		// Legacy plaintext OIDC row on beta (written before sealing was enabled).
		const betaLegacySecret = "beta-legacy-oidc"
		if err := s.PutTenantOIDC(ctx, TenantOIDC{
			TenantID: "beta", Issuer: "https://beta.example", ClientID: "cb", ClientSecret: betaLegacySecret, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}

		sealerA := fakeSealer{key: 0x33}
		sealerB := fakeSealer{key: 0x77}
		s.UseSealer(sealerA)

		const (
			oidcSecret    = "acme-oidc-rekey"
			exportAuth    = "Bearer rekey-auth"
			exportSigning = "rekey-signing"
		)
		samlKey := []byte("acme-saml-rekey")
		totpPlain := []byte("totp-seed-active")
		totpPendingPlain := []byte("totp-seed-pending")

		if err := s.PutTenantOIDC(ctx, TenantOIDC{
			TenantID: "acme", Issuer: "https://acme.example", ClientID: "ca", ClientSecret: oidcSecret, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.PutTenantSAML(ctx, TenantSAML{
			TenantID: "acme", IDPMetadata: "<EntityDescriptor/>", GroupAttribute: "groups",
			SPKey: samlKey, SPCert: []byte("cert"), UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateExportDestination(ctx, ExportDestination{
			ID: "exp_rekey", TenantID: "acme", Name: "SIEM", Kind: api.ExportKindWebhook,
			Streams: []string{api.ExportStreamFlows}, Enabled: true, URL: "https://siem.example",
			Authorization: exportAuth, SigningSecret: exportSigning, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.InsertCA(ctx, pki.StoredCA{
			TenantID:  "acme",
			Kind:      pki.CAKindTenant,
			CertPEM:   []byte("ca-cert"),
			SealedKey: []byte("ca-key-v1"),
		}); err != nil {
			t.Fatal(err)
		}
		totpSealedA, err := sealerA.SealSecret("totp:u1", totpPlain)
		if err != nil {
			t.Fatal(err)
		}
		totpPendingA, err := sealerA.SealSecret("totp:u1", totpPendingPlain)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.CreateLocalAccount(ctx, LocalAccount{
			UserID:      "u1",
			TenantID:    "acme",
			PortalRole:  "admin",
			TOTPSecret:  totpSealedA,
			TOTPPending: totpPendingA,
			CreatedAt:   now,
			UpdatedAt:   now,
		}); err != nil {
			t.Fatal(err)
		}

		tagCA := func(tenantID, kind string, sealed []byte) ([]byte, error) {
			return append([]byte("rekeyed:"+tenantID+":"+kind+":"), sealed...), nil
		}

		// A mid-transaction failure (wrong `from` sealer on TOTP after CA update) rolls back everything.
		if n, err := s.RekeySecrets(ctx, fakeSealer{key: 0x99}, sealerB, tagCA); err == nil || n != 0 {
			t.Fatalf("RekeySecrets(wrong from) = (%d, %v), want (0, error)", n, err)
		}
		if ca, err := s.GetCA(ctx, "acme", pki.CAKindTenant); err != nil || string(ca.SealedKey) != "ca-key-v1" {
			t.Fatalf("CA was not rolled back: (%q, %v)", ca.SealedKey, err)
		}

		// Rekey everything from sealerA to sealerB.
		n, err := s.RekeySecrets(ctx, sealerA, sealerB, tagCA)
		if err != nil {
			t.Fatalf("RekeySecrets: %v", err)
		}
		// 1 CA + 2 TOTP (secret + pending) + 2 OIDC (acme + beta legacy) + 1 SAML + 2 export = 8.
		if n != 8 {
			t.Fatalf("RekeySecrets count = %d, want 8", n)
		}

		// Switch the store to sealerB and verify every secret opens cleanly.
		s.UseSealer(sealerB)

		if got, err := s.GetTenantOIDC(ctx, "acme"); err != nil || got.ClientSecret != oidcSecret {
			t.Fatalf("GetTenantOIDC(acme) = (%q, %v)", got.ClientSecret, err)
		}
		if got, err := s.GetTenantOIDC(ctx, "beta"); err != nil || got.ClientSecret != betaLegacySecret {
			t.Fatalf("GetTenantOIDC(beta) = (%q, %v)", got.ClientSecret, err)
		}
		var rawBeta string
		if err := s.db.QueryRowContext(ctx, `SELECT client_secret FROM tenant_oidc WHERE tenant_id = ?`, "beta").Scan(&rawBeta); err != nil {
			t.Fatal(err)
		}
		checkRawText(t, "beta client_secret after rekey", rawBeta, betaLegacySecret, true)

		if got, err := s.GetTenantSAML(ctx, "acme"); err != nil || !bytes.Equal(got.SPKey, samlKey) {
			t.Fatalf("GetTenantSAML(acme) err = %v", err)
		}
		if got, err := s.GetExportDestination(ctx, "acme", "exp_rekey"); err != nil || got.Authorization != exportAuth || got.SigningSecret != exportSigning {
			t.Fatalf("GetExportDestination = (%q, %q, %v)", got.Authorization, got.SigningSecret, err)
		}
		if ca, err := s.GetCA(ctx, "acme", pki.CAKindTenant); err != nil || string(ca.SealedKey) != "rekeyed:acme:tenant:ca-key-v1" {
			t.Fatalf("GetCA after rekey = (%q, %v)", ca.SealedKey, err)
		}

		acct, err := s.GetLocalAccount(ctx, "acme", "u1")
		if err != nil {
			t.Fatalf("GetLocalAccount: %v", err)
		}
		if pt, err := sealerB.OpenSecret("totp:u1", acct.TOTPSecret); err != nil || !bytes.Equal(pt, totpPlain) {
			t.Fatalf("open rekeyed totp_secret with B = (%q, %v)", pt, err)
		}
		if pt, err := sealerB.OpenSecret("totp:u1", acct.TOTPPending); err != nil || !bytes.Equal(pt, totpPendingPlain) {
			t.Fatalf("open rekeyed totp_pending with B = (%q, %v)", pt, err)
		}
		if _, err := sealerA.OpenSecret("totp:u1", acct.TOTPSecret); err == nil {
			t.Fatal("old sealerA should not open rekeyed totp_secret")
		}
	})
}

// The plain-text value must not stay in the SQLite files after sealing.
func TestSealLegacyLeavesNoPlaintextOnDisk(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "cp.db")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.CreateTenant(ctx, Tenant{ID: "acme", Name: "Acme"}); err != nil {
		t.Fatal(err)
	}
	const marker = "plain-marker-4711"
	if err := s.PutTenantOIDC(ctx, TenantOIDC{TenantID: "acme", Issuer: "https://idp.example", ClientID: "c", ClientSecret: marker, UpdatedAt: time.Unix(1_800_000_000, 0)}); err != nil {
		t.Fatal(err)
	}
	// A key with its certificate chain fills overflow pages, which the update frees.
	if err := s.PutTenantSAML(ctx, TenantSAML{TenantID: "acme", IDPMetadata: "<EntityDescriptor/>", GroupAttribute: "groups", SPKey: []byte(strings.Repeat(marker+" ", 600)), SPCert: []byte("cert"), UpdatedAt: time.Unix(1_800_000_000, 0)}); err != nil {
		t.Fatal(err)
	}
	// As in an upgrade, the plain-text value is already in the main file.
	if err := s.TruncateWAL(ctx); err != nil {
		t.Fatal(err)
	}
	found := func() (in []string) {
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			b, err := os.ReadFile(filepath.Join(dir, f.Name())) //nolint:gosec // G304: test directory
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(b, []byte(marker)) {
				in = append(in, f.Name())
			}
		}
		return in
	}
	if len(found()) == 0 {
		t.Fatal("the marker is not on disk before sealing: the test proves nothing")
	}
	s.UseSealer(fakeSealer{key: 7})
	if n, err := s.SealLegacySecrets(ctx); err != nil || n != 2 {
		t.Fatalf("SealLegacySecrets = (%d, %v), want (2, nil)", n, err)
	}
	if err := s.TruncateWAL(ctx); err != nil {
		t.Fatal(err)
	}
	if in := found(); len(in) != 0 {
		t.Fatalf("plain-text secret still in %v", in)
	}
}

func TestHasSealedSecretsAndDevices(t *testing.T) {
	sealed := sealedPrefix + "x"
	for _, tc := range []struct {
		name, sql string
		args      []any
		want      bool
	}{
		{"empty", "", nil, false},
		{"plaintext OIDC secret", `UPDATE tenant_oidc SET client_secret = ?`, []any{"plain"}, false},
		{"sealed OIDC secret", `UPDATE tenant_oidc SET client_secret = ?`, []any{sealed}, true},
		{"CA", `INSERT INTO cas(tenant_id, kind, cert_pem, sealed_key, created_at) VALUES ('acme', 'tenant', ?, ?, 1)`, []any{[]byte("c"), []byte("k")}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := open(t)
			seed(t, s)
			ctx := t.Context()
			if err := s.PutTenantOIDC(ctx, TenantOIDC{TenantID: "acme", Issuer: "https://idp", ClientID: "c"}); err != nil {
				t.Fatal(err)
			}
			if tc.sql != "" {
				if _, err := s.db.ExecContext(ctx, tc.sql, tc.args...); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := s.HasSealedSecrets(ctx); err != nil || got != tc.want {
				t.Fatalf("HasSealedSecrets = %v, %v; want %v", got, err, tc.want)
			}
			if got, err := s.HasDevices(ctx); err != nil || got {
				t.Fatalf("HasDevices = %v, %v", got, err)
			}
		})
	}
}
