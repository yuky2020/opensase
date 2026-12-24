package store

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestTenantSAML(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		now := time.Unix(1700000000, 0).UTC()

		// Missing tenant is refused.
		err := s.PutTenantSAML(ctx, TenantSAML{
			TenantID:       "missing",
			IDPMetadata:    "<EntityDescriptor/>",
			GroupAttribute: "groups",
			GroupRoles:     map[string]string{"admins": "admin"},
			SPKey:          []byte{1, 2, 3},
			SPCert:         []byte{4, 5, 6},
			UpdatedAt:      now,
		})
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("PutTenantSAML(missing) = %v, want ErrNotFound", err)
		}

		if err := s.CreateTenant(ctx, Tenant{ID: "acme", Name: "Acme"}); err != nil {
			t.Fatal(err)
		}

		// Unconfigured tenant returns ErrNotFound.
		if _, err := s.GetTenantSAML(ctx, "acme"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("GetTenantSAML(unconfigured) = %v, want ErrNotFound", err)
		}

		first := TenantSAML{
			TenantID:       "acme",
			IDPMetadata:    "<EntityDescriptor entityID=\"https://idp.example.com\"/>",
			IDPMetadataURL: "https://idp.example.com/metadata.xml",
			GroupAttribute: "groups",
			GroupRoles:     map[string]string{"sec-admins": "admin", "auditors": "viewer"},
			SPKey:          []byte{0x30, 0x82, 0x01, 0x02},
			SPCert:         []byte{0x30, 0x82, 0x03, 0x04},
			UpdatedAt:      now,
		}
		if err := s.PutTenantSAML(ctx, first); err != nil {
			t.Fatalf("PutTenantSAML(first): %v", err)
		}
		got, err := s.GetTenantSAML(ctx, "acme")
		if err != nil {
			t.Fatalf("GetTenantSAML(first): %v", err)
		}
		if got.IDPMetadata != first.IDPMetadata || got.IDPMetadataURL != first.IDPMetadataURL ||
			got.GroupAttribute != first.GroupAttribute || !reflect.DeepEqual(got.GroupRoles, first.GroupRoles) ||
			!bytes.Equal(got.SPKey, first.SPKey) || !bytes.Equal(got.SPCert, first.SPCert) ||
			!got.UpdatedAt.Equal(first.UpdatedAt) {
			t.Fatalf("GetTenantSAML(first) = %+v, want %+v", got, first)
		}

		// Updating replaces metadata and roles while preserving supplied key/cert bytes.
		updated := first
		updated.IDPMetadata = "<EntityDescriptor entityID=\"https://idp2.example.com\"/>"
		updated.IDPMetadataURL = ""
		updated.GroupAttribute = "memberOf"
		updated.GroupRoles = map[string]string{"editors": "policy-editor"}
		updated.UpdatedAt = now.Add(time.Minute)
		if err := s.PutTenantSAML(ctx, updated); err != nil {
			t.Fatalf("PutTenantSAML(updated): %v", err)
		}
		got, err = s.GetTenantSAML(ctx, "acme")
		if err != nil {
			t.Fatalf("GetTenantSAML(updated): %v", err)
		}
		if got.IDPMetadata != updated.IDPMetadata || got.IDPMetadataURL != "" ||
			got.GroupAttribute != "memberOf" || !reflect.DeepEqual(got.GroupRoles, updated.GroupRoles) ||
			!bytes.Equal(got.SPKey, first.SPKey) || !bytes.Equal(got.SPCert, first.SPCert) {
			t.Fatalf("GetTenantSAML(updated) = %+v, want %+v", got, updated)
		}

		// Delete succeeds once, then returns ErrNotFound.
		if err := s.DeleteTenantSAML(ctx, "acme"); err != nil {
			t.Fatalf("DeleteTenantSAML: %v", err)
		}
		if err := s.DeleteTenantSAML(ctx, "acme"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("DeleteTenantSAML(second) = %v, want ErrNotFound", err)
		}
		if _, err := s.GetTenantSAML(ctx, "acme"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("GetTenantSAML(deleted) = %v, want ErrNotFound", err)
		}

		// Cascade delete when tenant row is removed.
		if err := s.PutTenantSAML(ctx, first); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.ExecContext(ctx, `DELETE FROM tenants WHERE id = ?`, "acme"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetTenantSAML(ctx, "acme"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("GetTenantSAML(after tenant delete) = %v, want ErrNotFound", err)
		}
	})
}

func TestSAMLRequests(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		now := time.Unix(1700000000, 0).UTC()

		// Unknown ID returns ErrNotFound.
		if _, err := s.TakeSAMLRequest(ctx, "id-unknown", now); !errors.Is(err, ErrNotFound) {
			t.Fatalf("TakeSAMLRequest(unknown) = %v, want ErrNotFound", err)
		}

		cases := []struct {
			name string
			req  SAMLRequest
		}{
			{
				name: "signin",
				req: SAMLRequest{
					ID:        "id-signin-1",
					TenantID:  "acme",
					Purpose:   "signin",
					Relay:     "",
					ExpiresAt: now.Add(10 * time.Minute),
				},
			},
			{
				name: "enroll",
				req: SAMLRequest{
					ID:        "id-enroll-1",
					TenantID:  "acme",
					Purpose:   "enroll",
					Relay:     `{"returnTo":"http://127.0.0.1:4321/cb","state":"xyz"}`,
					ExpiresAt: now.Add(10 * time.Minute),
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if err := s.PutSAMLRequest(ctx, tc.req, now, 100); err != nil {
					t.Fatalf("PutSAMLRequest: %v", err)
				}
				got, err := s.TakeSAMLRequest(ctx, tc.req.ID, now.Add(time.Minute))
				if err != nil {
					t.Fatalf("TakeSAMLRequest: %v", err)
				}
				if got != tc.req {
					t.Fatalf("TakeSAMLRequest = %+v, want %+v", got, tc.req)
				}
				// Single use: second take returns ErrNotFound.
				if _, err := s.TakeSAMLRequest(ctx, tc.req.ID, now.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
					t.Fatalf("TakeSAMLRequest(reuse) = %v, want ErrNotFound", err)
				}
			})
		}

		// Expired request is deleted and returned as ErrNotFound.
		expReq := SAMLRequest{
			ID:        "id-expired",
			TenantID:  "acme",
			Purpose:   "signin",
			ExpiresAt: now.Add(time.Minute),
		}
		if err := s.PutSAMLRequest(ctx, expReq, now, 100); err != nil {
			t.Fatal(err)
		}
		if _, err := s.TakeSAMLRequest(ctx, expReq.ID, now.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("TakeSAMLRequest(at expiry) = %v, want ErrNotFound", err)
		}

		// Capacity limit enforced; expired rows are pruned before counting.
		for i, id := range []string{"id-cap-1", "id-cap-2"} {
			err := s.PutSAMLRequest(ctx, SAMLRequest{
				ID:        id,
				TenantID:  "acme",
				Purpose:   "signin",
				ExpiresAt: now.Add(time.Duration(i+1) * time.Minute),
			}, now, 2)
			if err != nil {
				t.Fatalf("PutSAMLRequest(%s): %v", id, err)
			}
		}
		if err := s.PutSAMLRequest(ctx, SAMLRequest{
			ID:        "id-cap-3",
			TenantID:  "acme",
			Purpose:   "signin",
			ExpiresAt: now.Add(5 * time.Minute),
		}, now, 2); err != nil {
			t.Fatalf("PutSAMLRequest(over limit): %v", err)
		}
		// The oldest request of the tenant made room.
		if _, err := s.TakeSAMLRequest(ctx, "id-cap-1", now); !errors.Is(err, ErrNotFound) {
			t.Fatalf("oldest request = %v, want ErrNotFound", err)
		}
		if err := s.PutSAMLRequest(ctx, SAMLRequest{ID: "id-cap-1", TenantID: "acme", Purpose: "signin", ExpiresAt: now.Add(time.Minute)}, now, 10); err != nil {
			t.Fatal(err)
		}

		// DeleteExpiredSAMLRequests deletes only expired rows.
		removed, err := s.DeleteExpiredSAMLRequests(ctx, now.Add(90*time.Second))
		if err != nil {
			t.Fatalf("DeleteExpiredSAMLRequests: %v", err)
		}
		if removed != 1 {
			t.Fatalf("DeleteExpiredSAMLRequests removed %d, want 1", removed)
		}
		if _, err := s.TakeSAMLRequest(ctx, "id-cap-1", now); !errors.Is(err, ErrNotFound) {
			t.Fatalf("id-cap-1 should be gone, got %v", err)
		}
		if _, err := s.TakeSAMLRequest(ctx, "id-cap-2", now.Add(90*time.Second)); err != nil {
			t.Fatalf("id-cap-2 should remain valid, got %v", err)
		}
	})
}

// A metadata refresh is not a change by an admin, so it must not make their save fail.
func TestSAMLRevision(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		if err := s.CreateTenant(ctx, Tenant{ID: "acme", Name: "Acme"}); err != nil {
			t.Fatal(err)
		}
		revision := func() string {
			t.Helper()
			c, err := s.GetTenantSAML(ctx, "acme")
			if err != nil {
				t.Fatal(err)
			}
			return c.Revision
		}
		cfg := TenantSAML{TenantID: "acme", IDPMetadata: "<a/>", IDPMetadataURL: "https://idp.example/m", GroupAttribute: "g", SPKey: []byte{1}, SPCert: []byte{2}}
		if err := s.PutTenantSAML(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		first := revision()
		if err := s.RefreshSAMLMetadata(ctx, "acme", cfg.IDPMetadataURL, "<a/>", "<b/>", time.Now()); err != nil {
			t.Fatal(err)
		}
		if got := revision(); got != first || first == "" {
			t.Fatalf("revision after a refresh = %q, want %q", got, first)
		}
		if err := s.PutTenantSAML(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		second := revision()
		if second == first {
			t.Fatal("a save kept the revision")
		}
		if err := s.DeleteTenantSAMLRevision(ctx, "acme", first); !errors.Is(err, ErrNotFound) {
			t.Fatalf("delete of an old revision = %v, want ErrNotFound", err)
		}
		if err := s.DeleteTenantSAMLRevision(ctx, "acme", second); err != nil {
			t.Fatal(err)
		}
	})
}
