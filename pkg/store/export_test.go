package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

func TestExportDestinationCRUDAndLimits(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Second)

		for _, tn := range []Tenant{{ID: "acme", Name: "Acme"}, {ID: "beta", Name: "Beta"}} {
			if err := s.CreateTenant(ctx, tn); err != nil {
				t.Fatal(err)
			}
		}

		// Pre-existing rows must not be backfilled when a destination is created.
		if err := s.InsertFlows(ctx, "acme", []api.FlowRecord{
			{Start: now.Add(-time.Minute), Where: "edge", DeviceID: "d1", Flow: policy.Flow{Protocol: "tcp", DstIP: "1.1.1.1", DstPort: 443}},
			{Start: now, Where: "edge", DeviceID: "d1", Flow: policy.Flow{Protocol: "tcp", DstIP: "1.1.1.1", DstPort: 80}},
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.AddAudit(ctx, AuditEntry{At: now.Add(-time.Minute), Actor: "super", TenantID: "acme", Method: "POST", Path: "/p1", Status: 201}); err != nil {
			t.Fatal(err)
		}
		if err := s.AddAudit(ctx, AuditEntry{At: now, Actor: "super", TenantID: "acme", Method: "PUT", Path: "/p2", Status: 204}); err != nil {
			t.Fatal(err)
		}

		d1 := ExportDestination{
			ID:            "exp_1",
			TenantID:      "acme",
			Name:          "SIEM Webhook",
			Kind:          api.ExportKindWebhook,
			Streams:       []string{api.ExportStreamFlows, api.ExportStreamAudit},
			Enabled:       true,
			URL:           "https://siem.example/events",
			Authorization: "Bearer secret-token",
			SigningSecret: "0123456789abcdef",
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		if err := s.CreateExportDestination(ctx, d1); err != nil {
			t.Fatalf("CreateExportDestination(d1): %v", err)
		}

		got, err := s.GetExportDestination(ctx, "acme", "exp_1")
		if err != nil {
			t.Fatalf("GetExportDestination: %v", err)
		}
		if got.Name != d1.Name || got.Kind != d1.Kind || !slices.Equal(got.Streams, d1.Streams) || !got.Enabled ||
			got.URL != d1.URL || got.Authorization != d1.Authorization || got.SigningSecret != d1.SigningSecret {
			t.Fatalf("got %+v want %+v", got, d1)
		}

		// Cursors start at the current end of the tenant's tables.
		flowLast, flowSent, flowDropped, err := s.ExportCursor(ctx, "exp_1", api.ExportStreamFlows)
		if err != nil || flowLast <= 0 || flowSent != 0 || flowDropped != 0 {
			t.Fatalf("flow cursor = (%d, %d, %d, %v), want last>0", flowLast, flowSent, flowDropped, err)
		}
		auditLast, auditSent, auditDropped, err := s.ExportCursor(ctx, "exp_1", api.ExportStreamAudit)
		if err != nil || auditLast <= 0 || auditSent != 0 || auditDropped != 0 {
			t.Fatalf("audit cursor = (%d, %d, %d, %v), want last>0", auditLast, auditSent, auditDropped, err)
		}
		if rows, err := s.FlowRowsAfter(ctx, "acme", flowLast, 10); err != nil || len(rows) != 0 {
			t.Fatalf("FlowRowsAfter at end = %d, %v", len(rows), err)
		}
		if rows, err := s.AuditRowsAfter(ctx, "acme", auditLast, 10); err != nil || len(rows) != 0 {
			t.Fatalf("AuditRowsAfter at end = %d, %v", len(rows), err)
		}
		if lag, err := s.ExportLag(ctx, "acme", "exp_1"); err != nil || lag != 0 {
			t.Fatalf("initial lag = %d, %v", lag, err)
		}

		// Tenant isolation: another tenant cannot read, update or delete exp_1.
		if _, err := s.GetExportDestination(ctx, "beta", "exp_1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant Get: got %v want ErrNotFound", err)
		}
		wrongTenant := d1
		wrongTenant.TenantID = "beta"
		if err := s.UpdateExportDestination(ctx, wrongTenant); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant Update: got %v want ErrNotFound", err)
		}
		if err := s.DeleteExportDestination(ctx, "beta", "exp_1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cross-tenant Delete: got %v want ErrNotFound", err)
		}
		if betaList, err := s.ListExportDestinations(ctx, "beta"); err != nil || len(betaList) != 0 {
			t.Fatalf("beta list = %+v, %v", betaList, err)
		}

		// Unknown tenant fails with ErrNotFound.
		if err := s.CreateExportDestination(ctx, ExportDestination{
			ID:       "exp_ghost",
			TenantID: "ghost",
			Name:     "Ghost",
			Kind:     api.ExportKindSyslog,
			Streams:  []string{api.ExportStreamFlows},
			Enabled:  true,
			Address:  "siem.example:6514",
		}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("missing tenant Create: got %v want ErrNotFound", err)
		}

		// Create up to MaxExportDestinations (4); the 5th returns ErrLimit.
		for i := 2; i <= api.MaxExportDestinations; i++ {
			err := s.CreateExportDestination(ctx, ExportDestination{
				ID:        fmt.Sprintf("exp_%d", i),
				TenantID:  "acme",
				Name:      fmt.Sprintf("Dest %d", i),
				Kind:      api.ExportKindSyslog,
				Streams:   []string{api.ExportStreamFlows},
				Enabled:   i%2 == 0,
				Address:   "siem.example:6514",
				CreatedAt: now.Add(time.Duration(i) * time.Second),
				UpdatedAt: now.Add(time.Duration(i) * time.Second),
			})
			if err != nil {
				t.Fatalf("CreateExportDestination(%d): %v", i, err)
			}
		}
		if err := s.CreateExportDestination(ctx, ExportDestination{
			ID:       "exp_5",
			TenantID: "acme",
			Name:     "Over Limit",
			Kind:     api.ExportKindSyslog,
			Streams:  []string{api.ExportStreamFlows},
			Enabled:  true,
			Address:  "siem.example:6514",
		}); !errors.Is(err, ErrLimit) {
			t.Fatalf("5th destination: got %v want ErrLimit", err)
		}

		// Limit is per tenant: beta can still add its own destination.
		if err := s.CreateExportDestination(ctx, ExportDestination{
			ID:       "exp_beta_1",
			TenantID: "beta",
			Name:     "Beta SIEM",
			Kind:     api.ExportKindSyslog,
			Streams:  []string{api.ExportStreamAudit},
			Enabled:  true,
			Address:  "beta.example:6514",
		}); err != nil {
			t.Fatalf("beta destination: %v", err)
		}

		// ListEnabledExportDestinations returns enabled destinations across all tenants.
		enabled, err := s.ListEnabledExportDestinations(ctx)
		if err != nil {
			t.Fatalf("ListEnabledExportDestinations: %v", err)
		}
		// acme: exp_1 (true), exp_2 (true), exp_3 (false), exp_4 (true); beta: exp_beta_1 (true).
		if len(enabled) != 4 {
			t.Fatalf("enabled count = %d, want 4 (%+v)", len(enabled), enabled)
		}
		for _, d := range enabled {
			if !d.Enabled {
				t.Fatalf("disabled destination returned: %+v", d)
			}
		}

		// Delete cascades to cursors and status and frees a slot.
		if err := s.DeleteExportDestination(ctx, "acme", "exp_3"); err != nil {
			t.Fatalf("DeleteExportDestination: %v", err)
		}
		if _, _, _, err := s.ExportCursor(ctx, "exp_3", api.ExportStreamFlows); !errors.Is(err, ErrNotFound) {
			t.Fatalf("cursor survived delete: %v", err)
		}
		if err := s.CreateExportDestination(ctx, ExportDestination{
			ID:       "exp_5",
			TenantID: "acme",
			Name:     "Replacement",
			Kind:     api.ExportKindSyslog,
			Streams:  []string{api.ExportStreamFlows},
			Enabled:  true,
			Address:  "siem.example:6514",
		}); err != nil {
			t.Fatalf("create after delete: %v", err)
		}
	})
}

func TestExportUpdateStreamsAndCursors(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Second)

		if err := s.CreateTenant(ctx, Tenant{ID: "acme", Name: "Acme"}); err != nil {
			t.Fatal(err)
		}

		d := ExportDestination{
			ID:        "exp_upd",
			TenantID:  "acme",
			Name:      "Initial",
			Kind:      api.ExportKindSyslog,
			Streams:   []string{api.ExportStreamFlows},
			Enabled:   true,
			Address:   "siem.example:6514",
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := s.CreateExportDestination(ctx, d); err != nil {
			t.Fatal(err)
		}

		// Insert 2 flows and advance past the first.
		if err := s.InsertFlows(ctx, "acme", []api.FlowRecord{
			{Start: now, Where: "edge", DeviceID: "d1", Flow: policy.Flow{Protocol: "tcp", DstIP: "1.1.1.1", DstPort: 80}},
			{Start: now.Add(time.Second), Where: "edge", DeviceID: "d1", Flow: policy.Flow{Protocol: "tcp", DstIP: "1.1.1.1", DstPort: 443}},
		}); err != nil {
			t.Fatal(err)
		}
		flowRows, err := s.FlowRowsAfter(ctx, "acme", 0, 10)
		if err != nil || len(flowRows) != 2 {
			t.Fatalf("FlowRowsAfter = %d, %v", len(flowRows), err)
		}
		if err := s.AdvanceExportCursor(ctx, d.ID, api.ExportStreamFlows, flowRows[0].ID, 1); err != nil {
			t.Fatal(err)
		}

		// Insert 2 audit entries before adding the audit stream.
		for i := range 2 {
			if err := s.AddAudit(ctx, AuditEntry{At: now, Actor: "super", TenantID: "acme", Method: "POST", Path: fmt.Sprintf("/pre/%d", i), Status: 201}); err != nil {
				t.Fatal(err)
			}
		}

		// Add audit stream: flows cursor stays intact, audit cursor starts at current end.
		d.Name = "Both Streams"
		d.Streams = []string{api.ExportStreamFlows, api.ExportStreamAudit}
		d.UpdatedAt = now.Add(time.Minute)
		if err := s.UpdateExportDestination(ctx, d); err != nil {
			t.Fatalf("UpdateExportDestination(+audit): %v", err)
		}
		lastID, sent, _, err := s.ExportCursor(ctx, d.ID, api.ExportStreamFlows)
		if err != nil || lastID != flowRows[0].ID || sent != 1 {
			t.Fatalf("flows cursor changed on update: (%d, %d, %v)", lastID, sent, err)
		}
		auditLast, auditSent, _, err := s.ExportCursor(ctx, d.ID, api.ExportStreamAudit)
		if err != nil || auditLast <= 0 || auditSent != 0 {
			t.Fatalf("new audit cursor = (%d, %d, %v)", auditLast, auditSent, err)
		}

		// Add one new audit entry after enabling audit; lag should be 1 flow + 1 audit = 2.
		if err := s.AddAudit(ctx, AuditEntry{At: now.Add(2 * time.Minute), Actor: "super", TenantID: "acme", Method: "PUT", Path: "/after", Status: 200}); err != nil {
			t.Fatal(err)
		}
		if lag, err := s.ExportLag(ctx, "acme", d.ID); err != nil || lag != 2 {
			t.Fatalf("lag = %d, %v, want 2", lag, err)
		}

		// Remove flows stream: flows cursor is deleted, audit cursor stays, lag becomes 1.
		d.Streams = []string{api.ExportStreamAudit}
		if err := s.UpdateExportDestination(ctx, d); err != nil {
			t.Fatalf("UpdateExportDestination(-flows): %v", err)
		}
		if _, _, _, err := s.ExportCursor(ctx, d.ID, api.ExportStreamFlows); !errors.Is(err, ErrNotFound) {
			t.Fatalf("removed flows cursor still present: %v", err)
		}
		if lag, err := s.ExportLag(ctx, "acme", d.ID); err != nil || lag != 1 {
			t.Fatalf("lag after removing flows = %d, %v, want 1", lag, err)
		}
	})
}

func TestExportRowsAdvanceStatusAndLag(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Second)

		for _, tn := range []Tenant{{ID: "acme", Name: "Acme"}, {ID: "beta", Name: "Beta"}} {
			if err := s.CreateTenant(ctx, tn); err != nil {
				t.Fatal(err)
			}
		}

		dest := ExportDestination{
			ID:        "exp_ship",
			TenantID:  "acme",
			Name:      "Shipper Test",
			Kind:      api.ExportKindWebhook,
			Streams:   []string{api.ExportStreamFlows, api.ExportStreamAudit},
			Enabled:   true,
			URL:       "https://siem.example/hook",
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := s.CreateExportDestination(ctx, dest); err != nil {
			t.Fatal(err)
		}

		// Insert 3 flows for acme and 1 for beta.
		if err := s.InsertFlows(ctx, "acme", []api.FlowRecord{
			{Start: now, Where: "edge", DeviceID: "d1", Flow: policy.Flow{Protocol: "tcp", DstIP: "1.1.1.1", DstPort: 80}},
			{Start: now.Add(time.Second), Where: "edge", DeviceID: "d1", Flow: policy.Flow{Protocol: "tcp", DstIP: "1.1.1.1", DstPort: 443}},
			{Start: now.Add(2 * time.Second), Where: "device", DeviceID: "d2", Flow: policy.Flow{Protocol: "udp", DstIP: "8.8.8.8", DstPort: 53}},
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.InsertFlows(ctx, "beta", []api.FlowRecord{
			{Start: now, Where: "edge", DeviceID: "db", Flow: policy.Flow{Protocol: "tcp", DstIP: "9.9.9.9", DstPort: 443}},
		}); err != nil {
			t.Fatal(err)
		}

		// Insert 2 audit rows for acme, 1 for beta, 1 global.
		for _, ae := range []AuditEntry{
			{At: now, Actor: "super", TenantID: "", Method: "POST", Path: "/v1/admin/tenants", Status: 201},
			{At: now.Add(time.Second), Actor: "token:1", TenantID: "acme", Method: "PUT", Path: "/v1/admin/tenants/acme/policy", Status: 204},
			{At: now.Add(2 * time.Second), Actor: "token:2", TenantID: "beta", Method: "PUT", Path: "/v1/admin/tenants/beta/policy", Status: 204},
			{At: now.Add(3 * time.Second), Actor: "token:1", TenantID: "acme", Method: "DELETE", Path: "/v1/admin/tenants/acme/users/u1", Status: 403},
		} {
			if err := s.AddAudit(ctx, ae); err != nil {
				t.Fatal(err)
			}
		}

		if lag, err := s.ExportLag(ctx, "acme", dest.ID); err != nil || lag != 5 {
			t.Fatalf("lag = %d, %v, want 5", lag, err)
		}

		// Paginate FlowRowsAfter with limit 2.
		flowLast, _, _, err := s.ExportCursor(ctx, dest.ID, api.ExportStreamFlows)
		if err != nil {
			t.Fatal(err)
		}
		batch1, err := s.FlowRowsAfter(ctx, "acme", flowLast, 2)
		if err != nil || len(batch1) != 2 || batch1[0].ID >= batch1[1].ID {
			t.Fatalf("batch1 = %+v, %v", batch1, err)
		}
		var fr api.FlowRecord
		if err := json.Unmarshal(batch1[0].JSON, &fr); err != nil || fr.Flow.DstPort != 80 {
			t.Fatalf("flow JSON = %s, err = %v", batch1[0].JSON, err)
		}
		if err := s.AdvanceExportCursor(ctx, dest.ID, api.ExportStreamFlows, batch1[1].ID, 2); err != nil {
			t.Fatal(err)
		}

		// Record error then success.
		errAt := now.Add(5 * time.Second)
		if err := s.SetExportError(ctx, dest.ID, "HTTP 503", errAt); err != nil {
			t.Fatal(err)
		}
		st, err := s.ExportStatus(ctx, dest.ID)
		if err != nil {
			t.Fatal(err)
		}
		if st.LastError != "HTTP 503" || !st.LastErrorAt.Equal(errAt) || !st.LastSuccess.IsZero() || st.Sent != 2 {
			t.Fatalf("status after error = %+v", st)
		}

		batch2, err := s.FlowRowsAfter(ctx, "acme", batch1[1].ID, 10)
		if err != nil || len(batch2) != 1 {
			t.Fatalf("batch2 = %d, %v", len(batch2), err)
		}
		if err := s.AdvanceExportCursor(ctx, dest.ID, api.ExportStreamFlows, batch2[0].ID, 1); err != nil {
			t.Fatal(err)
		}
		okAt := now.Add(10 * time.Second)
		if err := s.SetExportSuccess(ctx, dest.ID, okAt); err != nil {
			t.Fatal(err)
		}
		st, err = s.ExportStatus(ctx, dest.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !st.LastSuccess.Equal(okAt) || st.LastError != "" || !st.LastErrorAt.IsZero() || st.Sent != 3 {
			t.Fatalf("status after success = %+v", st)
		}

		// AuditRowsAfter returns only acme rows in ascending ID order as api.AuditEntry JSON.
		auditLast, _, _, err := s.ExportCursor(ctx, dest.ID, api.ExportStreamAudit)
		if err != nil {
			t.Fatal(err)
		}
		auditRows, err := s.AuditRowsAfter(ctx, "acme", auditLast, 10)
		if err != nil || len(auditRows) != 2 || auditRows[0].ID >= auditRows[1].ID {
			t.Fatalf("auditRows = %+v, %v", auditRows, err)
		}
		var ae api.AuditEntry
		if err := json.Unmarshal(auditRows[1].JSON, &ae); err != nil || ae.Status != 403 || ae.TenantID != "acme" || ae.Method != "DELETE" {
			t.Fatalf("audit JSON = %s, err = %v", auditRows[1].JSON, err)
		}
		if err := s.AdvanceExportCursor(ctx, dest.ID, api.ExportStreamAudit, auditRows[1].ID, 2); err != nil {
			t.Fatal(err)
		}
		if lag, err := s.ExportLag(ctx, "acme", dest.ID); err != nil || lag != 0 {
			t.Fatalf("final lag = %d, %v, want 0", lag, err)
		}
		st, err = s.ExportStatus(ctx, dest.ID)
		if err != nil || st.Sent != 5 {
			t.Fatalf("final status = %+v, %v, want sent=5", st, err)
		}
	})
}

func TestExportRetentionDroppedCounters(t *testing.T) {
	const day = 24 * time.Hour

	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Second)

		for _, tn := range []Tenant{{ID: "acme", Name: "Acme"}, {ID: "beta", Name: "Beta"}} {
			if err := s.CreateTenant(ctx, tn); err != nil {
				t.Fatal(err)
			}
		}

		for _, d := range []ExportDestination{
			{ID: "exp_acme", TenantID: "acme", Name: "Acme", Kind: api.ExportKindWebhook, Streams: []string{api.ExportStreamFlows, api.ExportStreamAudit}, Enabled: true, URL: "https://a.example/hook", CreatedAt: now, UpdatedAt: now},
			{ID: "exp_beta", TenantID: "beta", Name: "Beta", Kind: api.ExportKindWebhook, Streams: []string{api.ExportStreamFlows, api.ExportStreamAudit}, Enabled: true, URL: "https://b.example/hook", CreatedAt: now, UpdatedAt: now},
		} {
			if err := s.CreateExportDestination(ctx, d); err != nil {
				t.Fatal(err)
			}
		}

		// Flows: acme gets 2 expired + 1 fresh; beta gets 2 expired.
		if err := s.InsertFlows(ctx, "acme", []api.FlowRecord{
			{Start: now.Add(-10 * day), Where: "edge", DeviceID: "d1", Flow: policy.Flow{Protocol: "tcp", DstIP: "1.1.1.1", DstPort: 80}},
			{Start: now.Add(-9 * day), Where: "edge", DeviceID: "d1", Flow: policy.Flow{Protocol: "tcp", DstIP: "1.1.1.1", DstPort: 81}},
			{Start: now.Add(-1 * day), Where: "edge", DeviceID: "d1", Flow: policy.Flow{Protocol: "tcp", DstIP: "1.1.1.1", DstPort: 443}},
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.InsertFlows(ctx, "beta", []api.FlowRecord{
			{Start: now.Add(-10 * day), Where: "edge", DeviceID: "d2", Flow: policy.Flow{Protocol: "tcp", DstIP: "2.2.2.2", DstPort: 80}},
			{Start: now.Add(-10 * day), Where: "edge", DeviceID: "d2", Flow: policy.Flow{Protocol: "tcp", DstIP: "2.2.2.2", DstPort: 81}},
		}); err != nil {
			t.Fatal(err)
		}

		// Mark only the first expired acme flow as already sent.
		acmeFlows, err := s.FlowRowsAfter(ctx, "acme", 0, 10)
		if err != nil || len(acmeFlows) != 3 {
			t.Fatalf("acme flows = %d, %v", len(acmeFlows), err)
		}
		if err := s.AdvanceExportCursor(ctx, "exp_acme", api.ExportStreamFlows, acmeFlows[0].ID, 1); err != nil {
			t.Fatal(err)
		}

		deletedFlows, err := s.DeleteExpiredFlows(ctx, now, 7*day)
		if err != nil || deletedFlows != 4 {
			t.Fatalf("DeleteExpiredFlows = %d, %v, want 4", deletedFlows, err)
		}
		if _, _, dropped, err := s.ExportCursor(ctx, "exp_acme", api.ExportStreamFlows); err != nil || dropped != 1 {
			t.Fatalf("acme flow dropped = %d, %v, want 1", dropped, err)
		}
		if _, _, dropped, err := s.ExportCursor(ctx, "exp_beta", api.ExportStreamFlows); err != nil || dropped != 2 {
			t.Fatalf("beta flow dropped = %d, %v, want 2", dropped, err)
		}

		// Audit: 1 global expired, 2 acme expired, 1 beta expired, 1 acme fresh.
		for _, ae := range []AuditEntry{
			{At: now.Add(-400 * day), Actor: "super", TenantID: "", Method: "POST", Path: "/global", Status: 201},
			{At: now.Add(-390 * day), Actor: "super", TenantID: "acme", Method: "PUT", Path: "/acme/1", Status: 204},
			{At: now.Add(-380 * day), Actor: "super", TenantID: "acme", Method: "PUT", Path: "/acme/2", Status: 204},
			{At: now.Add(-370 * day), Actor: "super", TenantID: "beta", Method: "PUT", Path: "/beta/1", Status: 204},
			{At: now.Add(-1 * time.Hour), Actor: "super", TenantID: "acme", Method: "PUT", Path: "/acme/3", Status: 204},
		} {
			if err := s.AddAudit(ctx, ae); err != nil {
				t.Fatal(err)
			}
		}

		// Mark only the first expired acme audit row as already sent.
		acmeAudits, err := s.AuditRowsAfter(ctx, "acme", 0, 10)
		if err != nil || len(acmeAudits) != 3 {
			t.Fatalf("acme audits = %d, %v", len(acmeAudits), err)
		}
		if err := s.AdvanceExportCursor(ctx, "exp_acme", api.ExportStreamAudit, acmeAudits[0].ID, 1); err != nil {
			t.Fatal(err)
		}

		deletedAudit, err := s.DeleteAuditBefore(ctx, now.Add(-365*day))
		if err != nil || deletedAudit != 4 {
			t.Fatalf("DeleteAuditBefore = %d, %v, want 4", deletedAudit, err)
		}
		if _, _, dropped, err := s.ExportCursor(ctx, "exp_acme", api.ExportStreamAudit); err != nil || dropped != 1 {
			t.Fatalf("acme audit dropped = %d, %v, want 1", dropped, err)
		}
		if _, _, dropped, err := s.ExportCursor(ctx, "exp_beta", api.ExportStreamAudit); err != nil || dropped != 1 {
			t.Fatalf("beta audit dropped = %d, %v, want 1", dropped, err)
		}

		// ExportStatus sums dropped across streams (1 flow + 1 audit = 2 for acme).
		st, err := s.ExportStatus(ctx, "exp_acme")
		if err != nil || st.Dropped != 2 || st.Sent != 2 {
			t.Fatalf("acme status = %+v, %v, want sent=2 dropped=2", st, err)
		}
		if lag, err := s.ExportLag(ctx, "acme", "exp_acme"); err != nil || lag != 2 {
			t.Fatalf("acme remaining lag = %d, %v, want 2", lag, err)
		}

		// Audit hash chain still verifies cleanly after retention.
		v, err := s.VerifyAudit(ctx)
		if err != nil || v.BadID != 0 || v.Entries != 1 {
			t.Fatalf("VerifyAudit after retention = %+v, %v", v, err)
		}
	})
}
