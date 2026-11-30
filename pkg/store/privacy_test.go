package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

// enrollFor enrolls device id for userID in tenant acme.
func enrollFor(t *testing.T, s *Store, userID, id string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	h := sha256.Sum256([]byte("key-" + id))
	if err := s.CreateProvisioningKey(ctx, ProvisioningKey{Hash: h[:], TenantID: "acme", UserID: userID, MaxUses: 1, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enroll(ctx, h[:], now, func(Enrollment) (Device, error) {
		return Device{ID: id, Name: id, Platform: "linux", CertSerial: "serial-" + id}, nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestExportAndEraseUser(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Second)
		seed(t, s) // tenant acme, user u1
		if err := s.CreateUser(ctx, User{ID: "u2", TenantID: "acme", Email: "b@acme", Name: "B"}); err != nil {
			t.Fatal(err)
		}
		enrollFor(t, s, "u1", "d1", now)
		enrollFor(t, s, "u2", "d2", now)
		if err := s.SetUserGroups(ctx, "acme", "u1", []string{"eng"}); err != nil {
			t.Fatal(err)
		}
		if err := s.PutUserRules(ctx, "acme", "u1", api.UserRules{}); err != nil {
			t.Fatal(err)
		}
		if err := s.SetDevicePosture(ctx, "acme", "d1", api.Posture{OS: "linux", CollectedAt: now}, nil, now); err != nil {
			t.Fatal(err)
		}
		flow := func(dev string) api.FlowRecord {
			return api.FlowRecord{Start: now, DeviceID: dev, Where: "edge"}
		}
		if err := s.InsertFlows(ctx, "acme", []api.FlowRecord{flow("d1"), flow("d1"), flow("d2")}); err != nil {
			t.Fatal(err)
		}
		smp := []api.ExperienceSample{{At: now, EdgeID: "e1", RTTms: 1}}
		for _, d := range []string{"d1", "d2"} {
			if err := s.InsertExperience(ctx, "acme", d, smp); err != nil {
				t.Fatal(err)
			}
		}

		got, err := s.ExportUser(ctx, "acme", "u1")
		if err != nil {
			t.Fatal(err)
		}
		if got.User.Email != "a@acme" || len(got.Groups) != 1 || len(got.Devices) != 1 || got.Rules == nil ||
			len(got.Posture) != 1 || len(got.Flows) != 2 || len(got.Experience) != 1 {
			t.Fatalf("export: %+v", got)
		}
		for _, f := range got.Flows {
			if f.DeviceID != "d1" {
				t.Fatalf("export leaked another user's flow: %+v", f)
			}
		}
		// Another tenant's admin cannot reach the user.
		if _, err := s.ExportUser(ctx, "other", "u1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("export other tenant: %v", err)
		}
		if _, err := s.EraseUser(ctx, "other", "u1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("erase other tenant: %v", err)
		}

		e, err := s.EraseUser(ctx, "acme", "u1")
		if err != nil {
			t.Fatal(err)
		}
		if len(e.Devices) != 1 || e.Devices[0] != "d1" || e.Flows != 2 || e.Experience != 1 {
			t.Fatalf("erased: %+v", e)
		}
		if _, err := s.GetUser(ctx, "acme", "u1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("user still there: %v", err)
		}
		if _, err := s.DevicePosture(ctx, "d1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("posture still there: %v", err)
		}
		if devs, _ := s.ListDevices(ctx, DeviceFilter{TenantID: "acme", IncludeRevoked: true}); len(devs) != 1 || devs[0].ID != "d2" {
			t.Fatalf("devices after erase: %+v", devs)
		}
		// The other user's data is untouched.
		if flows, _ := s.ListFlows(ctx, "acme", 100); len(flows) != 1 || flows[0].DeviceID != "d2" {
			t.Fatalf("flows after erase: %+v", flows)
		}
		if rows, _ := s.ExperienceSince(ctx, "acme", now.Add(-time.Hour), ""); len(rows) != 1 || rows[0].DeviceID != "d2" {
			t.Fatalf("experience after erase: %+v", rows)
		}
		if _, err := s.EraseUser(ctx, "acme", "u1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("second erase: %v", err)
		}
	})
}
