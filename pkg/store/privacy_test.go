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
			len(got.Posture) != 1 {
			t.Fatalf("export: %+v", got)
		}
		flows, samples := exportLists(t, s, "acme", "u1")
		if len(flows) != 2 || len(samples) != 1 {
			t.Fatalf("export: %d flows, %d samples", len(flows), len(samples))
		}
		for _, f := range flows {
			if f.DeviceID != "d1" {
				t.Fatalf("export leaked another user's flow: %+v", f)
			}
		}
		// Another tenant's admin cannot reach the user.
		if _, err := s.ExportUser(ctx, "other", "u1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("export other tenant: %v", err)
		}
		if f, x := exportLists(t, s, "other", "u1"); len(f)+len(x) != 0 {
			t.Fatalf("export other tenant: %d flows, %d samples", len(f), len(x))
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

// exportLists collects the pages of UserFlows and UserExperience. Each page also runs a query,
// which would wait forever with SQLite if the page's own query were still open.
func exportLists(t *testing.T, s *Store, tenant, user string) (flows []api.FlowRecord, samples []ExperienceRow) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ping := func() error { _, err := s.ListUsers(ctx, tenant); return err }
	if err := s.UserFlows(ctx, tenant, user, func(p []api.FlowRecord) error {
		flows = append(flows, p...)
		return ping()
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.UserExperience(ctx, tenant, user, func(p []ExperienceRow) error {
		samples = append(samples, p...)
		return ping()
	}); err != nil {
		t.Fatal(err)
	}
	return flows, samples
}

// TestExportPages checks that paging neither skips nor repeats a record, also when many
// samples share one second and another user's records lie between.
func TestExportPages(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		now := time.Now().UTC().Truncate(time.Second)
		seed(t, s)
		if err := s.CreateUser(ctx, User{ID: "u2", TenantID: "acme", Email: "b@acme", Name: "B"}); err != nil {
			t.Fatal(err)
		}
		enrollFor(t, s, "u1", "d1", now)
		enrollFor(t, s, "u2", "d2", now)
		const n = 2*exportPage + 7
		var flows []api.FlowRecord
		var smp []api.ExperienceSample
		for i := range n {
			flows = append(flows, api.FlowRecord{Start: now, DeviceID: "d1", BytesOut: uint64(i)}, api.FlowRecord{Start: now, DeviceID: "d2"})
			// 700 samples per second, newest first: insertion order is not time order.
			smp = append(smp, api.ExperienceSample{At: now.Add(-time.Duration(i/700) * time.Second), EdgeID: "e1", RTTms: float64(i)})
		}
		if err := s.InsertFlows(ctx, "acme", flows); err != nil {
			t.Fatal(err)
		}
		for _, d := range []string{"d1", "d2"} {
			if err := s.InsertExperience(ctx, "acme", d, smp); err != nil {
				t.Fatal(err)
			}
		}
		gotF, gotX := exportLists(t, s, "acme", "u1")
		if len(gotF) != n || len(gotX) != n {
			t.Fatalf("got %d flows and %d samples, want %d", len(gotF), len(gotX), n)
		}
		for i, f := range gotF {
			if f.DeviceID != "d1" || f.BytesOut != uint64(i) {
				t.Fatalf("flow %d: %+v", i, f)
			}
		}
		seen := map[float64]bool{}
		for i, x := range gotX {
			if x.DeviceID != "d1" || seen[x.RTTms] || i > 0 && x.At.Before(gotX[i-1].At) {
				t.Fatalf("sample %d: %+v", i, x)
			}
			seen[x.RTTms] = true
		}
		stop := errors.New("stop")
		calls := 0
		if err := s.UserFlows(ctx, "acme", "u1", func([]api.FlowRecord) error { calls++; return stop }); !errors.Is(err, stop) || calls != 1 {
			t.Fatalf("after an error: %v, %d calls", err, calls)
		}
	})
}
