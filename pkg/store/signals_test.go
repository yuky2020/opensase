package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

var signalNow = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func putSignalStream(ctx context.Context, t *testing.T, s *Store, tenant string, matchEmail bool) SignalStream {
	t.Helper()
	c, err := s.UpdateSignalStream(ctx, tenant, func(*SignalStream) (SignalStream, error) {
		return SignalStream{
			Issuer: "https://idp", StreamID: "s1", TokenURL: "https://idp/token", ClientID: "c", ClientSecret: "signal-secret",
			MatchEmail: matchEmail, UpdatedAt: signalNow,
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSignalStream(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		s.UseSealer(fakeSealer{key: 7})
		seedTwoTenants(t, s)
		if _, err := s.GetSignalStream(ctx, "acme"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("no stream: %v", err)
		}
		if _, err := s.UpdateSignalStream(ctx, "ghost", func(*SignalStream) (SignalStream, error) { return SignalStream{}, nil }); !errors.Is(err, ErrNotFound) {
			t.Fatalf("unknown tenant: %v", err)
		}
		first := putSignalStream(ctx, t, s, "acme", true)
		got, err := s.GetSignalStream(ctx, "acme")
		if err != nil || got != first || got.ClientSecret != "signal-secret" || !got.MatchEmail {
			t.Fatalf("got %+v %v, want %+v", got, err, first)
		}
		var raw string
		if err := s.db.QueryRowContext(ctx, `SELECT client_secret FROM tenant_signals WHERE tenant_id = 'acme'`).Scan(&raw); err != nil || !strings.HasPrefix(raw, sealedPrefix) {
			t.Fatalf("stored secret is not sealed: %v", err)
		}
		if l, err := s.SignalTenants(ctx); err != nil || !slices.Equal(l, []string{"acme"}) {
			t.Fatalf("tenants %v %v", l, err)
		}

		// Status: an error keeps the last success, a success clears the error.
		steps := []struct {
			err     string
			refused int
			reason  string
			want    SignalStatus
		}{
			{"", 0, "", SignalStatus{LastPollAt: signalNow, LastSuccessAt: signalNow}},
			{"poll: HTTP 500", 2, "invalid_key: x", SignalStatus{
				LastPollAt: signalNow.Add(time.Minute), LastSuccessAt: signalNow, LastError: "poll: HTTP 500",
				Refused: 2, LastRefusedAt: signalNow.Add(time.Minute), LastRefused: "invalid_key: x",
			}},
			{"", 0, "", SignalStatus{
				LastPollAt: signalNow.Add(2 * time.Minute), LastSuccessAt: signalNow.Add(2 * time.Minute),
				Refused: 2, LastRefusedAt: signalNow.Add(time.Minute), LastRefused: "invalid_key: x",
			}},
		}
		for i, st := range steps {
			if err := s.SetSignalPoll(ctx, "acme", first.Revision, signalNow.Add(time.Duration(i)*time.Minute), st.err, st.refused, st.reason); err != nil {
				t.Fatal(err)
			}
			if got, err := s.GetSignalStream(ctx, "acme"); err != nil || got.Status != st.want {
				t.Fatalf("step %d: status %+v %v, want %+v", i, got.Status, err, st.want)
			}
		}

		// A new save has a new revision and no status; the old revision is good for nothing.
		second := putSignalStream(ctx, t, s, "acme", false)
		if got, _ := s.GetSignalStream(ctx, "acme"); got.Status != (SignalStatus{}) || second.Revision == first.Revision {
			t.Fatalf("after a new save: %+v", got)
		}
		if err := s.SetSignalPoll(ctx, "acme", first.Revision, signalNow, "", 0, ""); !errors.Is(err, ErrNotFound) {
			t.Fatalf("poll result of an old revision: %v", err)
		}
		if _, err := s.AddSignalEvent(ctx, first.Revision, SignalEvent{TenantID: "acme", JTI: "x"}, SignalSubject{}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("event of an old revision: %v", err)
		}
		if err := s.DeleteSignalStream(ctx, "acme", first.Revision); !errors.Is(err, ErrNotFound) {
			t.Fatalf("delete an old revision: %v", err)
		}
		if err := s.DeleteSignalStream(ctx, "acme", second.Revision); err != nil {
			t.Fatal(err)
		}
		if err := s.DeleteSignalStream(ctx, "acme", ""); !errors.Is(err, ErrNotFound) {
			t.Fatalf("delete nothing: %v", err)
		}
	})
}

// TestSignalSecretSealing: a secret stored before sealing was on is sealed later, and a new
// installation key re-seals it.
func TestSignalSecretSealing(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		seedTwoTenants(t, s)
		putSignalStream(ctx, t, s, "acme", false)
		s.UseSealer(fakeSealer{key: 1})
		if n, err := s.SealLegacySecrets(ctx); err != nil || n != 1 {
			t.Fatalf("sealed %d %v", n, err)
		}
		if n, err := s.RekeySecrets(ctx, fakeSealer{key: 1}, fakeSealer{key: 2}, nil); err != nil || n != 1 {
			t.Fatalf("re-sealed %d %v", n, err)
		}
		if _, err := s.GetSignalStream(ctx, "acme"); err == nil {
			t.Fatal("the old key still opens the secret")
		}
		s.UseSealer(fakeSealer{key: 2})
		if c, err := s.GetSignalStream(ctx, "acme"); err != nil || c.ClientSecret != "signal-secret" {
			t.Fatalf("new key: %q %v", c.ClientSecret, err)
		}
	})
}

func TestSignalEventMatching(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		seedTwoTenants(t, s) // acme: u1 a@acme; beta: u-beta b@beta
		for _, u := range []User{
			{ID: "u2", Email: "moved@acme"}, {ID: "u3", Email: "Same@acme"}, {ID: "u4", Email: "same@acme"}, {ID: "local", Email: "local@acme"},
		} {
			u.TenantID = "acme"
			if err := s.CreateUser(ctx, u); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.CreateLocalAccount(ctx, LocalAccount{UserID: "local", TenantID: "acme", CreatedAt: signalNow, UpdatedAt: signalNow}); err != nil {
			t.Fatal(err)
		}
		alice := UserIdentity{Issuer: "https://idp", Subject: "alice"}
		for _, set := range []struct {
			tenant, user string
			id           UserIdentity
		}{
			{"acme", "u1", UserIdentity{Issuer: "https://idp", Subject: "before"}}, {"acme", "u1", alice}, {"acme", "u2", alice},
			{"beta", "u-beta", alice},
			{"acme", "local", UserIdentity{Issuer: "https://idp", Subject: "local"}},
			{"beta", "u3", UserIdentity{Issuer: "https://idp", Subject: "wrong-tenant"}},
		} {
			if err := s.SetUserIdentity(ctx, set.tenant, set.user, set.id, signalNow); err != nil {
				t.Fatal(err)
			}
		}
		if id, err := s.GetUserIdentity(ctx, "acme", "u1"); err != nil || id != alice {
			t.Fatalf("identity %+v %v", id, err)
		}
		if _, err := s.GetUserIdentity(ctx, "acme", "local"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a local user got an identity: %v", err)
		}

		for i, tc := range []struct {
			name       string
			subj       SignalSubject
			matchEmail bool
			ignored    bool
			want       []string
			result     string
		}{
			{"identity of two users", SignalSubject{Identity: alice}, false, false, []string{"u1", "u2"}, SignalRecorded},
			{"earlier identity", SignalSubject{Identity: UserIdentity{Issuer: "https://idp", Subject: "before"}}, true, false, nil, SignalNoUser},
			{"other issuer", SignalSubject{Identity: UserIdentity{Issuer: "https://other", Subject: "alice"}}, true, false, nil, SignalNoUser},
			{"local identity", SignalSubject{Identity: UserIdentity{Issuer: "https://idp", Subject: "local"}}, true, false, nil, SignalNoUser},
			{"identity set through another tenant", SignalSubject{Identity: UserIdentity{Issuer: "https://idp", Subject: "wrong-tenant"}}, true, false, nil, SignalNoUser},
			{"email not allowed", SignalSubject{Email: "a@acme"}, false, false, nil, SignalNoUser},
			{"email", SignalSubject{Email: "A@acme"}, true, false, []string{"u1"}, SignalRecorded},
			{"email of two users", SignalSubject{Email: "same@acme"}, true, false, nil, SignalNoUser},
			{"email of another tenant", SignalSubject{Email: "b@beta"}, true, false, nil, SignalNoUser},
			{"email of a local user", SignalSubject{Email: "local@acme"}, true, false, nil, SignalNoUser},
			{"no subject", SignalSubject{}, true, false, nil, SignalNoUser},
			{"ignored type", SignalSubject{Identity: alice}, true, true, nil, SignalIgnored},
		} {
			t.Run(tc.name, func(t *testing.T) {
				c := putSignalStream(ctx, t, s, "acme", tc.matchEmail)
				ev := SignalEvent{TenantID: "acme", Issuer: "https://idp", JTI: fmt.Sprint("m", i), Type: "session-revoked", EventAt: signalNow, ReceivedAt: signalNow}
				if tc.ignored {
					ev.Result = SignalIgnored
				}
				if out, err := s.AddSignalEvent(ctx, c.Revision, ev, tc.subj); err != nil || out != (SignalOutcome{Added: true, Result: tc.result}) {
					t.Fatalf("outcome %+v %v", out, err)
				}
				l, err := s.ListSignalEvents(ctx, "acme", "", 0, 1)
				if err != nil || len(l) != 1 || l[0].JTI != ev.JTI || l[0].Result != tc.result {
					t.Fatalf("listed %+v %v, want result %s", l, err, tc.result)
				}
				var got []string
				for _, u := range l[0].Users {
					got = append(got, u.ID)
				}
				if !slices.Equal(got, tc.want) {
					t.Fatalf("users %v, want %v", got, tc.want)
				}
			})
		}
	})
}

func TestSignalEvents(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		seedTwoTenants(t, s)
		alice := UserIdentity{Issuer: "https://idp", Subject: "alice"}
		if err := s.SetUserIdentity(ctx, "acme", "u1", alice, signalNow); err != nil {
			t.Fatal(err)
		}
		rev := map[string]string{}
		for _, tenant := range []string{"acme", "beta"} {
			rev[tenant] = putSignalStream(ctx, t, s, tenant, false).Revision
		}
		add := func(tenant, issuer, jti string, at time.Time) bool {
			t.Helper()
			out, err := s.AddSignalEvent(ctx, rev[tenant], SignalEvent{
				TenantID: tenant, Issuer: issuer, JTI: jti, Type: "session-revoked", EventAt: at, ReceivedAt: at,
			}, SignalSubject{Identity: alice})
			if err != nil {
				t.Fatal(err)
			}
			return out.Added
		}
		old := signalNow.Add(-9 * 24 * time.Hour)
		if !add("acme", "https://idp", "e1", old) || add("acme", "https://idp", "e1", signalNow) {
			t.Fatal("the same token ID was not recognised")
		}
		if !add("beta", "https://idp", "e1", signalNow) || !add("acme", "https://other", "e1", signalNow) || !add("acme", "https://idp", "e2", signalNow) {
			t.Fatal("a token ID of another tenant or issuer was taken for a repeated one")
		}
		if n, err := s.CountSignalEvents(ctx, "acme"); err != nil || n != 3 {
			t.Fatalf("count %d %v", n, err)
		}
		page, err := s.ListSignalEvents(ctx, "acme", "", 0, 2)
		if err != nil || len(page) != 2 || page[0].JTI != "e2" || !page[0].EventAt.Equal(signalNow) {
			t.Fatalf("first page %+v %v", page, err)
		}
		rest, err := s.ListSignalEvents(ctx, "acme", "u1", page[1].ID, 2)
		if err != nil || len(rest) != 1 || !rest[0].EventAt.Equal(old) || len(rest[0].Users) != 1 {
			t.Fatalf("second page %+v %v", rest, err)
		}
		if l, err := s.ListSignalEvents(ctx, "acme", "u-beta", 0, 9); err != nil || len(l) != 0 {
			t.Fatalf("events of another user: %+v %v", l, err)
		}

		if d, err := s.ExportUser(ctx, "acme", "u1"); err != nil || d.Identity == nil || *d.Identity != alice || len(d.Signals) != 3 {
			t.Fatalf("export %+v %v", d, err)
		}
		if n, err := s.DeleteSignalEventsBefore(ctx, signalNow.Add(-8*24*time.Hour)); err != nil || n != 1 {
			t.Fatalf("expired %d %v", n, err)
		}
		if _, err := s.EraseUser(ctx, "acme", "u1"); err != nil {
			t.Fatal(err)
		}
		// The event stays, so that its token ID is still known, but no longer names the user.
		if l, err := s.ListSignalEvents(ctx, "acme", "", 0, 9); err != nil || len(l) != 2 || len(l[0].Users)+len(l[1].Users) != 0 {
			t.Fatalf("after erasure: %+v %v", l, err)
		}
		if _, err := s.GetUserIdentity(ctx, "acme", "u1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("identity after erasure: %v", err)
		}
	})
}

func TestSignalReaction(t *testing.T) {
	runOnBothEngines(t, func(t *testing.T, s *Store) {
		ctx := context.Background()
		seedTwoTenants(t, s)
		const users = 30 // with u1: 31 active users, so the brake allows 6
		for i := range users {
			id := fmt.Sprintf("p%02d", i)
			if err := s.CreateUser(ctx, User{ID: id, TenantID: "acme", Email: id + "@acme"}); err != nil {
				t.Fatal(err)
			}
			if err := s.SetUserIdentity(ctx, "acme", id, UserIdentity{Issuer: "https://idp", Subject: id}, signalNow); err != nil {
				t.Fatal(err)
			}
			for _, dev := range []string{"a", "b"} {
				addSignalDevice(ctx, t, s, id+dev, id, signalNow.Add(-time.Hour))
			}
		}
		save := func(session, credential bool) string {
			t.Helper()
			c, err := s.UpdateSignalStream(ctx, "acme", func(*SignalStream) (SignalStream, error) {
				return SignalStream{Issuer: "https://idp", ClientID: "c", ClientSecret: "x", UpdatedAt: signalNow, ReactSession: session, ReactCredential: credential}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			return c.Revision
		}
		n := 0
		add := func(rev, typ, detail, sub string, at time.Time) SignalOutcome {
			t.Helper()
			n++
			out, err := s.AddSignalEvent(ctx, rev, SignalEvent{
				TenantID: "acme", Issuer: "https://idp", JTI: fmt.Sprint("r", n), Type: typ, Detail: detail, EventAt: at, ReceivedAt: signalNow,
			}, SignalSubject{Identity: UserIdentity{Issuer: "https://idp", Subject: sub}})
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		since := func(dev string) time.Time {
			t.Helper()
			d, err := s.GetDevice(ctx, dev)
			if err != nil {
				t.Fatal(err)
			}
			if d.SignInRequired() != (!d.SignInSince.IsZero() && !d.AuthAt.After(d.SignInSince)) {
				t.Fatalf("device %+v", d)
			}
			return d.SignInSince
		}

		// Which events have an effect.
		event := signalNow.Add(-time.Minute)
		if out := add(save(false, false), "session-revoked", "", "p00", event); out.Result != SignalRecorded || !since("p00a").IsZero() {
			t.Fatalf("reaction without a setting: %+v", out)
		}
		if out := add(save(true, false), "credential-change", "revoke", "p00", event); out.Result != SignalRecorded {
			t.Fatalf("credential event: %+v", out)
		}
		both := save(true, true)
		for _, tc := range []struct{ typ, detail, want string }{
			{"credential-change", "create", SignalRecorded}, {"risk-level-change", "high", SignalRecorded},
			{"device-compliance-change", "not-compliant", SignalRecorded}, {"credential-change", "delete", SignalSignIn},
		} {
			if out := add(both, tc.typ, tc.detail, "p00", event); out.Result != tc.want {
				t.Errorf("%s %s: %+v, want %s", tc.typ, tc.detail, out, tc.want)
			}
		}
		if !since("p00a").Equal(event) || !since("p00b").Equal(event) || !since("p01a").IsZero() {
			t.Fatal("not exactly the devices of the user need a sign-in")
		}

		// A sign-in later than the event wins; an event from the future counts from now; a
		// site connector and a gateway stay as they are.
		if err := s.SetDeviceAuthAt(ctx, "p01a", event.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.ExecContext(ctx, `INSERT INTO device_routes(tenant_id, device_id, cidr) VALUES ('acme', 'p02a', '10.9.0.0/24')`); err != nil {
			t.Fatal(err)
		}
		add(both, "session-revoked", "", "p01", event)
		add(both, "session-revoked", "", "p02", signalNow.Add(24*time.Hour))
		if !since("p01a").IsZero() || !since("p01b").Equal(event) || !since("p02a").IsZero() || !since("p02b").Equal(signalNow) {
			t.Fatalf("since %v %v %v %v", since("p01a"), since("p01b"), since("p02a"), since("p02b"))
		}

		// Pending until compiled, and again if it changed meanwhile.
		pending := func() []Device {
			t.Helper()
			l, err := s.PendingSignIns(ctx, "acme")
			if err != nil {
				t.Fatal(err)
			}
			return l
		}
		l := pending()
		if len(l) != 4 {
			t.Fatalf("pending %+v", l)
		}
		add(both, "session-revoked", "", "p00", event.Add(time.Second))
		for _, d := range l {
			if err := s.SignInCompiled(ctx, d); err != nil {
				t.Fatal(err)
			}
		}
		if l = pending(); len(l) != 2 || l[0].ID != "p00a" {
			t.Fatalf("pending %+v, want the two devices that changed again", l)
		}

		// The safety brake: 6 of 31 users are under 20 %, the 7th is not. Users count once.
		both = save(true, true)
		for i := 10; i < 16; i++ {
			for range 2 {
				if out := add(both, "session-revoked", "", fmt.Sprintf("p%02d", i), event.Add(time.Duration(n)*time.Second/100)); out.Paused || out.Result == SignalHeld {
					t.Fatalf("user %d: %+v", i, out)
				}
			}
		}
		if out := add(both, "session-revoked", "", "p16", event); out != (SignalOutcome{Added: true, Result: SignalHeld, Paused: true}) || !since("p16a").IsZero() {
			t.Fatalf("over the limit: %+v", out)
		}
		if out := add(both, "session-revoked", "", "p17", event); out != (SignalOutcome{Added: true, Result: SignalHeld}) {
			t.Fatalf("while paused: %+v", out)
		}
		if c, err := s.GetSignalStream(ctx, "acme"); err != nil || !c.Status.PausedAt.Equal(signalNow) {
			t.Fatalf("status %+v %v", c.Status, err)
		}
		both = save(true, true) // the admin decided
		if out := add(both, "session-revoked", "", "p17", event); out.Result != SignalSignIn || since("p16a").Equal(event) {
			t.Fatalf("after the pause: %+v", out)
		}

		// The audit log has every reaction and stays a valid chain.
		entries, err := s.ListAudit(ctx, AuditFilter{TenantID: "acme", Limit: 500})
		if err != nil {
			t.Fatal(err)
		}
		count := map[string]int{}
		for _, e := range entries {
			count[e.Method]++
		}
		if count["signals.paused"] != 1 || count["signals.sign-in-required"] < 9 {
			t.Fatalf("audit %v", count)
		}
		if v, err := s.VerifyAudit(ctx); err != nil || v.BadID != 0 {
			t.Fatalf("audit chain %+v %v", v, err)
		}

		// No reactions any more: the devices are released, and their snapshots are due.
		for _, d := range pending() {
			_ = s.SignInCompiled(ctx, d)
		}
		save(false, false)
		if !since("p00a").IsZero() || len(pending()) < 9 {
			t.Fatalf("not released: %v, %d pending", since("p00a"), len(pending()))
		}
	})
}

func addSignalDevice(ctx context.Context, t *testing.T, s *Store, id, user string, authAt time.Time) {
	t.Helper()
	sum := sha256.Sum256([]byte(id))
	hash := sum[:]
	if err := s.CreateProvisioningKey(ctx, ProvisioningKey{Hash: hash, TenantID: "acme", UserID: user, MaxUses: 1, ExpiresAt: signalNow.Add(time.Hour), AuthAt: authAt}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enroll(ctx, hash, signalNow, func(Enrollment) (Device, error) {
		return Device{ID: id, Name: id, Platform: "linux", CertSerial: id}, nil
	}); err != nil {
		t.Fatal(err)
	}
}
