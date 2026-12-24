package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/ssf/ssftest"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/store"
)

const (
	signalsPath    = "/v1/admin/tenants/acme/signals"
	sessionRevoked = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
)

func signalStream(tr *ssftest.Transmitter) api.SignalStream {
	return api.SignalStream{Issuer: tr.URL, ClientID: ssftest.ClientID, ClientSecret: ssftest.ClientSecret}
}

func issSub(iss, sub string) map[string]any {
	return map[string]any{"format": "iss_sub", "iss": iss, "sub": sub}
}

func (e *env) pollSignalsOnce() {
	e.t.Helper()
	var wg sync.WaitGroup
	e.s.pollSignals(context.Background(), &wg)
	wg.Wait()
}

func (e *env) signalStatus() api.SignalStreamStatus {
	e.t.Helper()
	var c api.SignalStream
	if err := json.Unmarshal(e.adminDo("GET", signalsPath, nil, 200), &c); err != nil || c.Status == nil {
		e.t.Fatalf("stream %+v %v", c, err)
	}
	return *c.Status
}

func (e *env) signalEvents(query string) []api.SignalEvent {
	e.t.Helper()
	var l []api.SignalEvent
	if err := json.Unmarshal(e.adminDo("GET", signalsPath+"/events"+query, nil, 200), &l); err != nil {
		e.t.Fatal(err)
	}
	return l
}

// TestSignalsRecorded: an event about a user who signed in with OpenID Connect is recorded with
// that user, acknowledged once stored, and changes nothing for the user's device.
func TestSignalsRecorded(t *testing.T) {
	e := newEnv(t)
	key := e.setupTenant(1)
	er, _ := e.enroll(key)
	ctx := context.Background()
	tr := ssftest.New(t)
	if err := e.s.saveIdentity(ctx, "acme", "u1", store.UserIdentity{Issuer: "https://idp", Subject: "alice"}); err != nil {
		t.Fatal(err)
	}
	e.adminDo("PUT", signalsPath, signalStream(tr), 200)
	before, err := e.s.cfg.Store.GetDevice(ctx, er.DeviceID)
	if err != nil {
		t.Fatal(err)
	}

	tr.Queue("good", tr.Sign(tr.Claims("good", sessionRevoked, issSub("https://idp", "alice"), nil), nil))
	tr.Queue("stranger", tr.Sign(tr.Claims("stranger", sessionRevoked, issSub("https://idp", "bob"), nil), nil))
	tr.Queue("mail", tr.Sign(tr.Claims("mail", sessionRevoked, map[string]any{"format": "email", "email": "u1@acme"}, nil), nil))
	tr.Queue("new-type", tr.Sign(tr.Claims("new-type", "https://example.com/x", issSub("https://idp", "alice"), nil), nil))
	tr.Queue("bad", tr.Sign(tr.Claims("bad", sessionRevoked, issSub("https://idp", "alice"), nil), map[string]any{"alg": "none"}))
	e.pollSignalsOnce()
	if acked, _, _, _ := tr.State(); len(acked) != 0 {
		t.Fatalf("acknowledged %v before the next poll", acked)
	}
	e.pollSignalsOnce()
	acked, refused, waiting, _ := tr.State()
	if !slices.Equal(acked, []string{"good", "mail", "new-type", "stranger"}) || refused["bad"] != "invalid_request" || waiting != 0 {
		t.Fatalf("acknowledged %v, refused %v, waiting %d", acked, refused, waiting)
	}

	count := map[string]int{}
	for _, ev := range e.signalEvents("") {
		count[ev.Type+" "+ev.Result]++
		if ev.Result == "recorded" && (len(ev.Users) != 1 || ev.Users[0].ID != "u1") {
			t.Errorf("recorded event %+v, want user u1", ev)
		}
	}
	if len(count) != 3 || count["session-revoked recorded"] != 1 || count["session-revoked no-user"] != 2 || count["other ignored"] != 1 {
		t.Fatalf("events %v", count)
	}
	if st := e.signalStatus(); st.LastError != "" || st.LastSuccessAt.IsZero() || st.Refused != 1 || !strings.HasPrefix(st.LastRefused, "invalid_request") {
		t.Fatalf("status %+v", st)
	}
	if after, err := e.s.cfg.Store.GetDevice(ctx, er.DeviceID); err != nil || after != before {
		t.Fatalf("the device changed: %+v %v, was %+v", after, err, before)
	}
}

// TestSignalsRepeated: the leader stops after it stored an event and before it acknowledged it.
// The next leader gets the token again, acknowledges it and stores nothing new.
func TestSignalsRepeated(t *testing.T) {
	e := newEnv(t)
	e.setupTenant(1)
	tr := ssftest.New(t)
	e.adminDo("PUT", signalsPath, signalStream(tr), 200)
	tr.Queue("one", tr.Sign(tr.Claims("one", sessionRevoked, issSub("https://idp", "alice"), nil), nil))
	e.pollSignalsOnce()
	e.s.signals = newSignalPoller() // the new leader knows nothing
	e.pollSignalsOnce()
	if acked, _, _, _ := tr.State(); len(acked) != 0 {
		t.Fatalf("acknowledged %v too early", acked)
	}
	e.pollSignalsOnce()
	if acked, _, waiting, _ := tr.State(); !slices.Equal(acked, []string{"one"}) || waiting != 0 {
		t.Fatalf("acknowledged %v, waiting %d", acked, waiting)
	}
	if l := e.signalEvents(""); len(l) != 1 {
		t.Fatalf("events %+v, want one", l)
	}
}

// TestSignalsManyEvents: one turn drains several batches.
func TestSignalsManyEvents(t *testing.T) {
	e := newEnv(t)
	e.setupTenant(1)
	tr := ssftest.New(t)
	e.adminDo("PUT", signalsPath, signalStream(tr), 200)
	for i := range 120 {
		id := fmt.Sprintf("e%03d", i)
		tr.Queue(id, tr.Sign(tr.Claims(id, sessionRevoked, issSub("https://idp", "alice"), nil), nil))
	}
	e.pollSignalsOnce()
	if _, _, _, polls := tr.State(); polls != 3 {
		t.Errorf("%d polls, want 3", polls)
	}
	first := e.signalEvents("")
	if len(first) != 100 {
		t.Fatalf("%d events on the first page", len(first))
	}
	if rest := e.signalEvents(fmt.Sprintf("?limit=500&before=%d", first[99].ID)); len(rest) != 20 {
		t.Fatalf("%d events on the second page", len(rest))
	}
	for _, q := range []string{"?limit=0", "?limit=501", "?limit=x", "?before=0", "?before=x"} {
		e.adminDo("GET", signalsPath+"/events"+q, nil, 400)
	}
}

// TestSignalsProviderDown: a failure is shown without addresses or secrets, polling slows down,
// and nothing is lost.
func TestSignalsProviderDown(t *testing.T) {
	now := time.Now()
	e := newEnv(t)
	e.s.now = func() time.Time { return now }
	e.setupTenant(1)
	tr := ssftest.New(t)
	e.adminDo("PUT", signalsPath, signalStream(tr), 200)
	tr.Queue("one", tr.Sign(tr.Claims("one", sessionRevoked, issSub("https://idp", "alice"), nil), nil))

	tr.Handle("/poll", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "secret detail", http.StatusBadGateway) })
	e.pollSignalsOnce()
	if st := e.signalStatus(); st.LastError != "poll: HTTP 502" || !st.LastSuccessAt.IsZero() || st.LastPollAt.IsZero() {
		t.Fatalf("status %+v", st)
	}
	tr.Handle("/poll", nil)
	e.pollSignalsOnce() // still waiting after the error
	if _, _, _, polls := tr.State(); polls != 0 {
		t.Fatal("polled again at once after an error")
	}
	now = now.Add(time.Minute)
	e.pollSignalsOnce()
	if st := e.signalStatus(); st.LastError != "" || len(e.signalEvents("")) != 1 {
		t.Fatalf("after the provider came back: %+v", st)
	}

	tr.Close()
	now = now.Add(2 * time.Hour)
	e.pollSignalsOnce()
	if st := e.signalStatus(); !strings.HasPrefix(st.LastError, "transmitter metadata: connect:") || strings.Contains(st.LastError, "127.0.0.1") {
		t.Fatalf("status %+v", st)
	}
}

// TestSignalsInternalAddress: without -oidc-allow-private a tenant admin cannot make the
// Control Plane call an address of the internal network.
func TestSignalsInternalAddress(t *testing.T) {
	e := newEnvCfg(t, func(c *Config) { c.OIDCAllowPrivate = false })
	e.setupTenant(1)
	for _, u := range []string{"https://127.0.0.1", "http://localhost:8080", "https://10.0.0.1", "https://169.254.169.254"} {
		e.adminDo("PUT", signalsPath, api.SignalStream{Issuer: u, ClientID: "c", ClientSecret: "s"}, 400)
		e.adminDo("PUT", signalsPath, api.SignalStream{Issuer: "https://idp.example", TokenURL: u, ClientID: "c", ClientSecret: "s"}, 400)
	}
	// An address that the settings do not show is checked when it is dialled.
	tr := ssftest.New(t)
	if _, err := e.s.cfg.Store.UpdateSignalStream(context.Background(), "acme", func(*store.SignalStream) (store.SignalStream, error) {
		return store.SignalStream{Issuer: tr.URL, ClientID: "c", ClientSecret: "s", UpdatedAt: time.Now()}, nil
	}); err != nil {
		t.Fatal(err)
	}
	e.pollSignalsOnce()
	if st := e.signalStatus(); st.LastError != errOIDCAddrDisallowed.Error() {
		t.Fatalf("status %+v", st)
	}
}

func TestSignalsSettings(t *testing.T) {
	e := newEnv(t)
	e.setupTenant(1)
	e.adminDo("GET", signalsPath, nil, 404)
	e.adminDo("DELETE", signalsPath, nil, 404)
	good := api.SignalStream{Issuer: "https://idp.example", ClientID: "c", ClientSecret: "top-secret", MatchEmail: true}
	for name, change := range map[string]func(*api.SignalStream){
		"no issuer":              func(c *api.SignalStream) { c.Issuer = "" },
		"issuer without TLS":     func(c *api.SignalStream) { c.Issuer = "http://idp.example" },
		"issuer with user":       func(c *api.SignalStream) { c.Issuer = "https://a:b@idp.example" },
		"token URL without TLS":  func(c *api.SignalStream) { c.TokenURL = "http://idp.example/token" },
		"no client ID":           func(c *api.SignalStream) { c.ClientID = " " },
		"no secret":              func(c *api.SignalStream) { c.ClientSecret = "" },
		"secret of a huge size":  func(c *api.SignalStream) { c.ClientSecret = strings.Repeat("x", signalMaxSecret+1) },
		"stream ID of huge size": func(c *api.SignalStream) { c.StreamID = strings.Repeat("x", signalMaxField+1) },
	} {
		c := good
		change(&c)
		if resp, _ := e.do(e.admin, "PUT", signalsPath, c, map[string]string{"Authorization": "Bearer " + testToken}); resp.StatusCode != 400 {
			t.Errorf("%s: status %d, want 400", name, resp.StatusCode)
		}
	}
	if b := e.adminDo("PUT", signalsPath, good, 200); strings.Contains(string(b), "top-secret") || !strings.Contains(string(b), `"hasSecret":true`) {
		t.Fatalf("answer to PUT: %s", b)
	}
	if b := e.adminDo("GET", signalsPath, nil, 200); strings.Contains(string(b), "top-secret") {
		t.Fatalf("GET shows the secret: %s", b)
	}

	// The stored secret stays with the address it was given for.
	keep := good
	keep.ClientSecret, keep.MatchEmail = "", false
	e.adminDo("PUT", signalsPath, keep, 200)
	if c, err := e.s.cfg.Store.GetSignalStream(context.Background(), "acme"); err != nil || c.ClientSecret != "top-secret" || c.MatchEmail {
		t.Fatalf("stored %+v %v", c, err)
	}
	moved := keep
	moved.Issuer = "https://evil.example"
	e.adminDo("PUT", signalsPath, moved, 400)
	moved = keep
	moved.TokenURL = "https://evil.example/token"
	e.adminDo("PUT", signalsPath, moved, 400)

	// Roles, and a change by someone else in between.
	viewer, admin := e.mintTenantToken("acme", "viewer"), e.mintTenantToken("acme", "admin")
	e.doAuth(viewer, "GET", signalsPath, nil, 200)
	e.doAuth(viewer, "GET", signalsPath+"/events", nil, 200)
	e.doAuth(viewer, "PUT", signalsPath, good, 403)
	e.doAuth(viewer, "DELETE", signalsPath, nil, 403)
	old := map[string]string{"Authorization": "Bearer " + admin, "If-Match": `"old"`}
	for _, m := range []string{"PUT", "DELETE"} {
		if resp, _ := e.do(e.admin, m, signalsPath, good, old); resp.StatusCode != http.StatusPreconditionFailed {
			t.Errorf("%s with an old ETag: %d", m, resp.StatusCode)
		}
	}
	e.doAuth(admin, "DELETE", signalsPath, nil, 204)
}

// TestIdentityStoredAtSignIn: enrolment through an OpenID provider stores who the user is there.
func TestIdentityStoredAtSignIn(t *testing.T) {
	idp := newFakeIDP(t)
	idp.customEmail = "carol@acme.example"
	e := newEnv(t)
	e.setupTenant(1)
	e.adminDo("PUT", "/v1/admin/tenants/acme/oidc", api.TenantOIDC{Issuer: idp.server.URL, ClientID: "app", GroupRoles: map[string]string{"admins": "admin"}}, 200)
	cli := noRedirectClient(e)
	resp, _ := e.do(cli, "GET", "/v1/enroll/oidc/acme/start?return_to=http%3A%2F%2F127.0.0.1%3A53111%2Fcb", nil, nil)
	idpResp, err := cli.Get(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	_ = idpResp.Body.Close()
	_, query, _ := strings.Cut(idpResp.Header.Get("Location"), "?")
	if resp, b := e.do(cli, "GET", "/v1/auth/oidc/callback?"+query, nil, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("callback: %d %s", resp.StatusCode, b)
	}
	ctx := context.Background()
	u, err := e.s.cfg.Store.UserByEmail(ctx, "acme", "carol@acme.example")
	if err != nil {
		t.Fatal(err)
	}
	want := store.UserIdentity{Issuer: idp.server.URL, Subject: "sub-alice-1234"}
	if id, err := e.s.cfg.Store.GetUserIdentity(ctx, "acme", u.ID); err != nil || id != want {
		t.Fatalf("identity %+v %v, want %+v", id, err, want)
	}
	if _, err := e.s.cfg.Store.GetUserIdentity(ctx, "acme", "u1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("identity of a user who did not sign in: %v", err)
	}
	var x api.UserExport
	if err := json.Unmarshal(e.adminDo("POST", "/v1/admin/tenants/acme/users/"+u.ID+"/export", nil, 200), &x); err != nil || x.Identity == nil || x.Identity.Subject != want.Subject {
		t.Fatalf("export %+v %v", x.Identity, err)
	}
}
