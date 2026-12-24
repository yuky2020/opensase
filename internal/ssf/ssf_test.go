package ssf

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/ssf/ssftest"
)

const (
	revoked    = caepType + "session-revoked"
	credential = caepType + "credential-change"
)

var alice = map[string]any{"format": "iss_sub", "iss": "https://idp.example", "sub": "alice"}

func config(tr *ssftest.Transmitter) Config {
	return Config{Issuer: tr.URL, ClientID: ssftest.ClientID, ClientSecret: ssftest.ClientSecret, HTTP: http.DefaultClient, Now: time.Now}
}

func connect(t *testing.T, tr *ssftest.Transmitter) *Receiver {
	t.Helper()
	r, err := Connect(context.Background(), config(tr))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestTokenChecks: every token that fails a check is refused with the right code, and gives no
// event.
func TestTokenChecks(t *testing.T) {
	now := time.Now()
	type obj = map[string]any
	for _, tc := range []struct {
		name   string
		claims func(c obj)
		header obj
		token  func(tr *ssftest.Transmitter, good string) string
		code   string // "" = accepted
	}{
		{name: "valid"},
		{name: "typ with prefix and case", header: obj{"typ": "application/SecEvent+JWT"}},
		{name: "audience list", claims: func(c obj) { c["aud"] = []string{ssftest.Audience} }},
		{name: "clock a little ahead", claims: func(c obj) { c["iat"] = now.Add(4 * time.Minute).Unix() }},
		{name: "six days old", claims: func(c obj) { c["iat"] = now.Add(-6 * 24 * time.Hour).Unix() }},

		{name: "alg none", header: obj{"alg": "none"}, code: CodeInvalidRequest},
		{name: "alg none without signature", header: obj{"alg": "none"}, code: CodeInvalidRequest,
			token: func(_ *ssftest.Transmitter, s string) string { return s[:strings.LastIndex(s, ".")+1] }},
		{name: "alg HS256", header: obj{"alg": "HS256"}, code: CodeInvalidRequest},
		{name: "alg ES256", header: obj{"alg": "ES256"}, code: CodeInvalidRequest},
		{name: "ID token type", header: obj{"typ": "JWT"}, code: CodeInvalidRequest},
		{name: "no type", header: obj{"typ": ""}, code: CodeInvalidRequest},
		{name: "critical header", header: obj{"crit": []string{"x"}, "x": 1}, code: CodeInvalidRequest},
		{name: "unknown key", header: obj{"kid": "k2"}, code: CodeInvalidKey},
		{name: "changed claims", code: CodeInvalidRequest, token: func(tr *ssftest.Transmitter, s string) string {
			other := tr.Sign(tr.Claims("id", revoked, obj{"format": "iss_sub", "iss": "https://idp.example", "sub": "bob"}, nil), nil)
			g, o := strings.Split(s, "."), strings.Split(other, ".")
			return g[0] + "." + o[1] + "." + g[2]
		}},
		{name: "signed by someone else", code: CodeInvalidRequest, token: func(tr *ssftest.Transmitter, _ string) string {
			return ssftest.New(t).Sign(tr.Claims("id", revoked, alice, nil), nil)
		}},
		{name: "not a token", code: CodeInvalidRequest, token: func(*ssftest.Transmitter, string) string { return "x" }},
		{name: "too large", code: CodeInvalidRequest, claims: func(c obj) { c["pad"] = strings.Repeat("x", 64<<10) }},

		{name: "other issuer", claims: func(c obj) { c["iss"] = "https://evil.example" }, code: CodeInvalidIssuer},
		{name: "issuer with slash", claims: func(c obj) { c["iss"] = c["iss"].(string) + "/" }, code: CodeInvalidIssuer},
		{name: "other audience", claims: func(c obj) { c["aud"] = "https://other.example" }, code: CodeInvalidAudience},
		{name: "one more audience", claims: func(c obj) { c["aud"] = []string{ssftest.Audience, "https://other.example"} }, code: CodeInvalidAudience},
		{name: "empty audience list", claims: func(c obj) { c["aud"] = []string{} }, code: CodeInvalidAudience},
		{name: "no audience", claims: func(c obj) { delete(c, "aud") }, code: CodeInvalidAudience},
		{name: "no ID", claims: func(c obj) { delete(c, "jti") }, code: CodeInvalidRequest},
		{name: "ID not the announced one", claims: func(c obj) { c["jti"] = "other" }, code: CodeInvalidRequest},
		{name: "no issue time", claims: func(c obj) { delete(c, "iat") }, code: CodeInvalidRequest},
		{name: "issue time as text", claims: func(c obj) { c["iat"] = "1" }, code: CodeInvalidRequest},
		{name: "from the future", claims: func(c obj) { c["iat"] = now.Add(10 * time.Minute).Unix() }, code: CodeInvalidRequest},
		{name: "older than the memory of IDs", claims: func(c obj) { c["iat"] = now.Add(-MaxAge - time.Minute).Unix() }, code: CodeInvalidRequest},
		{name: "no event", claims: func(c obj) { c["events"] = obj{} }, code: CodeInvalidRequest},
		{name: "two events", claims: func(c obj) { c["events"] = obj{revoked: obj{}, credential: obj{}} }, code: CodeInvalidRequest},
		{name: "event not an object", claims: func(c obj) { c["events"] = obj{revoked: "x"} }, code: CodeInvalidRequest},
		{name: "event time in the future", claims: func(c obj) {
			c["events"] = obj{revoked: obj{"event_timestamp": now.Add(time.Hour).Unix()}}
		}, code: CodeInvalidRequest},
		{name: "event time in milliseconds", claims: func(c obj) {
			c["events"] = obj{revoked: obj{"event_timestamp": now.UnixMilli()}}
		}, code: CodeInvalidRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := ssftest.New(t)
			c := tr.Claims("id", revoked, alice, nil)
			if tc.claims != nil {
				tc.claims(c)
			}
			token := tr.Sign(c, tc.header)
			if tc.token != nil {
				token = tc.token(tr, token)
			}
			tr.Queue("id", token)
			b, err := connect(t, tr).Poll(context.Background(), Answer{})
			if err != nil {
				t.Fatal(err)
			}
			if tc.code == "" {
				if len(b.Events) != 1 || len(b.Refused) != 0 {
					t.Fatalf("events %v, refused %v; want one event", b.Events, b.Refused)
				}
				return
			}
			if len(b.Events) != 0 || b.Refused["id"] == nil || b.Refused["id"].Code != tc.code {
				t.Fatalf("events %v, refused %v; want code %s", b.Events, b.Refused, tc.code)
			}
		})
	}
}

// TestDuplicateNames: a token that two readers could understand differently is refused.
func TestDuplicateNames(t *testing.T) {
	tr := ssftest.New(t)
	raw := fmt.Appendf(nil, `{"iss":%q,"aud":%q,"iat":%d,"jti":"id","jti":"id","sub_id":{},"events":{%q:{}}}`,
		tr.URL, ssftest.Audience, time.Now().Unix(), revoked)
	tr.Queue("id", tr.Sign(raw, nil))
	b, err := connect(t, tr).Poll(context.Background(), Answer{})
	if err != nil || b.Refused["id"] == nil {
		t.Fatalf("batch %+v, err %v; want a refusal", b, err)
	}
}

// TestSmallKey: a published key below 2048 bits verifies nothing.
func TestSmallKey(t *testing.T) {
	t.Setenv("GODEBUG", "rsa1024min=0")
	tr := ssftest.New(t)
	key, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // G403: the weak key is the test
	if err != nil {
		t.Fatal(err)
	}
	tr.Key = key
	tr.Queue("id", tr.Sign(tr.Claims("id", revoked, alice, nil), nil))
	b, err := connect(t, tr).Poll(context.Background(), Answer{})
	if err != nil || b.Refused["id"] == nil {
		t.Fatalf("batch %+v, err %v; want a refusal", b, err)
	}
}

func TestEventContent(t *testing.T) {
	type obj = map[string]any
	at := time.Now().Add(-time.Hour).Unix()
	for _, tc := range []struct {
		name, uri string
		subject   obj
		event     obj
		want      Event
	}{
		{"issuer and subject", revoked, alice, obj{"event_timestamp": at},
			Event{Type: "session-revoked", At: time.Unix(at, 0).UTC(), Subject: Subject{Issuer: "https://idp.example", Subject: "alice"}}},
		{"email", credential, obj{"format": "email", "email": "a@x"}, obj{"change_type": "revoke", "credential_type": "password", "event_timestamp": at},
			Event{Type: "credential-change", Detail: "revoke", At: time.Unix(at, 0).UTC(), Subject: Subject{Email: "a@x"}}},
		{"user of a complex subject", revoked, obj{"format": "complex", "user": alice, "session": obj{"format": "opaque", "id": "1"}}, obj{"event_timestamp": at},
			Event{Type: "session-revoked", At: time.Unix(at, 0).UTC(), Subject: Subject{Issuer: "https://idp.example", Subject: "alice"}}},
		{"incomplete subject", revoked, obj{"format": "iss_sub", "sub": "alice"}, obj{"event_timestamp": at},
			Event{Type: "session-revoked", At: time.Unix(at, 0).UTC()}},
		{"opaque subject", revoked, obj{"format": "opaque", "id": "x", "email": "a@x"}, obj{"event_timestamp": at},
			Event{Type: "session-revoked", At: time.Unix(at, 0).UTC()}},
		{"no subject", revoked, nil, obj{"event_timestamp": at}, Event{Type: "session-revoked", At: time.Unix(at, 0).UTC()}},
		{"risk level", caepType + "risk-level-change", alice, obj{"current_level": "HIGH", "event_timestamp": at},
			Event{Type: "risk-level-change", Detail: "high", At: time.Unix(at, 0).UTC(), Subject: Subject{Issuer: "https://idp.example", Subject: "alice"}}},
		{"free text is dropped", credential, nil, obj{"change_type": "<b>", "event_timestamp": at},
			Event{Type: "credential-change", At: time.Unix(at, 0).UTC()}},
		{"unknown type", "https://example.com/new", alice, obj{"event_timestamp": at},
			Event{At: time.Unix(at, 0).UTC(), Subject: Subject{Issuer: "https://idp.example", Subject: "alice"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := ssftest.New(t)
			c := tr.Claims("id", tc.uri, tc.subject, tc.event)
			if tc.subject == nil {
				delete(c, "sub_id")
			}
			tr.Queue("id", tr.Sign(c, nil))
			b, err := connect(t, tr).Poll(context.Background(), Answer{})
			if err != nil {
				t.Fatal(err)
			}
			tc.want.ID = "id"
			if len(b.Events) != 1 || b.Events[0] != tc.want {
				t.Fatalf("events %+v (refused %v), want %+v", b.Events, b.Refused, tc.want)
			}
		})
	}
}

// TestPollAnswers: tokens come again until they are acknowledged or refused, in batches.
func TestPollAnswers(t *testing.T) {
	tr := ssftest.New(t)
	for i := range maxEvents + 2 {
		id := fmt.Sprintf("e%03d", i)
		tr.Queue(id, tr.Sign(tr.Claims(id, revoked, alice, nil), nil))
	}
	tr.Queue("bad", "x")
	r, ctx := connect(t, tr), context.Background()
	first, err := r.Poll(ctx, Answer{})
	if err != nil {
		t.Fatal(err)
	}
	again, err := r.Poll(ctx, Answer{})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Events) != maxEvents-1 || len(first.Refused) != 1 || !first.More || len(again.Events) != len(first.Events) {
		t.Fatalf("first %d events, refused %v, more %v; again %d", len(first.Events), first.Refused, first.More, len(again.Events))
	}
	ans := Answer{Refuse: first.Refused}
	for _, e := range first.Events {
		ans.Ack = append(ans.Ack, e.ID)
	}
	last, err := r.Poll(ctx, ans)
	if err != nil {
		t.Fatal(err)
	}
	if len(last.Events) != 3 || last.More {
		t.Fatalf("last: %d events, more %v; want 3, false", len(last.Events), last.More)
	}
	acked, refused, waiting, _ := tr.State()
	if len(acked) != maxEvents-1 || refused["bad"] != CodeInvalidRequest || waiting != 3 {
		t.Fatalf("acked %d, refused %v, waiting %d", len(acked), refused, waiting)
	}
}

// TestKeysUnavailable: a token is not refused only because the keys cannot be fetched now.
func TestKeysUnavailable(t *testing.T) {
	tr := ssftest.New(t)
	tr.Queue("id", tr.Sign(tr.Claims("id", revoked, alice, nil), nil))
	r := connect(t, tr)
	tr.Handle("/jwks", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "down", http.StatusBadGateway) })
	if b, err := r.Poll(context.Background(), Answer{}); err == nil {
		t.Fatalf("batch %+v, want an error", b)
	}
	tr.Handle("/jwks", nil)
	if b, err := r.Poll(context.Background(), Answer{}); err != nil || len(b.Events) != 1 {
		t.Fatalf("batch %+v, err %v; want the event", b, err)
	}
}

func TestConnect(t *testing.T) {
	type obj = map[string]any
	for _, tc := range []struct {
		name string
		set  func(tr *ssftest.Transmitter, c *Config)
		want string // in the error; "" = success
	}{
		{"only stream", func(*ssftest.Transmitter, *Config) {}, ""},
		{"stream by ID", func(tr *ssftest.Transmitter, c *Config) {
			c.StreamID = "b"
			tr.SetStreams([]any{tr.Stream("a"), tr.Stream("b")})
		}, ""},
		{"one object", func(tr *ssftest.Transmitter, c *Config) { c.StreamID = "a"; tr.SetStreams(tr.Stream("a")) }, ""},
		{"push streams are skipped", func(tr *ssftest.Transmitter, _ *Config) {
			push := tr.Stream("p")
			push["delivery"] = obj{"method": "urn:ietf:rfc:8935", "endpoint_url": tr.URL}
			tr.SetStreams([]any{push, tr.Stream("a")})
		}, ""},
		{"several streams", func(tr *ssftest.Transmitter, _ *Config) { tr.SetStreams([]any{tr.Stream("a"), tr.Stream("b")}) }, "set the stream ID"},
		{"another stream", func(tr *ssftest.Transmitter, c *Config) { c.StreamID = "b"; tr.SetStreams(tr.Stream("a")) }, "no such stream"},
		{"no stream", func(tr *ssftest.Transmitter, _ *Config) { tr.SetStreams([]any{}) }, "no such stream"},
		{"stream of another issuer", func(tr *ssftest.Transmitter, _ *Config) {
			s := tr.Stream("a")
			s["iss"] = "https://other.example"
			tr.SetStreams(s)
		}, "another issuer"},
		{"no audience", func(tr *ssftest.Transmitter, _ *Config) {
			s := tr.Stream("a")
			delete(s, "aud")
			tr.SetStreams(s)
		}, "no audience"},
		{"poll address without TLS", func(tr *ssftest.Transmitter, _ *Config) {
			s := tr.Stream("a")
			s["delivery"] = obj{"method": deliveryPoll, "endpoint_url": "http://idp.example/poll"}
			tr.SetStreams(s)
		}, "must be https"},
		{"metadata of another issuer", func(_ *ssftest.Transmitter, c *Config) { c.Issuer += "/" }, "another issuer"},
		{"wrong secret", func(_ *ssftest.Transmitter, c *Config) { c.ClientSecret = "x" }, "access token: HTTP 401"},
		{"token address", func(tr *ssftest.Transmitter, c *Config) {
			c.TokenURL = tr.URL + "/token"
			tr.Handle("/.well-known/openid-configuration", http.NotFound)
		}, ""},
		{"no token address", func(tr *ssftest.Transmitter, _ *Config) {
			tr.Handle("/.well-known/openid-configuration", http.NotFound)
		}, "token endpoint discovery"},
		{"not JSON", func(tr *ssftest.Transmitter, _ *Config) {
			tr.Handle("/streams", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) })
		}, "not JSON"},
		{"too large", func(tr *ssftest.Transmitter, _ *Config) {
			tr.Handle("/streams", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(slices.Repeat([]byte(" "), maxDoc+1))
			})
		}, "too large"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := ssftest.New(t)
			cfg := config(tr)
			tc.set(tr, &cfg)
			_, err := Connect(context.Background(), cfg)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			var e *Error
			if !errors.As(err, &e) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}

// TestIssuerWithPath: the metadata address of an issuer below a path, in both forms.
func TestIssuerWithPath(t *testing.T) {
	for _, addr := range []string{"/.well-known/ssf-configuration/realms/x", "/realms/x/.well-known/ssf-configuration"} {
		tr := ssftest.New(t)
		cfg := config(tr)
		cfg.Issuer, cfg.TokenURL = tr.URL+"/realms/x", tr.URL+"/token"
		s := tr.Stream("a")
		s["iss"] = cfg.Issuer
		tr.SetStreams(s)
		tr.Handle(addr, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":"%s/jwks","configuration_endpoint":"%s/streams"}`, cfg.Issuer, tr.URL, tr.URL)
		})
		if _, err := Connect(context.Background(), cfg); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
}

// TestNoRedirects: the client secret, the access token and the answers never follow a redirect.
func TestNoRedirects(t *testing.T) {
	for _, path := range []string{"/token", "/streams", "/poll"} {
		tr, other := ssftest.New(t), ssftest.New(t)
		reached := false
		other.Handle(path, func(http.ResponseWriter, *http.Request) { reached = true })
		tr.Handle(path, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+path, http.StatusTemporaryRedirect)
		})
		r, err := Connect(context.Background(), config(tr))
		if err == nil {
			_, err = r.Poll(context.Background(), Answer{})
		}
		var e *Error
		if !errors.As(err, &e) || e.Status != http.StatusTemporaryRedirect || reached {
			t.Errorf("%s: error %v, reached the other server: %v", path, err, reached)
		}
	}
}

func FuzzClaims(f *testing.F) {
	tr := ssftest.New(f)
	keys, err := Connect(context.Background(), config(tr))
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte(`{"iss":"i","aud":["a"],"iat":1.5e9,"jti":"id","sub_id":{"format":"complex","user":{"format":"email","email":"a@x"}},"events":{"x":{"event_timestamp":1}}}`))
	f.Add([]byte(`{"iss":"` + tr.URL + `","aud":"` + ssftest.Audience + `","iat":1e400,"jti":"id","events":{"x":null}}`))
	f.Fuzz(func(t *testing.T, claims []byte) {
		now := time.Now()
		ev, err := checkToken(context.Background(), keys.keys, keys.stream, "id", tr.Sign(claims, nil), now)
		var ref *Refusal
		switch {
		case errors.As(err, &ref):
		case err != nil:
			t.Fatalf("not a refusal: %v", err)
		case ev.ID != "id" || ev.At.IsZero() || ev.At.After(now.Add(maxSkew)):
			t.Fatalf("event %+v", ev)
		}
	})
}
