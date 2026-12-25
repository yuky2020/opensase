// Package ssftest is a small Shared Signals transmitter with poll delivery, for tests.
package ssftest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// What the transmitter expects from its receiver.
const (
	ClientID     = "opensase"
	ClientSecret = "s3cret/+ %" //nolint:gosec // G101: test value
	Audience     = "https://cp.example"
	StreamID     = "stream-1"
	accessToken  = "at-1"
)

// Transmitter is the identity provider. Set the fields before the request they change.
type Transmitter struct {
	*httptest.Server
	Key *rsa.PrivateKey
	t   testing.TB

	mu sync.Mutex
	// Sets are the undelivered tokens by ID; an acknowledged or refused one is removed.
	sets      map[string]string
	acked     []string
	refused   map[string]string // code by ID
	polls     int
	override  map[string]http.HandlerFunc
	streamDoc any
}

// New starts a transmitter whose issuer is its address.
func New(t testing.TB) *Transmitter {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tr := &Transmitter{Key: key, t: t, sets: map[string]string{}, refused: map[string]string{}, override: map[string]http.HandlerFunc{}}
	tr.Server = httptest.NewServer(tr)
	t.Cleanup(tr.Close)
	tr.streamDoc = []any{tr.Stream(StreamID)}
	return tr
}

// Stream returns a stream document with poll delivery.
func (tr *Transmitter) Stream(id string) map[string]any {
	return map[string]any{
		"stream_id": id, "iss": tr.URL, "aud": Audience,
		"delivery": map[string]any{"method": "urn:ietf:rfc:8936", "endpoint_url": tr.URL + "/poll"},
	}
}

// SetStreams replaces the answer of the configuration endpoint.
func (tr *Transmitter) SetStreams(doc any) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.streamDoc = doc
}

// Handle replaces the handler of a path; nil restores it.
func (tr *Transmitter) Handle(path string, h http.HandlerFunc) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.override[path] = h
}

// Claims returns the claims of a valid event about the subject.
func (tr *Transmitter) Claims(id, typeURI string, subject map[string]any, event map[string]any) map[string]any {
	if event == nil {
		event = map[string]any{}
	}
	return map[string]any{
		"iss": tr.URL, "aud": Audience, "iat": time.Now().Unix(), "jti": id, "sub_id": subject,
		"events": map[string]any{typeURI: event},
	}
}

// Sign returns claims (JSON as []byte, or a value to encode) as a token with the given header fields over the usual ones.
func (tr *Transmitter) Sign(claims any, header map[string]any) string {
	h := map[string]any{"alg": "RS256", "typ": "secevent+jwt", "kid": "k1"}
	maps.Copy(h, header)
	hb, err := json.Marshal(h)
	if err != nil {
		panic(err)
	}
	cb, ok := claims.([]byte)
	if !ok {
		if cb, err = json.Marshal(claims); err != nil {
			panic(err)
		}
	}
	in := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, tr.Key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// Queue adds a token to deliver.
func (tr *Transmitter) Queue(id, token string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.sets[id] = token
}

// State returns the acknowledged IDs, the refused ones with their code, how many tokens wait,
// and the number of polls.
func (tr *Transmitter) State() (acked []string, refused map[string]string, waiting, polls int) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return slices.Sorted(slices.Values(tr.acked)), maps.Clone(tr.refused), len(tr.sets), tr.polls
}

func (tr *Transmitter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if h := tr.override[r.URL.Path]; h != nil {
		h(w, r)
		return
	}
	reply := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	if (r.URL.Path == "/streams" || r.URL.Path == "/poll") && r.Header.Get("Authorization") != "Bearer "+accessToken {
		http.Error(w, "no token", http.StatusUnauthorized)
		return
	}
	switch r.URL.Path {
	case "/.well-known/ssf-configuration":
		reply(map[string]any{"issuer": tr.URL, "jwks_uri": tr.URL + "/jwks", "configuration_endpoint": tr.URL + "/streams"})
	case "/.well-known/openid-configuration":
		reply(map[string]any{
			"issuer": tr.URL, "jwks_uri": tr.URL + "/jwks",
			"authorization_endpoint": tr.URL + "/auth", "token_endpoint": tr.URL + "/token",
		})
	case "/jwks":
		reply(map[string]any{"keys": []any{map[string]any{
			"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1",
			"n": base64.RawURLEncoding.EncodeToString(tr.Key.N.Bytes()), "e": "AQAB",
		}}})
	case "/token":
		id, secret, _ := r.BasicAuth()
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
		if id != ClientID || secret != ClientSecret || r.FormValue("grant_type") != "client_credentials" || r.FormValue("scope") != "ssf.read" {
			http.Error(w, "bad client", http.StatusUnauthorized)
			return
		}
		reply(map[string]any{"access_token": accessToken, "token_type": "bearer", "expires_in": 300})
	case "/streams":
		reply(tr.streamDoc)
	case "/poll":
		tr.poll(r, reply)
	default:
		http.NotFound(w, r)
	}
}

func (tr *Transmitter) poll(r *http.Request, reply func(any)) {
	var req struct {
		MaxEvents int      `json:"maxEvents"`
		Ack       []string `json:"ack"`
		SetErrs   map[string]struct {
			Err string `json:"err"`
		} `json:"setErrs"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		tr.t.Errorf("poll request: %v", err)
	}
	tr.polls++
	for _, id := range req.Ack {
		delete(tr.sets, id)
		tr.acked = append(tr.acked, id)
	}
	for id, e := range req.SetErrs {
		delete(tr.sets, id)
		tr.refused[id] = e.Err
	}
	out := map[string]string{}
	for _, id := range slices.Sorted(maps.Keys(tr.sets)) {
		if len(out) == req.MaxEvents {
			break
		}
		out[id] = tr.sets[id]
	}
	reply(map[string]any{"sets": out, "moreAvailable": len(tr.sets) > len(out)})
}
