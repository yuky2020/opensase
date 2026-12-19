package isolation

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestTicketRoundTrip(t *testing.T) {
	pub, priv := testKey(t)
	now := time.Unix(1_800_000_000, 0)
	enc, err := IssueTicket(priv, "t1", "d1", "https://example.com/a?b=c", now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier([]ed25519.PublicKey{pub}, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := v.Verify(enc, now.Add(10*time.Second))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Tenant != "t1" || got.Device != "d1" || got.URL != "https://example.com/a?b=c" {
		t.Fatalf("ticket = %+v", got)
	}
	if _, err := v.Verify(enc, now.Add(11*time.Second)); !errors.Is(err, ErrTicketReplayed) {
		t.Fatalf("second Verify = %v, want ErrTicketReplayed", err)
	}
}

// resign re-signs a modified payload with priv, as a holder of a trusted key would.
func resign(t *testing.T, priv ed25519.PrivateKey, mutate func(*Ticket)) string {
	t.Helper()
	tk := Ticket{
		Tenant: "t1", Device: "d1", URL: "https://example.com/",
		IssuedAt: time.Unix(1_800_000_000, 0).UTC(), Expires: time.Unix(1_800_000_060, 0).UTC(),
		Nonce: base64.RawURLEncoding.EncodeToString(make([]byte, nonceSize)),
		KeyID: KeyID(priv.Public().(ed25519.PublicKey)),
	}
	mutate(&tk)
	p, err := json.Marshal(tk)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, append([]byte(ticketDomain), p...))
	return "v1." + base64.RawURLEncoding.EncodeToString(p) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestTicketRefused(t *testing.T) {
	pub, priv := testKey(t)
	_, other := testKey(t)
	now := time.Unix(1_800_000_010, 0)
	good, err := IssueTicket(priv, "t1", "d1", "https://example.com/", now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(good, ".")
	tests := []struct {
		name string
		enc  string
		at   time.Time
		want error
	}{
		{"empty", "", now, ErrTicketMalformed},
		{"wrong version", "v2." + parts[1] + "." + parts[2], now, ErrTicketMalformed},
		{"two parts", parts[0] + "." + parts[1], now, ErrTicketMalformed},
		{"bad base64", "v1.!!!." + parts[2], now, ErrTicketMalformed},
		{"short signature", parts[0] + "." + parts[1] + ".AAAA", now, ErrTicketMalformed},
		{"oversized", "v1." + strings.Repeat("A", maxTicketLength) + "." + parts[2], now, ErrTicketMalformed},
		{"untrusted key", resign(t, other, func(*Ticket) {}), now, ErrTicketSignature},
		{"key id of trusted key, other signer", resign(t, other, func(tk *Ticket) { tk.KeyID = KeyID(pub) }), now, ErrTicketSignature},
		{"tampered payload", "v1." + base64.RawURLEncoding.EncodeToString([]byte(`{"tid":"t2"}`)) + "." + parts[2], now, ErrTicketSignature},
		{"expired", good, now.Add(2 * time.Minute), ErrTicketExpired},
		{"from the future", resign(t, priv, func(tk *Ticket) {
			tk.IssuedAt, tk.Expires = now.Add(time.Hour), now.Add(time.Hour+time.Minute)
		}), now, ErrTicketExpired},
		{"lifetime too long", resign(t, priv, func(tk *Ticket) { tk.Expires = tk.IssuedAt.Add(time.Hour) }), now, ErrTicketExpired},
		{"javascript URL", resign(t, priv, func(tk *Ticket) { tk.URL = "javascript:alert(1)" }), now, ErrTicketURL},
		{"file URL", resign(t, priv, func(tk *Ticket) { tk.URL = "file:///etc/passwd" }), now, ErrTicketURL},
		{"chrome URL", resign(t, priv, func(tk *Ticket) { tk.URL = "chrome://settings" }), now, ErrTicketURL},
		{"user info", resign(t, priv, func(tk *Ticket) { tk.URL = "https://a:b@example.com/" }), now, ErrTicketURL},
		{"no device", resign(t, priv, func(tk *Ticket) { tk.Device = "" }), now, ErrTicketMalformed},
		{"short nonce", resign(t, priv, func(tk *Ticket) { tk.Nonce = "AAAA" }), now, ErrTicketMalformed},
	}
	v, err := NewVerifier([]ed25519.PublicKey{pub}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := v.Verify(tt.enc, tt.at); !errors.Is(err, tt.want) {
				t.Fatalf("Verify = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestTicketUnknownFieldRefused(t *testing.T) {
	pub, priv := testKey(t)
	p := []byte(`{"tid":"t","did":"d","url":"https://e.com/","iat":"2027-01-15T08:00:00Z","exp":"2027-01-15T08:01:00Z","n":"AAAAAAAAAAAAAAAAAAAAAA","kid":"` + KeyID(pub) + `","admin":true}`)
	sig := ed25519.Sign(priv, append([]byte(ticketDomain), p...))
	enc := "v1." + base64.RawURLEncoding.EncodeToString(p) + "." + base64.RawURLEncoding.EncodeToString(sig)
	v, _ := NewVerifier([]ed25519.PublicKey{pub}, 0)
	if _, err := v.Verify(enc, time.Date(2027, 1, 15, 8, 0, 10, 0, time.UTC)); !errors.Is(err, ErrTicketMalformed) {
		t.Fatalf("Verify = %v, want ErrTicketMalformed", err)
	}
}

func TestIssueTicketLimits(t *testing.T) {
	_, priv := testKey(t)
	now := time.Now()
	for _, tt := range []struct {
		name string
		url  string
		ttl  time.Duration
	}{
		{"zero ttl", "https://e.com/", 0},
		{"long ttl", "https://e.com/", 3 * time.Minute},
		{"data URL", "data:text/html,hi", time.Minute},
		{"long URL", "https://e.com/" + strings.Repeat("a", MaxURLLength), time.Minute},
	} {
		if _, err := IssueTicket(priv, "t", "d", tt.url, now, tt.ttl); err == nil {
			t.Errorf("%s: IssueTicket succeeded", tt.name)
		}
	}
}

func TestReplayCacheBounded(t *testing.T) {
	pub, priv := testKey(t)
	v, _ := NewVerifier([]ed25519.PublicKey{pub}, 2)
	now := time.Unix(1_800_000_000, 0)
	issue := func() string {
		enc, err := IssueTicket(priv, "t", "d", "https://e.com/", now, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return enc
	}
	for range 2 {
		if _, err := v.Verify(issue(), now); err != nil {
			t.Fatal(err)
		}
	}
	// Full of unexpired tickets: fail closed.
	if _, err := v.Verify(issue(), now); !errors.Is(err, ErrTicketReplayed) {
		t.Fatalf("Verify on full cache = %v, want ErrTicketReplayed", err)
	}
	// Once they expire, room frees up.
	later := now.Add(61 * time.Second)
	enc, _ := IssueTicket(priv, "t", "d", "https://e.com/", later, time.Minute)
	if _, err := v.Verify(enc, later); err != nil {
		t.Fatalf("Verify after expiry = %v", err)
	}
}

func FuzzVerify(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Unix(1_800_000_000, 0)
	good, _ := IssueTicket(priv, "t", "d", "https://e.com/", now, time.Minute)
	f.Add(good)
	f.Add("v1..")
	f.Fuzz(func(t *testing.T, s string) {
		v, _ := NewVerifier([]ed25519.PublicKey{pub}, 0)
		tk, err := v.Verify(s, now)
		if err == nil && CheckTargetURL(tk.URL) != nil {
			t.Fatalf("accepted ticket with bad URL %q", tk.URL)
		}
	})
}
