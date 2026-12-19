// Package isolation is the isolation node of remote browser isolation (ADR-0057 option A,
// ADR-0059): it runs one disposable Chromium per session and streams it to the user's browser
// as JPEG frames over a WebSocket, sending mouse and keyboard input back. Page code never runs on
// the user's device.
//
// A session starts from a ticket: a short-lived, single-use statement, signed with Ed25519 by
// the Edge (or by an operator with the node's ticket key), that a device of a tenant may open
// one URL in an isolated browser.
package isolation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// ticketVersion prefixes every encoded ticket.
	ticketVersion = "v1"
	// ticketDomain separates ticket signatures from any other use of the key.
	ticketDomain = "opensase-isolation-ticket-v1\n"
	// MaxTicketLifetime is the longest validity a ticket may claim.
	MaxTicketLifetime = 2 * time.Minute
	// clockSkew is how far in the future a ticket's issue time may be.
	clockSkew = 30 * time.Second
	// MaxURLLength bounds the target URL of a ticket.
	MaxURLLength = 4096
	// maxTicketLength bounds an encoded ticket before any decoding.
	maxTicketLength = 8192
	// nonceSize is the random part of a ticket, in bytes.
	nonceSize = 16
)

// Ticket lets one device open one URL in an isolated browser.
type Ticket struct {
	Tenant   string    `json:"tid"`
	Device   string    `json:"did"`
	URL      string    `json:"url"`
	IssuedAt time.Time `json:"iat"`
	Expires  time.Time `json:"exp"`
	Nonce    string    `json:"n"`
	KeyID    string    `json:"kid"`
	// ReadOnly makes the isolated browser read-only too: the Edge sets it for sites that its
	// policy makes read-only.
	ReadOnly bool `json:"ro,omitempty"`
}

// Ticket errors. Callers show none of them to the user beyond "invalid ticket".
var (
	ErrTicketMalformed = errors.New("isolation: malformed ticket")
	ErrTicketSignature = errors.New("isolation: ticket signature does not verify")
	ErrTicketExpired   = errors.New("isolation: ticket expired or not yet valid")
	ErrTicketReplayed  = errors.New("isolation: ticket already used")
	ErrTicketURL       = errors.New("isolation: ticket URL not allowed")
)

// KeyID names an Ed25519 public key: the first 8 bytes of its SHA-256, in hex.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// CheckTargetURL reports whether raw may be opened in an isolated browser: an absolute http or
// https URL with a host and no user information, at most MaxURLLength bytes.
func CheckTargetURL(raw string) error {
	if raw == "" || len(raw) > MaxURLLength {
		return ErrTicketURL
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
		return ErrTicketURL
	}
	return nil
}

// IssueTicket signs a ticket for device of tenant to open target, valid for ttl (at most
// MaxTicketLifetime) from now.
func IssueTicket(priv ed25519.PrivateKey, tenant, device, target string, now time.Time, ttl time.Duration) (string, error) {
	return IssueTicketOpts(priv, Ticket{Tenant: tenant, Device: device, URL: target}, now, ttl)
}

// IssueTicketOpts signs ticket t (Tenant, Device, URL, ReadOnly; the rest is filled in), valid
// for ttl from now.
func IssueTicketOpts(priv ed25519.PrivateKey, t Ticket, now time.Time, ttl time.Duration) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("isolation: bad ticket key")
	}
	if ttl <= 0 || ttl > MaxTicketLifetime {
		return "", fmt.Errorf("isolation: ticket lifetime %s outside (0, %s]", ttl, MaxTicketLifetime)
	}
	if err := CheckTargetURL(t.URL); err != nil {
		return "", err
	}
	if t.Tenant == "" || t.Device == "" {
		return "", errors.New("isolation: ticket needs a tenant and a device")
	}
	n := make([]byte, nonceSize)
	if _, err := rand.Read(n); err != nil {
		return "", err
	}
	t.IssuedAt, t.Expires = now.UTC().Truncate(time.Second), now.UTC().Add(ttl).Truncate(time.Second)
	t.Nonce = base64.RawURLEncoding.EncodeToString(n)
	t.KeyID = KeyID(priv.Public().(ed25519.PublicKey))
	payload, err := json.Marshal(t)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, append([]byte(ticketDomain), payload...))
	return ticketVersion + "." + base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Verifier checks tickets against a set of trusted public keys and remembers used nonces until
// their tickets expire, so each ticket opens at most one session.
type Verifier struct {
	keys map[string]ed25519.PublicKey

	mu     sync.Mutex
	used   map[string]time.Time // nonce -> ticket expiry
	maxUse int
}

// NewVerifier returns a verifier trusting keys. maxOutstanding bounds the replay cache: when
// that many unexpired tickets have been used, further tickets are refused (fail closed).
func NewVerifier(keys []ed25519.PublicKey, maxOutstanding int) (*Verifier, error) {
	if len(keys) == 0 {
		return nil, errors.New("isolation: no ticket keys")
	}
	if maxOutstanding <= 0 {
		maxOutstanding = 10000
	}
	v := &Verifier{keys: make(map[string]ed25519.PublicKey, len(keys)), used: make(map[string]time.Time), maxUse: maxOutstanding}
	for _, k := range keys {
		if len(k) != ed25519.PublicKeySize {
			return nil, errors.New("isolation: bad ticket public key")
		}
		v.keys[KeyID(k)] = k
	}
	return v, nil
}

// Verify checks an encoded ticket at time now and consumes it: a second Verify of the same
// ticket fails with ErrTicketReplayed.
func (v *Verifier) Verify(encoded string, now time.Time) (Ticket, error) {
	var t Ticket
	if len(encoded) > maxTicketLength {
		return t, ErrTicketMalformed
	}
	parts := strings.Split(encoded, ".")
	if len(parts) != 3 || parts[0] != ticketVersion {
		return t, ErrTicketMalformed
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return t, ErrTicketMalformed
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return t, ErrTicketMalformed
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil || dec.More() {
		return Ticket{}, ErrTicketMalformed
	}
	pub, ok := v.keys[t.KeyID]
	if !ok || !ed25519.Verify(pub, append([]byte(ticketDomain), payload...), sig) {
		return Ticket{}, ErrTicketSignature
	}
	// Signed from here on; check what the signer claimed.
	if t.Tenant == "" || t.Device == "" {
		return Ticket{}, ErrTicketMalformed
	}
	if n, err := base64.RawURLEncoding.DecodeString(t.Nonce); err != nil || len(n) != nonceSize {
		return Ticket{}, ErrTicketMalformed
	}
	if err := CheckTargetURL(t.URL); err != nil {
		return Ticket{}, err
	}
	if t.Expires.Sub(t.IssuedAt) > MaxTicketLifetime || !t.Expires.After(t.IssuedAt) ||
		now.Before(t.IssuedAt.Add(-clockSkew)) || !now.Before(t.Expires) {
		return Ticket{}, ErrTicketExpired
	}
	if err := v.consume(t.KeyID+":"+t.Nonce, t.Expires, now); err != nil {
		return Ticket{}, err
	}
	return t, nil
}

func (v *Verifier) consume(nonce string, exp, now time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, seen := v.used[nonce]; seen {
		return ErrTicketReplayed
	}
	if len(v.used) >= v.maxUse {
		for n, e := range v.used {
			if !now.Before(e) {
				delete(v.used, n)
			}
		}
		if len(v.used) >= v.maxUse {
			return ErrTicketReplayed
		}
	}
	v.used[nonce] = exp
	return nil
}

// OpenURL is the address that opens a session on the node at base with ticket t.
func OpenURL(base, t string) string {
	return strings.TrimRight(base, "/") + "/open?t=" + url.QueryEscape(t)
}
