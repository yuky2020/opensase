package oidc

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ErrKeysUnavailable means that the signing keys could not be fetched: the token was not
// checked, and the caller can try again later.
var ErrKeysUnavailable = errors.New("signing keys unavailable")

// ErrUnknownKey means that the issuer does not publish the key a token names.
var ErrUnknownKey = errUnknownKey

// KeySet verifies signed tokens that are not ID tokens, such as Security Event Tokens
// (ADR-0066), with the keys at one JWKS address. Its cache works like the Provider's.
type KeySet struct{ p *Provider }

// NewKeySet returns the KeySet of a JWKS address. Nothing is fetched until the first token.
func NewKeySet(hc *http.Client, jwksURL string) (*KeySet, error) {
	if !AllowedEndpoint(jwksURL) {
		return nil, errors.New("unsupported or disallowed jwks_uri")
	}
	return &KeySet{p: &Provider{endpoints: endpoints{jwksURL: jwksURL}, httpClient: hc, now: time.Now}}, nil
}

// VerifyRS256 checks a compact JWS that must have the header type typ and an RS256 signature,
// and returns its payload. It checks no claims: that is the caller's part. typ is compared
// without case and without an "application/" prefix (RFC 7515, section 4.1.9).
func (k *KeySet) VerifyRS256(ctx context.Context, raw, typ string) ([]byte, error) {
	if len(raw) > maxTokenBytes {
		return nil, errors.New("token exceeds maximum size of 64 KiB")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, errors.New("invalid compact JWS format")
	}
	headerBytes, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("invalid base64url in header")
	}
	var header struct {
		jwtHeader
		Crit json.RawMessage `json:"crit"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, errors.New("failed to parse header JSON")
	}
	if header.Alg != "RS256" {
		return nil, errors.New("algorithm is not RS256")
	}
	if got, _ := strings.CutPrefix(strings.ToLower(header.Typ), "application/"); got != typ {
		return nil, fmt.Errorf("token type is not %s", typ)
	}
	if header.Crit != nil { // extensions that must be understood: none is
		return nil, errors.New("unsupported critical header")
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("invalid base64url in signature")
	}
	payload, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid base64url in payload")
	}

	key, err := k.p.getKey(ctx, header.Kid, header.Alg)
	if errors.Is(err, errUnknownKey) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeysUnavailable, err)
	}
	pub, err := key.rsaPublicKey()
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, hash[:], sig); err != nil {
		return nil, errors.New("invalid signature")
	}
	return payload, nil
}
