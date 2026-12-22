// Package localauth holds the credentials of local users (ADR-0061): PBKDF2 password hashes
// and RFC 6238 time-based one-time codes. Only the Go standard library is used.
package localauth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	scheme     = "pbkdf2-sha256"
	iterations = 600000 // OWASP 2023 for PBKDF2-HMAC-SHA256
	maxIter    = 5000000
	saltLen    = 16
	keyLen     = 32

	minPassword = 12
	maxPassword = 128
)

var b64 = base64.RawStdEncoding

// HashPassword returns pw hashed as "pbkdf2-sha256$<iterations>$<salt>$<hash>".
func HashPassword(pw string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk, err := pbkdf2.Key(sha256.New, pw, salt, iterations, keyLen)
	if err != nil {
		return "", err
	}
	return scheme + "$" + strconv.Itoa(iterations) + "$" + b64.EncodeToString(salt) + "$" + b64.EncodeToString(dk), nil
}

// parseHash splits a stored hash into its parts. ok is false for any malformed encoding.
func parseHash(encoded string) (iter int, salt, want []byte, ok bool) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != scheme {
		return 0, nil, nil, false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 || iter > maxIter {
		return 0, nil, nil, false
	}
	salt, err = b64.DecodeString(parts[2])
	if err != nil || len(salt) == 0 {
		return 0, nil, nil, false
	}
	want, err = b64.DecodeString(parts[3])
	if err != nil || len(want) != keyLen {
		return 0, nil, nil, false
	}
	return iter, salt, want, true
}

// CheckPassword reports whether pw matches encoded. A malformed encoding never matches.
func CheckPassword(encoded, pw string) bool {
	iter, salt, want, ok := parseHash(encoded)
	if !ok {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, keyLen)
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// dummySalt is used by DummyCheck, so an unknown account costs as much as a known one.
var dummySalt = make([]byte, saltLen)

// DummyCheck spends the time of one password check, for sign-ins of unknown accounts.
func DummyCheck(pw string) {
	_, _ = pbkdf2.Key(sha256.New, pw, dummySalt, iterations, keyLen)
}

// ValidPassword applies the password rule: 12 to 128 characters, not the email.
func ValidPassword(pw, email string) error {
	switch n := utf8.RuneCountInString(pw); {
	case n < minPassword:
		return errors.New("the password needs at least 12 characters")
	case n > maxPassword:
		return errors.New("the password may have at most 128 characters")
	case strings.EqualFold(strings.TrimSpace(pw), strings.TrimSpace(email)):
		return errors.New("the password must not be the email address")
	}
	return nil
}
