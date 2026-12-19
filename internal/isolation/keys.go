package isolation

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// GenerateTicketKey returns a new Ed25519 ticket key: the private key file contents (the
// base64 seed and a newline) and the base64 public key.
func GenerateTicketKey() (privFile []byte, pub string, err error) {
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	seed := sk.Seed()
	defer clear(seed)
	defer clear(sk)
	return []byte(base64.StdEncoding.EncodeToString(seed) + "\n"), base64.StdEncoding.EncodeToString(pk), nil
}

// LoadTicketKey reads a private ticket key file written by GenerateTicketKey. The file must not
// be readable by group or others.
func LoadTicketKey(path string) (ed25519.PrivateKey, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("isolation: ticket key %s is readable by others (mode %v); chmod 600 it", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: path is the operator's -isolation-ticket-key / -key flag
	if err != nil {
		return nil, err
	}
	defer clear(b)
	seed, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("isolation: ticket key file is not a base64 Ed25519 seed")
	}
	defer clear(seed)
	return ed25519.NewKeyFromSeed(seed), nil
}

// PublicKeyString is the base64 form of the public half of priv.
func PublicKeyString(priv ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
}

// LoadTicketPublicKeys reads base64 Ed25519 public keys, one per line; blank lines and lines
// starting with # are skipped.
func LoadTicketPublicKeys(path string) ([]ed25519.PublicKey, error) {
	f, err := os.Open(path) //nolint:gosec // G304: path is the operator's -ticket-keys flag
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var keys []ed25519.PublicKey
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, err := base64.StdEncoding.DecodeString(line)
		if err != nil || len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("isolation: %s line %d is not a base64 Ed25519 public key", path, n)
		}
		keys = append(keys, k)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("isolation: no public keys in %s", path)
	}
	return keys, nil
}
