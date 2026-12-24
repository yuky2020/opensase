package mobile

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
)

// The device key (ADR-0067) is an ECDSA P-256 key that signs the CSRs and the mTLS handshakes.
// It lives in the device's security hardware if the host app offers it, else in a file.

// keyStore is security hardware for device keys. A Platform that also has these methods offers
// it; one without usable hardware returns errors, and the key is then a file.
//
// CONTRACT-CHANGE-REQUEST: Platform in api.go gets these three methods (ADR-0067). Until then no
// app can offer a keyStore, and nothing changes.
type keyStore interface {
	// CreateDeviceKey creates a key named name in place of an earlier one. The key can only sign
	// and cannot be exported. It returns the key's certificate chain, the leaf first, as
	// concatenated DER. challenge is for the attestation of the key; empty means none.
	CreateDeviceKey(name string, challenge []byte) ([]byte, error)
	// SignWithDeviceKey signs a SHA-256 digest and returns an ASN.1 ECDSA signature.
	SignWithDeviceKey(name string, digest []byte) ([]byte, error)
	// DeleteDeviceKey deletes a key. It is not an error if there is none.
	DeleteDeviceKey(name string) error
}

// hardwareKeyNames are used in turn: a renewal creates its key under the name that the current
// one does not have, so a failed renewal leaves the current key alone and nothing piles up.
var hardwareKeyNames = [2]string{"device-a", "device-b"}

// hardwareKeyPEM is the PEM type of a reference to a hardware key: the bytes are its name.
const hardwareKeyPEM = "OPENSASE HARDWARE KEY"

// hardwareKey is a crypto.Signer whose private key stays in a keyStore.
type hardwareKey struct {
	store keyStore
	name  string
	pub   *ecdsa.PublicKey
}

func (k *hardwareKey) Public() crypto.PublicKey { return k.pub }

func (k *hardwareKey) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.SHA256 || len(digest) != sha256.Size {
		return nil, errors.New("mobile: the hardware key signs SHA-256 digests only")
	}
	sig, err := k.store.SignWithDeviceKey(k.name, digest)
	if err != nil {
		return nil, fmt.Errorf("mobile: sign with the hardware key: %w", err)
	}
	// Also finds out that the name now belongs to another key.
	if !ecdsa.VerifyASN1(k.pub, digest, sig) {
		return nil, errors.New("mobile: the hardware key gave a wrong signature; enroll this device again")
	}
	return sig, nil
}

// createHardwareKey creates the key name. With a challenge it also returns the attestation of
// the key; a phone that cannot attest keys returns an error then.
func createHardwareKey(store keyStore, name string, challenge []byte) (*hardwareKey, *api.Attestation, error) {
	der, err := store.CreateDeviceKey(name, challenge)
	if err != nil {
		return nil, nil, err
	}
	certs, err := x509.ParseCertificates(der)
	if err != nil || len(certs) == 0 {
		return nil, nil, errors.New("mobile: the hardware key has no usable certificate")
	}
	pub, err := p256Key(certs[0])
	if err != nil {
		return nil, nil, err
	}
	key := &hardwareKey{store: store, name: name, pub: pub}
	// Find out now if this hardware cannot sign, while another key is still possible.
	digest := sha256.Sum256([]byte("OpenSASE device key self-test"))
	if _, err := key.Sign(nil, digest[:], crypto.SHA256); err != nil {
		return nil, nil, err
	}
	if len(challenge) == 0 {
		return key, nil, nil
	}
	att := &api.Attestation{Format: api.AttestationAndroidKey}
	for _, c := range certs {
		att.Chain = append(att.Chain, c.Raw)
	}
	return key, att, nil
}

func p256Key(c *x509.Certificate) (*ecdsa.PublicKey, error) {
	pub, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("mobile: the device key is not ECDSA P-256")
	}
	return pub, nil
}

// newDeviceKey creates the key for an enrolment (current is nil) or a renewal. Without usable
// hardware it is a software key, but never in place of a hardware key: a renewal must not move
// the identity to a file that can be copied.
//
// challenge asks the Control Plane for an attestation challenge, and is called only if there is
// security hardware. The attestation for the CSR is nil if the Control Plane does not check
// them, if the phone cannot make one or for a software key. The Control Plane decides whether
// it accepts that.
func (e *Engine) newDeviceKey(current crypto.PrivateKey, challenge func() ([]byte, error)) (crypto.Signer, *api.Attestation, error) {
	hw, inHardware := current.(*hardwareKey)
	if e.keys != nil {
		name := hardwareKeyNames[0]
		if inHardware && hw.name == name {
			name = hardwareKeyNames[1]
		}
		c, err := challenge()
		if err != nil {
			return nil, nil, err
		}
		key, att, err := createHardwareKey(e.keys, name, c)
		if err != nil && len(c) > 0 {
			e.log.Warn("the hardware cannot attest a key, trying without", "reason", err)
			key, att, err = createHardwareKey(e.keys, name, nil)
		}
		if err == nil {
			return key, att, nil
		}
		if inHardware {
			return nil, nil, fmt.Errorf("mobile: new hardware key: %w", err)
		}
		e.log.Info("no hardware key, using a software key", "reason", err)
	} else if inHardware {
		return nil, nil, errNoKeyStore
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return key, nil, err
}

// attestationChallenge gets a challenge from the Control Plane at u. It is nil if the Control
// Plane does not check attestations, or is too old to.
func attestationChallenge(ctx context.Context, c *http.Client, u string, body any) ([]byte, error) {
	var resp api.AttestationChallenge
	_, err := doJSON(ctx, c, http.MethodPost, u, nil, body, &resp)
	var he *httpError
	if errors.As(err, &he) && (he.Status == http.StatusNotFound || he.Status == http.StatusMethodNotAllowed) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("attestation challenge: %w", err)
	}
	// Android refuses longer ones.
	if n := len(resp.Challenge); n < 16 || n > 128 {
		return nil, fmt.Errorf("attestation challenge: %d bytes", n)
	}
	return resp.Challenge, nil
}

var errNoKeyStore = errors.New("mobile: the device key is in security hardware that this app cannot use")

// deleteHardwareKeys removes the device's keys from the hardware, best effort: they are of no
// use without the enrollment.
func (e *Engine) deleteHardwareKeys() {
	if e.keys == nil {
		return
	}
	for _, n := range hardwareKeyNames {
		if err := e.keys.DeleteDeviceKey(n); err != nil {
			e.log.Debug("hardware key not deleted", "name", n, "err", err)
		}
	}
}

// encodeDeviceKey returns the PEM form of a device key in stateDir: a software key itself, or
// the reference to a hardware key. The caller wipes it.
func encodeDeviceKey(key crypto.Signer) ([]byte, error) {
	if hw, ok := key.(*hardwareKey); ok {
		return pem.EncodeToMemory(&pem.Block{Type: hardwareKeyPEM, Bytes: []byte(hw.name)}), nil
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// loadKeyPair is tls.X509KeyPair for keys of encodeDeviceKey. keys can be nil.
func loadKeyPair(certPEM, keyPEM []byte, keys keyStore) (tls.Certificate, error) {
	var ref *pem.Block
	for rest := keyPEM; ref == nil; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return tls.X509KeyPair(certPEM, keyPEM)
		}
		if b.Type == hardwareKeyPEM {
			ref = b
		} else {
			clear(b.Bytes)
		}
	}
	if keys == nil {
		return tls.Certificate{}, errNoKeyStore
	}
	certs, err := pki.ParseCertsPEM(certPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	pub, err := p256Key(certs[0])
	if err != nil {
		return tls.Certificate{}, err
	}
	cert := tls.Certificate{Leaf: certs[0], PrivateKey: &hardwareKey{store: keys, name: string(ref.Bytes), pub: pub}}
	for _, c := range certs {
		cert.Certificate = append(cert.Certificate, c.Raw)
	}
	return cert, nil
}
