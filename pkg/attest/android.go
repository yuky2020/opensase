// Package attest verifies that a device key lives in security hardware (ADR-0067). It supports
// Android key attestation: a certificate chain in which the phone's hardware describes a key.
package attest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// FormatAndroidKey names the attestation format of Android key attestation.
const FormatAndroidKey = "android-key"

// ChallengeSize is the length of the challenges that a server issues.
const ChallengeSize = 32

// Limits on a chain, far above what phones send (4 or 5 certificates of 1 to 2 KB each).
const (
	maxChainCerts = 8
	maxChainBytes = 64 << 10
)

// Level says where a key lives.
type Level string

// The levels, weakest first. LevelSoftware also stands for "not verified".
const (
	LevelSoftware  Level = "software"
	LevelTEE       Level = "tee"
	LevelStrongBox Level = "strongbox"
)

// BootState is the verified boot state of a phone.
type BootState string

// The boot states. An unlocked phone is BootUnverified whatever else it reports.
const (
	BootVerified   BootState = "verified"
	BootSelfSigned BootState = "self-signed"
	BootUnverified BootState = "unverified"
	BootFailed     BootState = "failed"
)

// Reason is why an attestation was refused: a fixed word that is safe to store and log.
type Reason string

// The reasons.
const (
	ReasonMalformed Reason = "malformed"
	ReasonUntrusted Reason = "untrusted-chain"
	ReasonExpired   Reason = "expired-chain"
	ReasonRevoked   Reason = "revoked"
	ReasonSoftware  Reason = "software-key"
	ReasonWrongKey  Reason = "wrong-key"
	ReasonKeyUse    Reason = "wrong-key-use"
	ReasonApp       Reason = "app-not-allowed"
)

// Error is a refused attestation.
type Error struct {
	Reason Reason
	Detail string // for logs; has no data that identifies the phone
}

func (e *Error) Error() string { return "attest: " + string(e.Reason) + ": " + e.Detail }

func refuse(r Reason, format string, a ...any) error {
	return &Error{Reason: r, Detail: fmt.Sprintf(format, a...)}
}

// App is an Android app that may hold device keys.
type App struct {
	Package    string
	CertSHA256 [32]byte // of the app's signing certificate
}

// ParseApps reads a comma-separated list of "package=sha256", the digest in hex with or without
// colons.
func ParseApps(s string) ([]App, error) {
	var out []App
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		name, digest, ok := strings.Cut(f, "=")
		b, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(digest), ":", ""))
		if name = strings.TrimSpace(name); !ok || name == "" || err != nil || len(b) != 32 {
			return nil, fmt.Errorf("attest: %q is not package=<SHA-256 of the signing certificate in hex>", f)
		}
		out = append(out, App{Package: name, CertSHA256: [32]byte(b)})
	}
	return out, nil
}

// Result is what a valid attestation says about a key.
type Result struct {
	// Challenge is the server's challenge. The caller must check that it issued it for this
	// device and that it was not used before.
	Challenge []byte
	Level     Level // LevelTEE or LevelStrongBox
	Boot      BootState
}

// Verifier verifies Android key attestations.
type Verifier struct {
	Roots []*x509.Certificate // trusted roots, matched by public key; see GoogleRoots
	Apps  []App               // apps that may hold the key
}

//go:embed roots/*.pem
var rootFiles embed.FS

// GoogleRoots returns the pinned roots of Android key attestation, published at
// https://android.googleapis.com/attestation/root. The post-quantum root is left out: it signs
// only chains of ML-DSA keys, and device keys are ECDSA P-256.
func GoogleRoots() ([]*x509.Certificate, error) {
	files, err := rootFiles.ReadDir("roots")
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for _, f := range files {
		b, err := rootFiles.ReadFile("roots/" + f.Name())
		if err != nil {
			return nil, err
		}
		p, _ := pem.Decode(b)
		if p == nil {
			return nil, fmt.Errorf("attest: %s is not PEM", f.Name())
		}
		c, err := x509.ParseCertificate(p.Bytes)
		if err != nil {
			return nil, fmt.Errorf("attest: %s: %w", f.Name(), err)
		}
		out = append(out, c)
	}
	return out, nil
}

var (
	oidKeyDescription = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}
	oidSerialNumber   = asn1.ObjectIdentifier{2, 5, 4, 5}
)

// Verify checks that chain (DER certificates, the leaf first and the root last) attests key: the
// chain ends in a trusted root, no certificate in it is in revoked, and the hardware says that
// it generated this key, only for signing, for an allowed app. revoked can be nil if there is no
// list; the caller decides if that is acceptable. A refusal is an *Error.
//
// The app's identity comes from the phone's operating system. It is only as trustworthy as
// Result.Boot.
func (v *Verifier) Verify(chain [][]byte, key *ecdsa.PublicKey, revoked *StatusList, now time.Time) (*Result, error) {
	certs, err := parseChain(chain)
	if err != nil {
		return nil, err
	}
	if err := v.checkChain(certs, now); err != nil {
		return nil, err
	}
	for i, c := range certs {
		if revoked.Revoked(c.SerialNumber) {
			return nil, refuse(ReasonRevoked, "certificate %d of the chain is revoked", i)
		}
	}
	leaf := certs[0]
	if key == nil || !key.Equal(leaf.PublicKey) {
		return nil, refuse(ReasonWrongKey, "the attestation is for another key")
	}
	d, err := parseKeyDescription(extension(leaf))
	if err != nil {
		return nil, refuse(ReasonMalformed, "key description: %v", err)
	}
	return v.checkKey(d)
}

func parseChain(chain [][]byte) ([]*x509.Certificate, error) {
	if len(chain) < 3 || len(chain) > maxChainCerts {
		// Phones without attestation send a single self-signed certificate.
		return nil, refuse(ReasonUntrusted, "%d certificates", len(chain))
	}
	size := 0
	certs := make([]*x509.Certificate, len(chain))
	for i, der := range chain {
		if size += len(der); size > maxChainBytes {
			return nil, refuse(ReasonMalformed, "chain too large")
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, refuse(ReasonMalformed, "certificate %d: %v", i, err)
		}
		certs[i] = c
	}
	return certs, nil
}

// checkChain follows the rules of Google's verifier rather than those of x509.Verify: the
// certificates of the hardware lack CA flags and have odd validity periods.
func (v *Verifier) checkChain(certs []*x509.Certificate, now time.Time) error {
	last := len(certs) - 1
	root := certs[last]
	if !slices.ContainsFunc(v.Roots, func(r *x509.Certificate) bool {
		k, ok := r.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
		return ok && k.Equal(root.PublicKey)
	}) {
		return refuse(ReasonUntrusted, "unknown root")
	}
	// The hardware signs the leaf only. An attested key that signs a certificate with a made-up
	// description has its own description, which is then not in the leaf.
	for i, c := range certs {
		if has := extension(c) != nil; has != (i == 0) {
			if i == 0 {
				return refuse(ReasonMalformed, "no key description")
			}
			return refuse(ReasonUntrusted, "the chain was extended")
		}
	}
	// Phones made before 2021 got their attestation keys in the factory. The keys stay valid
	// after their certificates expire, because they cannot be replaced. The subject of the
	// certificate below the root tells the two kinds apart.
	factory := hasSerialNumber(certs[last-1].Subject)
	for i := range last {
		c, issuer := certs[i], certs[i+1]
		if string(c.RawIssuer) != string(issuer.RawSubject) {
			return refuse(ReasonUntrusted, "certificate %d has another issuer", i)
		}
		if err := issuer.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature); err != nil {
			return refuse(ReasonUntrusted, "signature of certificate %d: %v", i, err)
		}
		if i == 0 {
			continue // its period is set on the phone and says nothing
		}
		if now.Before(c.NotBefore) || (now.After(c.NotAfter) && !factory) {
			return refuse(ReasonExpired, "certificate %d is not valid now", i)
		}
	}
	return nil
}

func hasSerialNumber(n pkix.Name) bool {
	return slices.ContainsFunc(n.Names, func(a pkix.AttributeTypeAndValue) bool { return a.Type.Equal(oidSerialNumber) })
}

func extension(c *x509.Certificate) []byte {
	for _, e := range c.Extensions {
		if e.Id.Equal(oidKeyDescription) {
			return e.Value
		}
	}
	return nil
}

func (v *Verifier) checkKey(d *keyDescription) (*Result, error) {
	res := &Result{Challenge: d.challenge}
	switch d.keyLevel {
	case 1:
		res.Level = LevelTEE
	case 2:
		res.Level = LevelStrongBox
	default:
		return nil, refuse(ReasonSoftware, "key security level %d", d.keyLevel)
	}
	if d.attestationLevel != d.keyLevel {
		return nil, refuse(ReasonSoftware, "attestation security level %d", d.attestationLevel)
	}
	if !d.generated {
		return nil, refuse(ReasonKeyUse, "the key was not generated in the hardware")
	}
	if !slices.Equal(d.purposes, []int{purposeSign}) {
		return nil, refuse(ReasonKeyUse, "key purposes %v", d.purposes)
	}
	if d.allApps {
		return nil, refuse(ReasonApp, "every app can use the key")
	}
	if !v.appAllowed(d) {
		return nil, refuse(ReasonApp, "the app is not in the allowed list")
	}
	switch {
	case !d.locked:
		res.Boot = BootUnverified
	case d.boot == 0:
		res.Boot = BootVerified
	case d.boot == 1:
		res.Boot = BootSelfSigned
	case d.boot == 3:
		res.Boot = BootFailed
	default:
		res.Boot = BootUnverified
	}
	return res, nil
}

// appAllowed reports if the key belongs to exactly one app and every signing certificate of that
// app is allowed for it.
func (v *Verifier) appAllowed(d *keyDescription) bool {
	if len(d.packages) != 1 || len(d.signers) == 0 {
		return false
	}
	for _, s := range d.signers {
		if !slices.ContainsFunc(v.Apps, func(a App) bool { return a.Package == d.packages[0] && string(a.CertSHA256[:]) == string(s) }) {
			return false
		}
	}
	return true
}

// Tags of the AuthorizationList and values in it; the schema is at
// https://source.android.com/docs/security/features/keystore/attestation.
const (
	tagPurpose  = 1
	tagAllApps  = 600
	tagOrigin   = 702
	tagRoot     = 704
	tagAppID    = 709
	purposeSign = 2
)

// keyDescription is the part of an attestation that Verify uses. The rest, which can identify
// the phone, is not read.
type keyDescription struct {
	attestationLevel, keyLevel asn1.Enumerated
	challenge                  []byte
	purposes                   []int
	generated                  bool
	allApps                    bool
	locked                     bool
	boot                       asn1.Enumerated
	packages                   []string
	signers                    [][]byte
}

func parseKeyDescription(der []byte) (*keyDescription, error) {
	var raw struct {
		AttestationVersion int
		AttestationLevel   asn1.Enumerated
		KeyMintVersion     int
		KeyMintLevel       asn1.Enumerated
		Challenge          []byte
		UniqueID           []byte
		Software, Hardware asn1.RawValue
	}
	if err := unmarshal(der, &raw); err != nil {
		return nil, err
	}
	sw, err := parseAuthorizations(raw.Software)
	if err != nil {
		return nil, err
	}
	hw, err := parseAuthorizations(raw.Hardware)
	if err != nil {
		return nil, err
	}
	d := &keyDescription{attestationLevel: raw.AttestationLevel, keyLevel: raw.KeyMintLevel, challenge: raw.Challenge}
	// Only the hardware's own list counts, except for the app's identity, which the hardware
	// gets from the operating system.
	if b, ok := hw[tagPurpose]; ok {
		if err := unmarshalSet(b, &d.purposes); err != nil {
			return nil, fmt.Errorf("purpose: %w", err)
		}
	}
	if b, ok := hw[tagOrigin]; ok {
		var origin int
		if err := unmarshal(b, &origin); err != nil {
			return nil, fmt.Errorf("origin: %w", err)
		}
		d.generated = origin == 0
	}
	_, swAll := sw[tagAllApps]
	_, hwAll := hw[tagAllApps]
	d.allApps = swAll || hwAll
	if b, ok := hw[tagRoot]; ok {
		var root struct {
			BootKey []byte
			Locked  bool
			State   asn1.Enumerated
			Hash    []byte `asn1:"optional"`
		}
		if err := unmarshal(b, &root); err != nil {
			return nil, fmt.Errorf("root of trust: %w", err)
		}
		d.locked, d.boot = root.Locked, root.State
	}
	if b, ok := sw[tagAppID]; ok {
		if err := d.parseApp(b); err != nil {
			return nil, fmt.Errorf("application ID: %w", err)
		}
	}
	return d, nil
}

func (d *keyDescription) parseApp(b []byte) error {
	var der []byte
	if err := unmarshal(b, &der); err != nil {
		return err
	}
	var id struct {
		Packages []struct {
			Name    []byte
			Version int64
		} `asn1:"set"`
		Signers [][]byte `asn1:"set"`
	}
	if err := unmarshal(der, &id); err != nil {
		return err
	}
	for _, p := range id.Packages {
		d.packages = append(d.packages, string(p.Name))
	}
	d.signers = id.Signers
	return nil
}

// parseAuthorizations returns the DER value of each tag in an AuthorizationList.
func parseAuthorizations(list asn1.RawValue) (map[int][]byte, error) {
	if list.Class != asn1.ClassUniversal || list.Tag != asn1.TagSequence || !list.IsCompound {
		return nil, errors.New("authorization list is not a sequence")
	}
	out := map[int][]byte{}
	for rest := list.Bytes; len(rest) > 0; {
		var e asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &e); err != nil {
			return nil, err
		}
		if _, dup := out[e.Tag]; dup || e.Class != asn1.ClassContextSpecific || !e.IsCompound {
			return nil, fmt.Errorf("authorization %d is malformed", e.Tag)
		}
		out[e.Tag] = e.Bytes
	}
	return out, nil
}

func unmarshal(der []byte, v any) error { return unmarshalParams(der, v, "") }

func unmarshalSet(der []byte, v any) error { return unmarshalParams(der, v, "set") }

func unmarshalParams(der []byte, v any, params string) error {
	rest, err := asn1.UnmarshalWithParams(der, v, params)
	if err == nil && len(rest) > 0 {
		err = errors.New("trailing data")
	}
	return err
}
