// Package attesttest makes Android key attestations for tests, as a phone would, under a root of
// its own.
package attesttest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"slices"
	"time"

	"github.com/yuky2020/opensase/pkg/attest"
)

// App is the app that Key describes.
var App = attest.App{Package: "eu.opensase.test", CertSHA256: [32]byte{1, 2, 3}}

// Phone signs attestations with a root, an intermediate and an attestation certificate.
type Phone struct {
	Root *x509.Certificate
	// Serials are the serial numbers of the certificates from the attestation certificate up.
	Serials []*big.Int

	chain  [][]byte // from the attestation certificate up
	signer *ecdsa.PrivateKey
	issuer *x509.Certificate
}

// Options changes the certificates of a Phone.
type Options struct {
	NotAfter time.Time // of the intermediates; default in one year
	Factory  bool      // attestation keys from the factory, which outlive their certificates
}

// NewPhone returns a phone with new attestation keys.
func NewPhone(o Options) (*Phone, error) {
	if o.NotAfter.IsZero() {
		o.NotAfter = time.Now().AddDate(1, 0, 0)
	}
	name := pkix.Name{CommonName: "Droid CA2", Organization: []string{"Test"}}
	if o.Factory {
		name = pkix.Name{SerialNumber: "e18c4f2c"}
	}
	p := &Phone{}
	var parent *x509.Certificate
	var parentKey *ecdsa.PrivateKey
	for i, subject := range []pkix.Name{{SerialNumber: "test root"}, name, {CommonName: "attestation", Organization: []string{"TEE"}}} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		// No CA flag: real phones do not set it either.
		t := &x509.Certificate{
			SerialNumber: big.NewInt(0xabc0 + int64(i)), Subject: subject,
			NotBefore: time.Now().AddDate(-10, 0, 0), NotAfter: o.NotAfter,
		}
		if parent == nil {
			parent, parentKey = t, key
		}
		c, err := sign(t, parent, key, parentKey)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			p.Root = c
		}
		p.chain = slices.Insert(p.chain, 0, c.Raw)
		p.Serials = slices.Insert(p.Serials, 0, c.SerialNumber)
		parent, parentKey = c, key
	}
	p.issuer, p.signer = parent, parentKey
	return p, nil
}

func sign(t, parent *x509.Certificate, key, parentKey *ecdsa.PrivateKey) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, t, parent, key.Public(), parentKey)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// Key is what the hardware says about a key.
type Key struct {
	Challenge        []byte
	AttestationLevel int
	Level            int
	Purposes         []int
	Origin           int
	Locked           bool
	Boot             int
	Packages         []string
	Signers          [][]byte
	AllApps          bool
}

// GoodKey describes a key in the TEE of a locked phone, made for signing by App.
func GoodKey(challenge []byte) Key {
	return Key{
		Challenge: challenge, AttestationLevel: 1, Level: 1, Purposes: []int{2}, Locked: true,
		Packages: []string{App.Package}, Signers: [][]byte{App.CertSHA256[:]},
	}
}

// Attest returns the certificate chain for key, the leaf first.
func (p *Phone) Attest(key *ecdsa.PublicKey, k Key) ([][]byte, error) {
	ext, err := k.Extension()
	if err != nil {
		return nil, err
	}
	leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Android Keystore Key"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(0, 0), // real leaves have such periods
		ExtraExtensions: []pkix.Extension{ext},
	}, p.issuer, key, p.signer)
	if err != nil {
		return nil, err
	}
	return append([][]byte{leaf}, p.chain...), nil
}

// Extension returns k as a certificate extension.
func (k Key) Extension() (pkix.Extension, error) {
	type info struct {
		Name    []byte
		Version int64
	}
	var id struct {
		Packages []info   `asn1:"set"`
		Signers  [][]byte `asn1:"set"`
	}
	for _, n := range k.Packages {
		id.Packages = append(id.Packages, info{Name: []byte(n), Version: 7})
	}
	id.Signers = k.Signers
	m := &marshaler{}
	appID := m.do(id, "")
	software := m.tag(709, m.do(appID, ""))
	hardware := m.tag(1, m.do(k.Purposes, "set"))
	if k.AllApps {
		hardware = append(hardware, m.tag(600, m.do(asn1.NullRawValue, ""))...)
	}
	hardware = append(hardware, m.tag(702, m.do(k.Origin, ""))...)
	hardware = append(hardware, m.tag(704, m.do(struct {
		BootKey []byte
		Locked  bool
		State   asn1.Enumerated
		Hash    []byte
	}{make([]byte, 32), k.Locked, asn1.Enumerated(k.Boot), make([]byte, 32)}, ""))...)
	der := m.do(struct {
		AttestationVersion int
		AttestationLevel   asn1.Enumerated
		KeyMintVersion     int
		KeyMintLevel       asn1.Enumerated
		Challenge          []byte
		UniqueID           []byte
		Software, Hardware asn1.RawValue
	}{400, asn1.Enumerated(k.AttestationLevel), 400, asn1.Enumerated(k.Level), k.Challenge, []byte{}, sequence(software), sequence(hardware)}, "")
	return pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 17}, Value: der}, m.err
}

func sequence(b []byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: b}
}

type marshaler struct{ err error }

func (m *marshaler) do(v any, params string) []byte {
	b, err := asn1.MarshalWithParams(v, params)
	if err != nil && m.err == nil {
		m.err = err
	}
	return b
}

func (m *marshaler) tag(n int, content []byte) []byte {
	return m.do(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: n, IsCompound: true, Bytes: content}, "")
}
