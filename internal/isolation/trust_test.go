package isolation

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testCertPEM(t *testing.T, ca bool) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: ca, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestInstallTrustRoot(t *testing.T) {
	roots := t.TempDir()
	root := testCertPEM(t, true)
	edgeRoot := testCertPEM(t, true)
	files := map[string][]byte{
		"acme.pem":  root,
		"leaf.pem":  testCertPEM(t, false),
		"key.pem":   []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
		"junk.pem":  []byte("not pem"),
		"large.pem": []byte(strings.Repeat("x", maxTrustRoot+1)),
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(roots, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name, edge, dir, tenant string
		want                    error  // nil, errNoTrustRoot, or errAny
		installed               []byte // the root expected in the session directory, if any
	}{
		{"installed", "", roots, "acme", nil, root},
		{"no root at all", "", "", "acme", errNoTrustRoot, nil},
		{"tenant without a file", "", roots, "globex", errNoTrustRoot, nil},
		{"leaf certificate", "", roots, "leaf", errAny, nil},
		{"private key", "", roots, "key", errAny, nil},
		{"not PEM", "", roots, "junk", errAny, nil},
		{"too large", "", roots, "large", errAny, nil},
		{"path traversal", "", roots, "../acme", errAny, nil},
		{"dot", "", roots, "..", errAny, nil},
		{"empty tenant", "", roots, "", errAny, nil},
		{"from the Edge", string(edgeRoot), "", "globex", nil, edgeRoot},
		{"Edge root wins over the file", string(edgeRoot), roots, "acme", nil, edgeRoot},
		{"Edge leaf certificate", string(files["leaf.pem"]), roots, "acme", errAny, nil},
		{"Edge private key", string(files["key.pem"]), roots, "acme", errAny, nil},
		{"Edge root too large", string(edgeRoot) + strings.Repeat("x", maxTrustRoot), roots, "acme", errAny, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			session := t.TempDir()
			err := installTrustRoot(tc.edge, tc.dir, tc.tenant, session)
			got, readErr := os.ReadFile(filepath.Join(session, trustRootName))
			switch {
			case tc.want == nil && err != nil:
				t.Fatalf("err %v", err)
			case errors.Is(tc.want, errNoTrustRoot) && !errors.Is(err, errNoTrustRoot):
				t.Fatalf("err %v, want errNoTrustRoot", err)
			case errors.Is(tc.want, errAny) && (err == nil || errors.Is(err, errNoTrustRoot)):
				t.Fatalf("err %v, want a validation error", err)
			}
			wantFile := tc.installed != nil
			if wantFile != (readErr == nil) {
				t.Fatalf("file installed %v, want %v", readErr == nil, wantFile)
			}
			if wantFile {
				if string(got) != string(tc.installed) {
					t.Fatal("installed root differs")
				}
				fi, _ := os.Stat(filepath.Join(session, trustRootName))
				if fi.Mode().Perm() != trustRootMode {
					t.Fatalf("mode %v", fi.Mode().Perm())
				}
			}
		})
	}
}

var errAny = errors.New("any error")
