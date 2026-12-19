package isolation

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/pqsession"
)

// State directory layout (0700; every file 0600).
const (
	fileInfo         = "node.json" // {"nodeId": ...}; its presence means "enrolled"
	fileBundle       = "node.pem"  // PKCS#8 key + certificate, replaced atomically
	fileRoot         = "root.pem"  // provider root CA, anchored by the enrolment connection
	stateDirMode     = 0o700
	fileMode         = 0o600
	maxStateFile     = 1 << 20
	maxResponseBytes = 8 << 20
)

type nodeInfo struct {
	NodeID string `json:"nodeId"`
}

// identity is the persisted node identity.
type identity struct {
	nodeID   string
	root     *x509.Certificate
	rootPool *x509.CertPool
	cert     atomic.Pointer[tls.Certificate] // Leaf set; swapped on renewal
}

func (id *identity) leaf() *x509.Certificate { return id.cert.Load().Leaf }

func ensureStateDir(dir string) error {
	if dir == "" {
		return errors.New("isolation: state directory required")
	}
	if err := os.MkdirAll(dir, stateDirMode); err != nil {
		return err
	}
	return os.Chmod(dir, stateDirMode) //nolint:gosec // G302: 0700, a directory needs the x bit
}

func writeFileAtomic(dir, name string, data []byte) error {
	tmp, err := os.CreateTemp(dir, "."+name+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(fileMode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, name))
}

func readStateFile(dir, name string) ([]byte, error) {
	f, err := os.Open(filepath.Join(dir, name)) //nolint:gosec // G304: state dir from config, name is a package constant
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() > maxStateFile {
		return nil, fmt.Errorf("isolation: %s too large", name)
	}
	b := make([]byte, st.Size())
	_, err = f.ReadAt(b, 0)
	return b, err
}

// saveCert writes key and chain as one PEM file (key first) and wipes the encoded key.
func saveCert(dir string, key *ecdsa.PrivateKey, chain [][]byte) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	clear(der)
	defer clear(b)
	for _, c := range chain {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})...)
	}
	return writeFileAtomic(dir, fileBundle, b)
}

// loadIdentity returns the persisted identity, or os.ErrNotExist when not enrolled.
func loadIdentity(dir string) (*identity, error) {
	js, err := readStateFile(dir, fileInfo)
	if err != nil {
		return nil, err
	}
	var info nodeInfo
	if err := json.Unmarshal(js, &info); err != nil || !pki.ValidID(info.NodeID) {
		return nil, fmt.Errorf("isolation: corrupt %s", fileInfo)
	}
	rootPEM, err := readStateFile(dir, fileRoot)
	if err != nil {
		return nil, err
	}
	roots, err := pki.ParseCertsPEM(rootPEM)
	if err != nil || len(roots) != 1 {
		return nil, fmt.Errorf("isolation: %s must hold exactly the root CA", fileRoot)
	}
	b, err := readStateFile(dir, fileBundle)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	cert, err := tls.X509KeyPair(b, b) // X509KeyPair skips blocks of the other kind
	if err != nil {
		return nil, fmt.Errorf("isolation: key pair: %w", err)
	}
	if err := checkIdentity(cert.Leaf, info.NodeID); err != nil {
		return nil, err
	}
	id := &identity{nodeID: info.NodeID, root: roots[0], rootPool: x509.NewCertPool()}
	id.rootPool.AddCert(roots[0])
	id.cert.Store(&cert)
	return id, nil
}

// checkIdentity verifies that leaf carries exactly the URI of isolation node nodeID.
func checkIdentity(leaf *x509.Certificate, nodeID string) error {
	if len(leaf.URIs) != 1 {
		return pki.ErrNoIdentity
	}
	got, err := pki.ParseURI(leaf.URIs[0].String())
	if err != nil {
		return err
	}
	if got.Kind != pki.PeerIsolationNode || got.NodeID != nodeID {
		return fmt.Errorf("isolation: certificate identity %s %s, want isolation node %s", got.Kind, got.NodeID, nodeID)
	}
	return nil
}

func newKeyAndCSR(nodeID string) (*ecdsa.PrivateKey, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "isolation-node-" + nodeID}}, key)
	if err != nil {
		return nil, "", err
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// bootstrapTLS is the TLS config of the enrolment: a "#sha256=<hex>" fragment pins a
// certificate of the server chain, else the system roots verify it. The server must be the
// Control Plane, over PQ TLS.
func bootstrapTLS(u *url.URL) (*tls.Config, error) {
	cfg := &tls.Config{ServerName: u.Hostname(), VerifyConnection: pki.ExpectServer(pki.ServerControlPlane, "")}
	if pin, ok := strings.CutPrefix(u.Fragment, "sha256="); ok {
		want, err := hex.DecodeString(strings.ReplaceAll(pin, ":", ""))
		if err != nil || len(want) != sha256.Size {
			return nil, errors.New("isolation: invalid #sha256= pin in control URL")
		}
		name := cfg.ServerName
		cfg.InsecureSkipVerify = true //nolint:gosec // G402: replaced by verification against the pinned certificate
		cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error { return verifyPinned(raw, want, name) }
	} else if u.Fragment != "" {
		return nil, errors.New("isolation: unsupported control URL fragment")
	}
	return pqsession.Harden(cfg), nil
}

func verifyPinned(rawCerts [][]byte, pin []byte, serverName string) error {
	if len(rawCerts) == 0 {
		return errors.New("isolation: no server certificate")
	}
	certs := make([]*x509.Certificate, len(rawCerts))
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	pinned := false
	for i, raw := range rawCerts {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			return err
		}
		certs[i] = c
		if sum := sha256.Sum256(raw); bytes.Equal(sum[:], pin) {
			roots.AddCert(c)
			pinned = true
		} else if i > 0 {
			inter.AddCert(c)
		}
	}
	if !pinned {
		return errors.New("isolation: server certificate chain does not contain the pinned certificate")
	}
	_, err := certs[0].Verify(x509.VerifyOptions{DNSName: serverName, Roots: roots, Intermediates: inter})
	return err
}

// enroll trades the provisioning key for a node certificate and persists the identity.
func enroll(ctx context.Context, u *url.URL, provisioningKey, dir string) (*identity, error) {
	tcfg, err := bootstrapTLS(u)
	if err != nil {
		return nil, err
	}
	key, csr, err := newKeyAndCSR("new")
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{TLSClientConfig: tcfg, ForceAttemptHTTP2: true, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	base := *u
	base.Fragment = ""
	ectx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var resp api.IsolationEnrollResponse
	hr, err := doJSON(ectx, &http.Client{Transport: tr}, http.MethodPost, strings.TrimRight(base.String(), "/")+"/v1/isolation/enroll", nil,
		api.IsolationEnrollRequest{ProvisioningKey: provisioningKey, CSR: []byte(csr)}, &resp)
	if err != nil {
		return nil, fmt.Errorf("enroll: %w", err)
	}
	if hr.TLS == nil || len(hr.TLS.PeerCertificates) == 0 {
		return nil, errors.New("enroll: no TLS state")
	}
	root, chain, err := checkEnrollResponse(&resp, key, hr.TLS.PeerCertificates)
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(dir, fileRoot, pki.EncodeCertPEM(root)); err != nil {
		return nil, err
	}
	if err := saveCert(dir, key, chain); err != nil {
		return nil, err
	}
	js, _ := json.Marshal(nodeInfo{NodeID: resp.NodeID})
	if err := writeFileAtomic(dir, fileInfo, js); err != nil {
		return nil, err
	}
	return loadIdentity(dir)
}

// checkEnrollResponse verifies that the certificate is for key, names the node of the
// response and chains to the one root in CABundle, and that this root anchors the Control
// Plane certificate of the (pinned) enrolment connection.
func checkEnrollResponse(r *api.IsolationEnrollResponse, key *ecdsa.PrivateKey, serverChain []*x509.Certificate) (*x509.Certificate, [][]byte, error) {
	if !pki.ValidID(r.NodeID) {
		return nil, nil, errors.New("enroll: response without a valid node id")
	}
	certs, err := pki.ParseCertsPEM(r.Cert)
	if err != nil {
		return nil, nil, fmt.Errorf("enroll: certificate: %w", err)
	}
	cas, err := pki.ParseCertsPEM(r.CABundle)
	if err != nil {
		return nil, nil, fmt.Errorf("enroll: CA: %w", err)
	}
	var root *x509.Certificate
	for _, c := range cas {
		if c.IsCA && bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil {
			if root != nil {
				return nil, nil, errors.New("enroll: CA bundle must contain exactly one root CA")
			}
			root = c
		}
	}
	if root == nil {
		return nil, nil, errors.New("enroll: CA bundle must contain exactly one root CA")
	}
	rootPool, inter := x509.NewCertPool(), x509.NewCertPool()
	rootPool.AddCert(root)
	for _, c := range append(certs[1:], cas...) {
		if !c.Equal(root) {
			inter.AddCert(c)
		}
	}
	srvInter := x509.NewCertPool()
	for _, c := range serverChain[1:] {
		srvInter.AddCert(c)
	}
	if _, err := serverChain[0].Verify(x509.VerifyOptions{Roots: rootPool, Intermediates: srvInter}); err != nil {
		return nil, nil, fmt.Errorf("enroll: returned root does not anchor the Control Plane certificate: %w", err)
	}
	leaf := certs[0]
	if pub, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		return nil, nil, errors.New("enroll: certificate is not for the node key")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: rootPool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, nil, fmt.Errorf("enroll: certificate does not chain to the provider root: %w", err)
	}
	if err := checkIdentity(leaf, r.NodeID); err != nil {
		return nil, nil, fmt.Errorf("enroll: %w", err)
	}
	chain := make([][]byte, len(certs))
	for i, c := range certs {
		chain[i] = c.Raw
	}
	return root, chain, nil
}

// checkRenewResponse verifies a renewed certificate against the enrolment root only.
func checkRenewResponse(r *api.RenewResponse, key *ecdsa.PrivateKey, old *x509.Certificate, id *identity) (*tls.Certificate, error) {
	certs, err := pki.ParseCertsPEM([]byte(r.CertificatePEM))
	if err != nil {
		return nil, fmt.Errorf("renew: %w", err)
	}
	leaf := certs[0]
	if pub, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("renew: certificate is not for the new key")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: id.rootPool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, fmt.Errorf("renew: certificate does not chain to the provider root: %w", err)
	}
	if err := checkIdentity(leaf, id.nodeID); err != nil {
		return nil, fmt.Errorf("renew: %w", err)
	}
	if leaf.SerialNumber.Cmp(old.SerialNumber) == 0 || leaf.NotAfter.Before(old.NotAfter) {
		return nil, errors.New("renew: certificate is not newer than the current one")
	}
	chain := make([][]byte, len(certs))
	for i, c := range certs {
		chain[i] = c.Raw
	}
	return &tls.Certificate{Certificate: chain, PrivateKey: key, Leaf: leaf}, nil
}

type httpError struct {
	Status int
	Body   string
}

func (e *httpError) Error() string { return fmt.Sprintf("http %d: %s", e.Status, e.Body) }

func doJSON(ctx context.Context, hc *http.Client, method, u string, hdr http.Header, in, out any) (*http.Response, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	lr := io.LimitReader(resp.Body, maxResponseBytes)
	if resp.StatusCode == http.StatusNotModified {
		return resp, nil
	}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(lr, 512))
		return resp, &httpError{Status: resp.StatusCode, Body: strings.TrimSpace(string(b))}
	}
	if out != nil && resp.StatusCode != http.StatusNoContent {
		if err := json.NewDecoder(lr).Decode(out); err != nil {
			return resp, fmt.Errorf("decode %s: %w", u, err)
		}
	}
	return resp, nil
}
