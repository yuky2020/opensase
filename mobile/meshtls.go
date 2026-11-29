package mobile

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/pqsession"
)

const (
	meshALPN              = "opensase-mesh/1"
	meshHandshakeDeadline = 10 * time.Second
	meshMaxMessageBytes   = 4 << 10 // 4 KiB
	meshMinLinkIDLen      = 16
	meshMaxLinkIDLen      = 64
)

type meshHello struct { // JSON, one length-prefixed message each way
	DeviceID    string `json:"deviceId"`
	WGPublicKey string `json:"wgPublicKey"` // base64, the sender's mesh WireGuard key
	LinkID      string `json:"linkId"`      // set by the initiator, echoed by the responder
	Epoch       uint64 `json:"epoch"`
}

type meshLinkKeys struct {
	PeerDeviceID string
	PeerWGPub    [32]byte
	LinkID       string
	Epoch        uint64
	PSK          [32]byte // caller must clear() it after installing it
}

// meshPeerCheck is what the caller knows about an allowed peer from GET /v1/mesh/peers.
type meshPeerCheck func(deviceID string) (certSerial string, wgPub [32]byte, ok bool)

// meshShouldInitiate reports whether self should initiate a direct link to peer (ADR-0034
// glare rule: the peer with the lexicographically smaller device ID initiates; the larger
// ID never initiates).
func meshShouldInitiate(self, peer string) bool {
	return self != "" && peer != "" && self < peer
}

// meshTLSConfig builds the post-quantum mutual TLS 1.3 configuration for a direct mesh
// link (ADR-0034). Both sides read the device certificate from en.cert at handshake time so
// certificate renewal is picked up without rebuilding the config.
func meshTLSConfig(server bool, en *enrollment, wantPeer string, check meshPeerCheck) (*tls.Config, error) {
	if en == nil || en.ca == nil || en.root == nil {
		return nil, errors.New("mesh tls: enrollment with CA pool and provider root is required")
	}
	if !pki.ValidID(en.resp.TenantID) || !pki.ValidID(en.resp.DeviceID) {
		return nil, errors.New("mesh tls: invalid local tenant or device id")
	}
	if check == nil {
		return nil, errors.New("mesh tls: peer check is required")
	}
	if !server {
		if !pki.ValidID(wantPeer) {
			return nil, fmt.Errorf("mesh tls: invalid peer device id %q", wantPeer)
		}
		if wantPeer == en.resp.DeviceID {
			return nil, errors.New("mesh tls: cannot initiate direct link to self")
		}
	}

	loadCert := func() (*tls.Certificate, error) {
		c := en.cert.Load()
		if c == nil {
			return nil, errors.New("mesh tls: no device certificate")
		}
		return c, nil
	}

	wantDevice := wantPeer
	if server {
		wantDevice = ""
	}

	verifyConn := func(cs tls.ConnectionState) error {
		// VerifyConnection runs during the TLS 1.3 handshake before crypto/tls sets
		// HandshakeComplete; check the negotiated version and hybrid key exchange via
		// pqsession.CheckPostQuantum now so non-PQ handshakes abort immediately, and
		// re-check the unmodified ConnectionState after HandshakeContext completes.
		pqCS := cs
		pqCS.HandshakeComplete = true
		if err := pqsession.CheckPostQuantum(pqCS); err != nil {
			return err
		}
		if cs.NegotiatedProtocol != meshALPN {
			return fmt.Errorf("mesh tls: unexpected ALPN %q, want %q", cs.NegotiatedProtocol, meshALPN)
		}
		if len(cs.PeerCertificates) == 0 {
			return errors.New("mesh tls: peer presented no certificate")
		}
		leaf := cs.PeerCertificates[0]
		inter := x509.NewCertPool()
		for _, c := range cs.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		chains, err := leaf.Verify(x509.VerifyOptions{
			Roots:         en.ca,
			Intermediates: inter,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		})
		if err != nil {
			return fmt.Errorf("mesh tls: verify peer certificate: %w", err)
		}
		id, err := pki.VerifyDevicePeer(chains, en.root, en.resp.TenantID, wantDevice)
		if err != nil {
			return fmt.Errorf("mesh tls: %w", err)
		}
		if id.DeviceID == en.resp.DeviceID {
			return errors.New("mesh tls: peer presented local device identity")
		}
		certSerial, wgPub, ok := check(id.DeviceID)
		if !ok {
			return fmt.Errorf("mesh tls: peer %q is not an allowed mesh peer", id.DeviceID)
		}
		if leaf.SerialNumber == nil || certSerial == "" || leaf.SerialNumber.String() != certSerial {
			return fmt.Errorf("mesh tls: peer %q certificate serial mismatch", id.DeviceID)
		}
		if isZeroMeshKey(wgPub[:]) {
			return fmt.Errorf("mesh tls: peer %q has zero discovery WireGuard key", id.DeviceID)
		}
		return nil
	}

	cfg := pqsession.Harden(&tls.Config{
		NextProtos:             []string{meshALPN},
		SessionTicketsDisabled: true,
		VerifyConnection:       verifyConn,
	})
	if server {
		cfg.ClientAuth = tls.RequireAnyClientCert
		cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return loadCert()
		}
	} else {
		// InsecureSkipVerify is safe here because crypto/tls still verifies the peer's
		// TLS 1.3 CertificateVerify signature (proof of possession of the leaf private key)
		// and always runs VerifyConnection before the handshake completes. Built-in client
		// verification cannot be used because OpenSASE device certificates intentionally
		// carry ExtKeyUsageClientAuth and a SPIFFE URI SAN only (never ServerAuth or
		// DNS/IP SANs). VerifyConnection performs full X.509 chain verification against
		// en.ca with ExtKeyUsageClientAuth and enforces pki.VerifyDevicePeer, PQ KEX,
		// ALPN, and discovery serial matching.
		cfg.InsecureSkipVerify = true //nolint:gosec // G402: full X.509 chain and SPIFFE identity verification runs in VerifyConnection
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return loadCert()
		}
	}
	return cfg, nil
}

// meshInitiate runs the client side of a direct-link post-quantum mutual TLS handshake on
// conn, exchanges hellos, and derives the WireGuard PSK for (linkID, epoch).
func meshInitiate(ctx context.Context, conn net.Conn, en *enrollment, peerDeviceID string, selfWGPub [32]byte, linkID string, epoch uint64, check meshPeerCheck) (meshLinkKeys, error) {
	if conn == nil {
		return meshLinkKeys{}, errors.New("mesh tls: connection is required")
	}
	if isZeroMeshKey(selfWGPub[:]) {
		return meshLinkKeys{}, errors.New("mesh tls: local WireGuard public key is zero")
	}
	if !validMeshLinkID(linkID) {
		return meshLinkKeys{}, fmt.Errorf("mesh tls: linkId length must be %d..%d bytes", meshMinLinkIDLen, meshMaxLinkIDLen)
	}
	cfg, err := meshTLSConfig(false, en, peerDeviceID, check)
	if err != nil {
		return meshLinkKeys{}, err
	}
	return meshInitiateTLS(ctx, tls.Client(conn, cfg), en, peerDeviceID, selfWGPub, linkID, epoch, check)
}

func meshInitiateTLS(ctx context.Context, tlsConn *tls.Conn, en *enrollment, peerDeviceID string, selfWGPub [32]byte, linkID string, epoch uint64, check meshPeerCheck) (meshLinkKeys, error) {
	if tlsConn == nil {
		return meshLinkKeys{}, errors.New("mesh tls: TLS connection is required")
	}
	if en == nil || check == nil {
		return meshLinkKeys{}, errors.New("mesh tls: enrollment and peer check are required")
	}
	if isZeroMeshKey(selfWGPub[:]) {
		return meshLinkKeys{}, errors.New("mesh tls: local WireGuard public key is zero")
	}
	if !validMeshLinkID(linkID) {
		return meshLinkKeys{}, fmt.Errorf("mesh tls: linkId length must be %d..%d bytes", meshMinLinkIDLen, meshMaxLinkIDLen)
	}

	ctx, cancel := context.WithTimeout(ctx, meshHandshakeDeadline)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return meshLinkKeys{}, fmt.Errorf("mesh tls: %w", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		if err := tlsConn.SetDeadline(dl); err != nil {
			return meshLinkKeys{}, fmt.Errorf("mesh tls: set deadline: %w", err)
		}
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return meshLinkKeys{}, wrapMeshDeadlineErr(ctx, fmt.Errorf("mesh tls: handshake: %w", err))
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = tlsConn.SetDeadline(time.Now())
		close(done)
	})
	defer func() {
		if !stop() {
			<-done
		}
	}()

	cs := tlsConn.ConnectionState()
	peerID, wantWGPub, err := verifiedMeshPeer(cs, en, peerDeviceID, check)
	if err != nil {
		return meshLinkKeys{}, err
	}
	if wantWGPub == selfWGPub {
		return meshLinkKeys{}, errors.New("mesh tls: peer WireGuard public key matches local key")
	}

	initHello := meshHello{
		DeviceID:    en.resp.DeviceID,
		WGPublicKey: base64.StdEncoding.EncodeToString(selfWGPub[:]),
		LinkID:      linkID,
		Epoch:       epoch,
	}
	if err := writeMeshHello(tlsConn, initHello); err != nil {
		return meshLinkKeys{}, wrapMeshDeadlineErr(ctx, err)
	}
	respHello, err := readMeshHello(tlsConn)
	if err != nil {
		return meshLinkKeys{}, wrapMeshDeadlineErr(ctx, err)
	}
	if respHello.DeviceID != peerID.DeviceID {
		return meshLinkKeys{}, errors.New("mesh tls: hello deviceId does not match peer certificate")
	}
	respWGPub, err := decodeMeshWGPub(respHello.WGPublicKey)
	if err != nil {
		return meshLinkKeys{}, err
	}
	if respWGPub != wantWGPub {
		return meshLinkKeys{}, errors.New("mesh tls: hello wgPublicKey does not match discovery")
	}
	if respHello.LinkID != linkID {
		return meshLinkKeys{}, errors.New("mesh tls: responder altered linkId")
	}
	if respHello.Epoch != epoch {
		return meshLinkKeys{}, errors.New("mesh tls: responder altered epoch")
	}

	psk, err := pqsession.DeriveMeshPSK(cs, selfWGPub[:], respWGPub[:], linkID, epoch)
	if err != nil {
		clear(psk[:])
		return meshLinkKeys{}, err
	}
	out := meshLinkKeys{
		PeerDeviceID: peerID.DeviceID,
		PeerWGPub:    respWGPub,
		LinkID:       linkID,
		Epoch:        epoch,
		PSK:          psk,
	}
	clear(psk[:])
	return out, nil
}

// meshRespond runs the server side of a direct-link post-quantum mutual TLS handshake on
// conn, exchanges hellos, and derives the WireGuard PSK matching the initiator.
func meshRespond(ctx context.Context, conn net.Conn, en *enrollment, selfWGPub [32]byte, check meshPeerCheck) (meshLinkKeys, error) {
	return meshRespondWith(ctx, conn, en, selfWGPub, check, nil)
}

// meshAccept decides, after the initiator's hello and before the responder answers, whether
// the link (peer, linkID, epoch) is acceptable. Refusing before the answer keeps both sides'
// PSKs in step: an initiator never installs a PSK the responder did not take.
type meshAccept func(peerDeviceID, linkID string, epoch uint64) bool

// meshRespondWith is meshRespond with an accept check (nil accepts everything).
func meshRespondWith(ctx context.Context, conn net.Conn, en *enrollment, selfWGPub [32]byte, check meshPeerCheck, accept meshAccept) (meshLinkKeys, error) {
	if conn == nil {
		return meshLinkKeys{}, errors.New("mesh tls: connection is required")
	}
	if isZeroMeshKey(selfWGPub[:]) {
		return meshLinkKeys{}, errors.New("mesh tls: local WireGuard public key is zero")
	}
	cfg, err := meshTLSConfig(true, en, "", check)
	if err != nil {
		return meshLinkKeys{}, err
	}
	return meshRespondTLS(ctx, tls.Server(conn, cfg), en, selfWGPub, check, accept)
}

func meshRespondTLS(ctx context.Context, tlsConn *tls.Conn, en *enrollment, selfWGPub [32]byte, check meshPeerCheck, accept meshAccept) (meshLinkKeys, error) {
	if tlsConn == nil {
		return meshLinkKeys{}, errors.New("mesh tls: TLS connection is required")
	}
	if en == nil || check == nil {
		return meshLinkKeys{}, errors.New("mesh tls: enrollment and peer check are required")
	}
	if isZeroMeshKey(selfWGPub[:]) {
		return meshLinkKeys{}, errors.New("mesh tls: local WireGuard public key is zero")
	}

	ctx, cancel := context.WithTimeout(ctx, meshHandshakeDeadline)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return meshLinkKeys{}, fmt.Errorf("mesh tls: %w", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		if err := tlsConn.SetDeadline(dl); err != nil {
			return meshLinkKeys{}, fmt.Errorf("mesh tls: set deadline: %w", err)
		}
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return meshLinkKeys{}, wrapMeshDeadlineErr(ctx, fmt.Errorf("mesh tls: handshake: %w", err))
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = tlsConn.SetDeadline(time.Now())
		close(done)
	})
	defer func() {
		if !stop() {
			<-done
		}
	}()

	cs := tlsConn.ConnectionState()
	peerID, wantWGPub, err := verifiedMeshPeer(cs, en, "", check)
	if err != nil {
		return meshLinkKeys{}, err
	}
	if wantWGPub == selfWGPub {
		return meshLinkKeys{}, errors.New("mesh tls: peer WireGuard public key matches local key")
	}

	initHello, err := readMeshHello(tlsConn)
	if err != nil {
		return meshLinkKeys{}, wrapMeshDeadlineErr(ctx, err)
	}
	if initHello.DeviceID != peerID.DeviceID {
		return meshLinkKeys{}, errors.New("mesh tls: hello deviceId does not match peer certificate")
	}
	initWGPub, err := decodeMeshWGPub(initHello.WGPublicKey)
	if err != nil {
		return meshLinkKeys{}, err
	}
	if initWGPub != wantWGPub {
		return meshLinkKeys{}, errors.New("mesh tls: hello wgPublicKey does not match discovery")
	}
	if !validMeshLinkID(initHello.LinkID) {
		return meshLinkKeys{}, fmt.Errorf("mesh tls: linkId length must be %d..%d bytes", meshMinLinkIDLen, meshMaxLinkIDLen)
	}

	if accept != nil && !accept(peerID.DeviceID, initHello.LinkID, initHello.Epoch) {
		return meshLinkKeys{}, errors.New("mesh tls: link refused by the responder")
	}

	respHello := meshHello{
		DeviceID:    en.resp.DeviceID,
		WGPublicKey: base64.StdEncoding.EncodeToString(selfWGPub[:]),
		LinkID:      initHello.LinkID,
		Epoch:       initHello.Epoch,
	}
	if err := writeMeshHello(tlsConn, respHello); err != nil {
		return meshLinkKeys{}, wrapMeshDeadlineErr(ctx, err)
	}

	psk, err := pqsession.DeriveMeshPSK(cs, initWGPub[:], selfWGPub[:], initHello.LinkID, initHello.Epoch)
	if err != nil {
		clear(psk[:])
		return meshLinkKeys{}, err
	}
	out := meshLinkKeys{
		PeerDeviceID: peerID.DeviceID,
		PeerWGPub:    initWGPub,
		LinkID:       initHello.LinkID,
		Epoch:        initHello.Epoch,
		PSK:          psk,
	}
	clear(psk[:])
	return out, nil
}

// verifiedMeshPeer re-checks the completed TLS state and extracts the verified peer
// identity and its expected WireGuard public key from discovery.
func verifiedMeshPeer(cs tls.ConnectionState, en *enrollment, wantPeer string, check meshPeerCheck) (pki.Identity, [32]byte, error) {
	if err := pqsession.CheckPostQuantum(cs); err != nil {
		return pki.Identity{}, [32]byte{}, err
	}
	if cs.NegotiatedProtocol != meshALPN {
		return pki.Identity{}, [32]byte{}, fmt.Errorf("mesh tls: unexpected ALPN %q, want %q", cs.NegotiatedProtocol, meshALPN)
	}
	if len(cs.PeerCertificates) == 0 {
		return pki.Identity{}, [32]byte{}, errors.New("mesh tls: peer presented no certificate")
	}
	leaf := cs.PeerCertificates[0]
	if len(leaf.URIs) != 1 {
		return pki.Identity{}, [32]byte{}, pki.ErrNoIdentity
	}
	id, err := pki.ParseURI(leaf.URIs[0].String())
	if err != nil {
		return pki.Identity{}, [32]byte{}, fmt.Errorf("mesh tls: %w", err)
	}
	if id.Kind != pki.PeerDevice || id.TenantID != en.resp.TenantID {
		return pki.Identity{}, [32]byte{}, errors.New("mesh tls: peer certificate is not a device of this tenant")
	}
	if id.DeviceID == en.resp.DeviceID {
		return pki.Identity{}, [32]byte{}, errors.New("mesh tls: peer presented local device identity")
	}
	if wantPeer != "" && id.DeviceID != wantPeer {
		return pki.Identity{}, [32]byte{}, fmt.Errorf("mesh tls: peer is device %q, want %q", id.DeviceID, wantPeer)
	}
	certSerial, wgPub, ok := check(id.DeviceID)
	if !ok {
		return pki.Identity{}, [32]byte{}, fmt.Errorf("mesh tls: peer %q is not an allowed mesh peer", id.DeviceID)
	}
	if leaf.SerialNumber == nil || certSerial == "" || leaf.SerialNumber.String() != certSerial {
		return pki.Identity{}, [32]byte{}, fmt.Errorf("mesh tls: peer %q certificate serial mismatch", id.DeviceID)
	}
	if isZeroMeshKey(wgPub[:]) {
		return pki.Identity{}, [32]byte{}, fmt.Errorf("mesh tls: peer %q has zero discovery WireGuard key", id.DeviceID)
	}
	return id, wgPub, nil
}

func writeMeshHello(w io.Writer, h meshHello) error {
	payload, err := json.Marshal(h)
	if err != nil {
		return fmt.Errorf("mesh tls: encode hello: %w", err)
	}
	defer clear(payload)
	if len(payload) == 0 || len(payload) > meshMaxMessageBytes {
		return fmt.Errorf("mesh tls: invalid outgoing message length %d", len(payload))
	}
	frame := make([]byte, 2+len(payload))
	defer clear(frame)
	binary.BigEndian.PutUint16(frame[:2], uint16(len(payload)))
	copy(frame[2:], payload)
	if _, err := w.Write(frame); err != nil {
		return fmt.Errorf("mesh tls: write hello: %w", err)
	}
	return nil
}

func readMeshHello(r io.Reader) (meshHello, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return meshHello{}, fmt.Errorf("mesh tls: read hello header: %w", err)
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 || n > meshMaxMessageBytes {
		return meshHello{}, fmt.Errorf("mesh tls: invalid message length %d", n)
	}
	buf := make([]byte, n)
	defer clear(buf)
	if _, err := io.ReadFull(r, buf); err != nil {
		return meshHello{}, fmt.Errorf("mesh tls: read hello body: %w", err)
	}
	trimmed := bytes.TrimSpace(buf)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return meshHello{}, errors.New("mesh tls: hello must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(buf))
	dec.DisallowUnknownFields()
	var h meshHello
	if err := dec.Decode(&h); err != nil {
		return meshHello{}, fmt.Errorf("mesh tls: decode hello: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return meshHello{}, errors.New("mesh tls: trailing data in hello")
	}
	return h, nil
}

func decodeMeshWGPub(s string) ([32]byte, error) {
	var pub [32]byte
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return pub, errors.New("mesh tls: invalid base64 WireGuard public key")
	}
	defer clear(raw)
	if len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != s {
		return pub, errors.New("mesh tls: WireGuard public key must be canonical 32-byte base64")
	}
	if isZeroMeshKey(raw) {
		return pub, errors.New("mesh tls: WireGuard public key is zero")
	}
	copy(pub[:], raw)
	return pub, nil
}

func validMeshLinkID(id string) bool {
	return len(id) >= meshMinLinkIDLen && len(id) <= meshMaxLinkIDLen
}

func isZeroMeshKey(b []byte) bool {
	var acc byte
	for _, x := range b {
		acc |= x
	}
	return acc == 0
}

func wrapMeshDeadlineErr(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if cerr := ctx.Err(); cerr != nil {
		return fmt.Errorf("mesh tls: %w", cerr)
	}
	return err
}
