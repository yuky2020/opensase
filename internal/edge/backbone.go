package edge

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"sync"
	"time"

	wgconn "golang.zx2c4.com/wireguard/conn"
	wgdevice "golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/yuky2020/opensase/internal/siteexit"
	"github.com/yuky2020/opensase/internal/tuninject"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/packet"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/policy"
	"github.com/yuky2020/opensase/pkg/pqsession"
)

// Inter-Edge backbone (ADR-0050): a second userspace WireGuard device (osbb0) linking
// backbone Edges with post-quantum PSKs exchanged over mutual TLS on the backbone TCP port.
const (
	backboneExchangeInterval = 30 * time.Second
	backboneKeepalive        = 25
	backboneHandshakeWindow  = 3 * time.Minute
	backboneMaxBody          = 4096
	backboneDialTimeout      = 10 * time.Second
)

type backbonePeer struct {
	edgeID   string
	endpoint string
	wgPub    [32]byte
	tenantID string
}

type backboneLink struct {
	sessionID   string
	epoch       uint64
	established time.Time
	up          bool
	wgPub       [32]byte
	rawEndpoint string
	allowedIPs  []netip.Prefix
}

type deviceSnapshot struct {
	id       string
	tenantID string
	ip4      netip.Addr
	ip6      netip.Addr
	hasAddr  bool
	hasPeer  bool
	routes   []netip.Prefix
}

// backbone holds the inter-Edge backbone state owned by an Edge (nil when disabled).
type backbone struct {
	e      *Edge
	selfID string
	port   int

	mu        sync.Mutex
	wg        wgConfigurer
	peers     map[string]*backbonePeer
	locations map[string]string // deviceID -> EdgeID
	links     map[string]*backboneLink
	wakeCh    chan struct{}
	now       func() time.Time
	resolve   func(ctx context.Context, endpoint string) (string, error)
}

func newBackbone(e *Edge, selfID string, port int) *backbone {
	return &backbone{
		e:         e,
		selfID:    selfID,
		port:      port,
		peers:     map[string]*backbonePeer{},
		locations: map[string]string{},
		links:     map[string]*backboneLink{},
		wakeCh:    make(chan struct{}, 1),
		now:       time.Now,
		resolve:   resolveUDPEndpoint,
	}
}

func parseBackboneListen(addr string) (int, error) {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, fmt.Errorf("edge: -backbone-listen %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return 0, fmt.Errorf("edge: -backbone-listen %q: invalid port", addr)
	}
	return port, nil
}

func edgeIDFromCert(cert tls.Certificate) (string, error) {
	leaf := cert.Leaf
	if leaf == nil {
		if len(cert.Certificate) == 0 {
			return "", errors.New("no edge certificate")
		}
		var err error
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return "", err
		}
	}
	if len(leaf.URIs) != 1 {
		return "", pki.ErrNoIdentity
	}
	id, err := pki.ParseURI(leaf.URIs[0].String())
	if err != nil {
		return "", err
	}
	if id.Kind != pki.PeerEdge || id.EdgeID == "" {
		return "", fmt.Errorf("certificate is %s, want edge", id.Kind)
	}
	return id.EdgeID, nil
}

func (b *backbone) setWG(wg wgConfigurer) {
	b.mu.Lock()
	b.wg = wg
	b.mu.Unlock()
}

func (b *backbone) trigger() {
	select {
	case b.wakeCh <- struct{}{}:
	default:
	}
}

func (b *backbone) getPeer(edgeID string) (backbonePeer, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.peers[edgeID]
	if !ok {
		return backbonePeer{}, false
	}
	return *p, true
}

func (b *backbone) resolveEndpoint(ctx context.Context, endpoint string) (string, error) {
	fn := b.resolve
	if fn == nil {
		fn = resolveUDPEndpoint
	}
	return fn(ctx, endpoint)
}

func resolveUDPEndpoint(ctx context.Context, endpoint string) (string, error) {
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return "", err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid endpoint port %q", portStr)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(port)), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return "", err
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("no addresses for %q", host)
	}
	chosen := ips[0].Unmap()
	for _, ip := range ips {
		if u := ip.Unmap(); u.Is4() {
			chosen = u
			break
		}
	}
	return net.JoinHostPort(chosen.String(), strconv.Itoa(port)), nil
}

// deviceSnapshots copies the registry fields needed to compute backbone allowed IPs and
// kernel routes without holding reg.mu while taking backbone.mu.
func (e *Edge) deviceSnapshots() []deviceSnapshot {
	e.reg.mu.Lock()
	defer e.reg.mu.Unlock()
	out := make([]deviceSnapshot, 0, len(e.reg.devices))
	for _, d := range e.reg.devices {
		ip4, ip6, hasAddr := d.tunnelAddrs()
		out = append(out, deviceSnapshot{
			id:       d.id,
			tenantID: d.tenantID,
			ip4:      ip4,
			ip6:      ip6,
			hasAddr:  hasAddr,
			hasPeer:  d.liveLocked(),
			routes:   append([]netip.Prefix(nil), d.routes...),
		})
	}
	return out
}

// update installs the backbone peer list and device locations from a peer feed sync,
// removes peers that left the feed, and updates allowed IPs of established peers only when
// their prefix set changed. Peers without a PSK are never configured in WireGuard.
func (b *backbone) update(feed []api.BackbonePeer, locations map[string]string) {
	devs := b.e.deviceSnapshots()
	newPeers := make(map[string]*backbonePeer, len(feed))
	for _, bp := range feed {
		if bp.EdgeID == "" || bp.EdgeID == b.selfID || !pki.ValidID(bp.EdgeID) {
			continue
		}
		if b.e.cfg.TenantID != "" && bp.TenantID != "" && bp.TenantID != b.e.cfg.TenantID {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(bp.WGPublicKey)
		if err != nil || len(raw) != 32 || isZero(raw) {
			b.e.log.Warn("ignoring backbone peer with invalid wireguard key", "peer", bp.EdgeID)
			continue
		}
		newPeers[bp.EdgeID] = &backbonePeer{
			edgeID:   bp.EdgeID,
			endpoint: bp.Endpoint,
			wgPub:    [32]byte(raw),
			tenantID: bp.TenantID,
		}
	}

	wake := false
	b.mu.Lock()
	for id, np := range newPeers {
		if id <= b.selfID {
			continue
		}
		old, existed := b.peers[id]
		if !existed || old.wgPub != np.wgPub || old.endpoint != np.endpoint {
			wake = true
		}
	}
	for id, link := range b.links {
		np, ok := newPeers[id]
		if !ok || np.wgPub != link.wgPub {
			if link.up && b.wg != nil {
				var buf bytes.Buffer
				writePeerRemove(&buf, link.wgPub)
				if err := b.wg.IpcSetOperation(&buf); err != nil {
					b.e.log.Error("remove backbone wireguard peer", "peer", id, "err", err)
				}
			}
			delete(b.links, id)
			if ok && id > b.selfID {
				wake = true
			}
		}
	}
	b.peers = newPeers
	if locations == nil {
		b.locations = map[string]string{}
	} else {
		b.locations = maps.Clone(locations)
	}
	b.reconcileAllowedIPsLocked(devs)
	b.mu.Unlock()

	if wake {
		b.trigger()
	}
}

// syncAllowedIPs recomputes allowed IPs for established backbone peers (e.g. after a local
// device session starts or ends).
func (b *backbone) syncAllowedIPs() {
	devs := b.e.deviceSnapshots()
	b.mu.Lock()
	b.reconcileAllowedIPsLocked(devs)
	b.mu.Unlock()
}

func (b *backbone) reconcileAllowedIPsLocked(devs []deviceSnapshot) {
	for id, link := range b.links {
		if !link.up {
			continue
		}
		peer := b.peers[id]
		if peer == nil || peer.wgPub != link.wgPub {
			continue
		}
		allowed := b.allowedIPsLocked(peer, devs)
		if slices.Equal(allowed, link.allowedIPs) {
			continue
		}
		if b.wg != nil {
			var buf bytes.Buffer
			writeBackbonePeerAllowedIPs(&buf, peer.wgPub, allowed)
			if err := b.wg.IpcSetOperation(bytes.NewReader(buf.Bytes())); err != nil {
				b.e.log.Error("update backbone allowed ips", "peer", id, "err", err)
				continue
			}
		}
		link.allowedIPs = allowed
	}
}

// allowedIPsLocked returns the sorted, deduplicated prefixes routed to peer: tunnel
// addresses (/32, and /128 when IPv6 is active) and routes of non-local devices located on
// peer. Caller holds b.mu.
func (b *backbone) allowedIPsLocked(peer *backbonePeer, devs []deviceSnapshot) []netip.Prefix {
	ipv6 := b.e.ipv6
	var out []netip.Prefix
	for _, d := range devs {
		if d.hasPeer {
			continue
		}
		if b.locations[d.id] != peer.edgeID {
			continue
		}
		if peer.tenantID != "" && d.tenantID != peer.tenantID {
			continue
		}
		if d.hasAddr {
			if d.ip4.IsValid() {
				out = append(out, netip.PrefixFrom(d.ip4, 32))
			}
			if ipv6 && d.ip6.IsValid() {
				out = append(out, netip.PrefixFrom(d.ip6, 128))
			}
		}
		for _, r := range d.routes {
			if !ipv6 && r.Addr().Is6() {
				continue
			}
			out = append(out, r.Masked())
		}
	}
	slices.SortFunc(out, func(a, c netip.Prefix) int {
		if x := a.Addr().Compare(c.Addr()); x != 0 {
			return x
		}
		return cmp.Compare(a.Bits(), c.Bits())
	})
	return slices.Compact(out)
}

// remoteDevices returns the set of device IDs currently located on a known backbone peer
// (excluding devices that are live locally).
func (b *backbone) remoteDevices(devs []deviceSnapshot) map[string]bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[string]bool)
	for _, d := range devs {
		if d.hasPeer {
			continue
		}
		edgeID, ok := b.locations[d.id]
		if !ok {
			continue
		}
		peer, ok := b.peers[edgeID]
		if !ok {
			continue
		}
		if peer.tenantID != "" && d.tenantID != peer.tenantID {
			continue
		}
		out[d.id] = true
	}
	return out
}

func (b *backbone) linkFreshLocked(peer *backbonePeer, link *backboneLink, now time.Time) bool {
	if peer == nil || link == nil || !link.up || link.sessionID == "" || link.wgPub != peer.wgPub {
		return false
	}
	return now.Sub(link.established) < 2*b.e.cfg.RotateAfter
}

// peerUpForDevice reports whether deviceID is located on a backbone peer whose link is up.
func (b *backbone) peerUpForDevice(deviceID, tenantID string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	edgeID, ok := b.locations[deviceID]
	if !ok {
		return false
	}
	peer, ok := b.peers[edgeID]
	if !ok {
		return false
	}
	if peer.tenantID != "" && tenantID != peer.tenantID {
		return false
	}
	return b.linkFreshLocked(peer, b.links[edgeID], b.now())
}

// backboneTLSConfig returns the server TLS config for POST /v1/backbone/psk: post-quantum
// TLS 1.3 with client certificates verified strictly against the provider root CA.
func (e *Edge) backboneTLSConfig() *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(e.cfg.Root)
	return pqsession.Harden(&tls.Config{
		Certificates: []tls.Certificate{e.cfg.Cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		// A resumed session would stand in for a new signature by the Edge key.
		SessionTicketsDisabled: true,
		ClientCAs:              pool,
		NextProtos:             []string{"http/1.1"},
	})
}

func (b *backbone) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/backbone/psk", b.handlePSK)
	return mux
}

func (b *backbone) handlePSK(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || pqsession.CheckPostQuantum(*r.TLS) != nil {
		writeErr(w, http.StatusUpgradeRequired, "post-quantum TLS required")
		return
	}
	id, err := pki.VerifyPeerChains(r.TLS.VerifiedChains, b.e.cfg.Root)
	if err != nil || id.Kind != pki.PeerEdge {
		writeErr(w, http.StatusForbidden, "edge certificate required")
		return
	}
	if id.EdgeID >= b.selfID {
		writeErr(w, http.StatusForbidden, "lower edge ID dials")
		return
	}
	peer, ok := b.getPeer(id.EdgeID)
	if !ok {
		writeErr(w, http.StatusForbidden, "unknown backbone peer")
		return
	}

	var req api.BackbonePSKRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, backboneMaxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !validSessionID(req.SessionID) {
		writeErr(w, http.StatusBadRequest, "sessionId must be 32 lowercase hex characters")
		return
	}

	psk, err := pqsession.DerivePSK(*r.TLS, peer.wgPub[:], b.e.wgPub[:], req.SessionID, req.Epoch)
	if err != nil {
		writeErr(w, http.StatusUpgradeRequired, "post-quantum PSK derivation failed")
		return
	}
	defer clear(psk[:])

	var resolvedEP string
	if peer.endpoint != "" {
		resolvedEP, err = b.resolveEndpoint(r.Context(), peer.endpoint)
		if err != nil {
			b.e.log.Warn("backbone peer endpoint resolution failed", "peer", id.EdgeID)
			resolvedEP = ""
		}
	}
	devs := b.e.deviceSnapshots()

	b.mu.Lock()
	cur := b.peers[id.EdgeID]
	if cur == nil || cur.wgPub != peer.wgPub {
		b.mu.Unlock()
		writeErr(w, http.StatusForbidden, "unknown backbone peer")
		return
	}
	allowed := b.allowedIPsLocked(cur, devs)
	err = b.configurePeerLocked(cur, &psk, resolvedEP, allowed, req.SessionID, req.Epoch)
	b.mu.Unlock()
	clear(psk[:])

	if err != nil {
		b.e.log.Warn("backbone peer configure failed", "peer", id.EdgeID)
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	b.e.log.InfoContext(r.Context(), "backbone psk installed", "peer", id.EdgeID, "epoch", req.Epoch)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func validSessionID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// loop exchanges and rotates backbone PSKs for every peer with EdgeID > selfID.
func (b *backbone) loop(ctx context.Context) {
	b.exchangeDue(ctx)
	t := time.NewTicker(backboneExchangeInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			b.exchangeDue(ctx)
		case <-b.wakeCh:
			b.exchangeDue(ctx)
		}
	}
}

type duePeer struct {
	peer  backbonePeer
	epoch uint64
}

func (b *backbone) exchangeDue(ctx context.Context) {
	now := b.now()
	var due []duePeer

	b.mu.Lock()
	for id, p := range b.peers {
		if id <= b.selfID || p.endpoint == "" {
			continue
		}
		link := b.links[id]
		needs := link == nil || !link.up || link.wgPub != p.wgPub || link.rawEndpoint != p.endpoint || now.Sub(link.established) >= b.e.cfg.RotateAfter
		if !needs {
			continue
		}
		var prevEpoch uint64
		if link != nil {
			prevEpoch = link.epoch
		}
		due = append(due, duePeer{peer: *p, epoch: prevEpoch + 1})
	}
	b.mu.Unlock()

	slices.SortFunc(due, func(a, c duePeer) int { return cmp.Compare(a.peer.edgeID, c.peer.edgeID) })
	for _, d := range due {
		if ctx.Err() != nil {
			return
		}
		if err := b.exchangePeer(ctx, d.peer, d.epoch); err != nil && ctx.Err() == nil {
			b.e.log.Warn("backbone psk exchange failed", "peer", d.peer.edgeID)
		}
	}
}

// exchangePeer dials peer over PQ mTLS, posts BackbonePSKRequest and configures the
// backbone WireGuard peer with the derived PSK.
func (b *backbone) exchangePeer(ctx context.Context, peer backbonePeer, epoch uint64) error {
	resolvedEP, err := b.resolveEndpoint(ctx, peer.endpoint)
	if err != nil {
		return err
	}
	var sid [16]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return err
	}
	sessionID := hex.EncodeToString(sid[:])

	pool := x509.NewCertPool()
	pool.AddCert(b.e.cfg.Root)
	tlsCfg := pqsession.Harden(&tls.Config{
		Certificates:     []tls.Certificate{b.e.cfg.Cert},
		RootCAs:          pool,
		NextProtos:       []string{"http/1.1"},
		VerifyConnection: pki.ExpectServer(pki.ServerEdge, peer.edgeID),
	})
	tr := &http.Transport{
		TLSClientConfig:   tlsCfg,
		DisableKeepAlives: true,
		DialContext:       (&net.Dialer{Timeout: backboneDialTimeout}).DialContext,
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: backboneDialTimeout}

	body, err := json.Marshal(api.BackbonePSKRequest{SessionID: sessionID, Epoch: epoch})
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, backboneDialTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, "https://"+peer.endpoint+"/v1/backbone/psk", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	if resp.TLS == nil {
		return errors.New("missing tls connection state")
	}

	psk, err := pqsession.DerivePSK(*resp.TLS, b.e.wgPub[:], peer.wgPub[:], sessionID, epoch)
	if err != nil {
		return err
	}
	defer clear(psk[:])

	devs := b.e.deviceSnapshots()
	b.mu.Lock()
	cur := b.peers[peer.edgeID]
	if cur == nil || cur.wgPub != peer.wgPub {
		b.mu.Unlock()
		return errors.New("peer changed during exchange")
	}
	allowed := b.allowedIPsLocked(cur, devs)
	err = b.configurePeerLocked(cur, &psk, resolvedEP, allowed, sessionID, epoch)
	b.mu.Unlock()
	clear(psk[:])
	if err != nil {
		return err
	}
	b.e.log.InfoContext(ctx, "backbone psk installed", "peer", peer.edgeID, "epoch", epoch)
	return nil
}

func (b *backbone) configurePeerLocked(peer *backbonePeer, psk *[32]byte, resolvedEP string, allowed []netip.Prefix, sessionID string, epoch uint64) error {
	if b.wg != nil {
		var buf bytes.Buffer
		buf.Grow(512 + len(allowed)*64) // no reallocation, so no stray copies of the PSK
		if prev := b.links[peer.edgeID]; prev != nil && prev.up && prev.wgPub != peer.wgPub {
			writePeerRemove(&buf, prev.wgPub)
		}
		writeBackbonePeerConfig(&buf, peer.wgPub, psk, resolvedEP, allowed)
		err := b.wg.IpcSetOperation(bytes.NewReader(buf.Bytes()))
		clear(buf.Bytes())
		if err != nil {
			return err
		}
	}
	b.links[peer.edgeID] = &backboneLink{
		sessionID:   sessionID,
		epoch:       epoch,
		established: b.now(),
		up:          true,
		wgPub:       peer.wgPub,
		rawEndpoint: peer.endpoint,
		allowedIPs:  allowed,
	}
	return nil
}

func writeBackbonePeerConfig(b *bytes.Buffer, pub [32]byte, psk *[32]byte, endpoint string, allowed []netip.Prefix) {
	b.WriteString("public_key=")
	writeHex(b, pub[:])
	b.WriteString("\npreshared_key=")
	writeHex(b, psk[:])
	if endpoint != "" {
		b.WriteString("\nendpoint=")
		b.WriteString(endpoint)
	}
	b.WriteString("\npersistent_keepalive_interval=")
	b.WriteString(strconv.Itoa(backboneKeepalive))
	writeBackboneAllowedIPs(b, allowed)
}

func writeBackbonePeerAllowedIPs(b *bytes.Buffer, pub [32]byte, allowed []netip.Prefix) {
	b.WriteString("public_key=")
	writeHex(b, pub[:])
	b.WriteString("\nupdate_only=true") // never create a peer here: it would have no PSK
	writeBackboneAllowedIPs(b, allowed)
}

func writeBackboneAllowedIPs(b *bytes.Buffer, allowed []netip.Prefix) {
	b.WriteString("\nreplace_allowed_ips=true\n")
	for _, p := range allowed {
		b.WriteString("allowed_ip=")
		b.WriteString(p.String())
		b.WriteString("\n")
	}
}

// parsePeerHandshakes extracts each WireGuard peer's last handshake time from UAPI get
// output. Private and pre-shared keys are ignored without retaining their values.
func parsePeerHandshakes(uapi []byte) map[[32]byte]time.Time {
	out := map[[32]byte]time.Time{}
	var cur [32]byte
	var hasKey bool
	for line := range bytes.Lines(uapi) {
		line = bytes.TrimRight(line, "\r\n")
		k, v, ok := bytes.Cut(line, []byte("="))
		if !ok {
			continue
		}
		switch string(k) {
		case "public_key":
			hasKey = false
			if len(v) == 64 {
				var pub [32]byte
				if n, err := hex.Decode(pub[:], v); err == nil && n == 32 {
					cur = pub
					hasKey = true
				}
			}
		case "last_handshake_time_sec":
			if !hasKey {
				continue
			}
			if sec, err := strconv.ParseInt(string(v), 10, 64); err == nil && sec > 0 {
				out[cur] = time.Unix(sec, 0)
			}
		}
	}
	return out
}

func (b *backbone) peersCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.peers)
}

func (b *backbone) peersUp() int {
	type snap struct {
		pub         [32]byte
		established time.Time
	}
	b.mu.Lock()
	wg := b.wg
	now := b.now()
	snaps := make([]snap, 0, len(b.peers))
	for id, p := range b.peers {
		link := b.links[id]
		if link != nil && link.up && link.sessionID != "" && link.wgPub == p.wgPub {
			snaps = append(snaps, snap{pub: p.wgPub, established: link.established})
		}
	}
	b.mu.Unlock()

	if len(snaps) == 0 {
		return 0
	}
	var (
		hasUAPI    bool
		handshakes map[[32]byte]time.Time
	)
	if wg != nil {
		var buf bytes.Buffer
		err := wg.IpcGetOperation(&buf)
		if buf.Len() > 0 && err == nil {
			hasUAPI = true
			handshakes = parsePeerHandshakes(buf.Bytes())
		}
		clear(buf.Bytes())
		if err != nil {
			b.e.log.Warn("backbone wireguard handshake query failed", "err", err)
			return 0
		}
	}

	n := 0
	for _, s := range snaps {
		if hasUAPI {
			if ts, ok := handshakes[s.pub]; ok && now.Sub(ts) < backboneHandshakeWindow {
				n++
			}
			continue
		}
		if now.Sub(s.established) < 2*b.e.cfg.RotateAfter {
			n++
		}
	}
	return n
}

func (e *Edge) backbonePeersCount() int {
	if e.bb == nil {
		return 0
	}
	return e.bb.peersCount()
}

func (e *Edge) backbonePeersUp() int {
	if e.bb == nil {
		return 0
	}
	return e.bb.peersUp()
}

// startBackbone creates the backbone TUN and WireGuard device, brings the interface up,
// installs backbone kernel routes, and starts the PQ PSK TLS server.
func (e *Edge) startBackbone(ctx context.Context, wglog *wgdevice.Logger, errc chan<- error) (*wgdevice.Device, *http.Server, error) {
	bbTUN, err := tun.CreateTUN(e.cfg.BackboneTUN, e.cfg.MTU)
	if err != nil {
		return nil, nil, fmt.Errorf("edge: create backbone TUN %s: %w", e.cfg.BackboneTUN, err)
	}
	bbf := newBBFilter(bbTUN, e)
	inject := tuninject.New(bbf, nil)
	e.sites.setBackbone(inject.Send)
	bbWG := wgdevice.NewDevice(inject, wgconn.NewDefaultBind(), wglog)

	var b bytes.Buffer
	b.Grow(256)
	b.WriteString("private_key=")
	writeHex(&b, e.cfg.WGPrivateKey)
	b.WriteString("\nlisten_port=" + strconv.Itoa(e.bb.port) + "\n")
	err = bbWG.IpcSetOperation(bytes.NewReader(b.Bytes()))
	clear(b.Bytes())
	if err != nil {
		bbWG.Close()
		return nil, nil, fmt.Errorf("edge: configure backbone wireguard: %w", err)
	}
	if err := bbWG.Up(); err != nil {
		bbWG.Close()
		return nil, nil, fmt.Errorf("edge: backbone wireguard up: %w", err)
	}

	bbName, _ := bbTUN.Name()
	if bbName == "" {
		bbName = e.cfg.BackboneTUN
	}
	out, err := exec.CommandContext(ctx, "ip", "link", "set", "dev", bbName, "up", "mtu", strconv.Itoa(e.cfg.MTU)).CombinedOutput() //nolint:gosec // G204: fixed binary; args from Edge config
	if err != nil {
		bbWG.Close()
		return nil, nil, fmt.Errorf("edge: backbone link %s: %w: %s", bbName, err, bytes.TrimSpace(out))
	}

	e.bb.setWG(bbWG)
	if e.kroutes != nil {
		e.kroutes.setBackboneTUN(bbName)
		e.syncKernelRoutes(ctx)
	}

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", e.cfg.BackboneListen)
	if err != nil {
		bbWG.Close()
		return nil, nil, fmt.Errorf("edge: backbone listener %s: %w", e.cfg.BackboneListen, err)
	}
	tlsLn := tls.NewListener(ln, e.backboneTLSConfig())
	srv := &http.Server{
		Handler:           e.bb.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          slog.NewLogLogger(e.log.Handler(), slog.LevelDebug),
	}
	go func() {
		if err := srv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- err
		}
	}()
	e.log.Info("backbone ready", "edge", e.bb.selfID, "listen", e.cfg.BackboneListen, "tun", bbName, "mtu", e.cfg.MTU)
	return bbWG, srv, nil
}

// bbFilter wraps the backbone TUN device and enforces policy on inter-Edge traffic
// (ADR-0050).
//
// Write carries packets decrypted from a backbone WireGuard peer toward the kernel ("in");
// Read carries packets routed by the kernel toward a backbone peer ("out").
type bbFilter struct {
	tun.Device
	e  *Edge
	ct *conntrack
}

func newBBFilter(inner tun.Device, e *Edge) *bbFilter {
	return &bbFilter{Device: inner, e: e, ct: e.ct}
}

func (f *bbFilter) count(dir, action string) {
	if f.e != nil && f.e.obs != nil && f.e.obs.bbPackets != nil {
		f.e.obs.bbPackets.Inc(dir, action)
	}
}

// Read implements tun.Device (kernel -> backbone peer).
func (f *bbFilter) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		n, err := f.Device.Read(bufs, sizes, offset)
		n = min(n, len(bufs), len(sizes)) // the tun.Device contract; keeps the indexes in range
		out := 0
		for i := range n {
			pkt := bufs[i][offset : offset+sizes[i]] //nolint:gosec // G602: i < n <= len(bufs), len(sizes)
			if f.outbound(pkt) {
				f.count("out", "pass")
				if out != i {
					sizes[out] = copy(bufs[out][offset:], pkt)
				}
				out++
			} else {
				f.count("out", "drop")
			}
		}
		if out > 0 || err != nil {
			return out, err
		}
	}
}

// Write implements tun.Device (backbone peer -> kernel).
func (f *bbFilter) Write(bufs [][]byte, offset int) (int, error) {
	out := make([][]byte, 0, len(bufs))
	for _, b := range bufs {
		if f.inbound(b[offset:]) {
			f.count("in", "pass")
			out = append(out, b)
		} else {
			f.count("in", "drop")
		}
	}
	if len(out) > 0 {
		if _, err := f.Device.Write(out, offset); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}

// outbound decides a packet routed by the kernel into the backbone TUN toward a peer.
func (f *bbFilter) outbound(pkt []byte) bool {
	var p packet.Packet
	if packet.Parse(pkt, &p) != nil || p.FragmentOffset > 0 {
		return false
	}
	key := p.FlowKey()
	if cn := f.ct.get(key); cn != nil && cn.mesh && !cn.blocked.Load() {
		return true
	}
	if cn := f.ct.get(key.Reverse()); cn != nil && cn.mesh && !cn.blocked.Load() {
		return true
	}
	return false
}

// inbound decides a packet arriving from a backbone peer toward a local device or site.
func (f *bbFilter) inbound(pkt []byte) bool {
	var p packet.Packet
	if packet.Parse(pkt, &p) != nil || p.FragmentOffset > 0 {
		return false
	}
	if protoName(p.Protocol) == "" {
		return false
	}
	srcAddr := p.Src.Unmap()
	dstAddr := p.Dst.Unmap()
	src := f.e.reg.byTunnelIP(srcAddr)
	dst := f.e.reg.byTunnelIP(dstAddr)
	if src == nil || dst == nil || src.id == dst.id || src.tenantID != dst.tenantID {
		return false
	}
	f.e.reg.mu.Lock()
	dstLocal := dst.liveLocked()
	srcLocal := src.liveLocked()
	f.e.reg.mu.Unlock()
	if !dstLocal || srcLocal {
		return false
	}
	if siteexit.Is(&p) {
		f.e.sites.fromBackbone(src, dst, pkt) // ADR-0060; never handed to the kernel
		return false
	}

	key := p.FlowKey()
	now := time.Now()
	if cn := f.ct.get(key.Reverse()); cn != nil && cn.mesh {
		if !f.e.recheckMesh(cn, dst, src, now) { // a reply from the target
			return false
		}
		cn.touch(now, len(pkt), false, &p)
		return true
	}
	if cn := f.ct.get(key); cn != nil && cn.mesh && cn.deviceID == src.id {
		if !f.e.recheckMesh(cn, src, dst, now) {
			return false
		}
		cn.touch(now, len(pkt), true, &p)
		return true
	}

	proto, ok := isFirstMeshPacket(&p)
	if !ok {
		return false
	}
	site := false
	if !TunnelPrefix4.Contains(dstAddr) && !TunnelPrefix6.Contains(dstAddr) {
		if !inRoute(f.e.reg, dst, dstAddr) {
			return false
		}
		site = true
	}
	flow, dec := evalMeshPolicy(src, dst, &p, proto, dstAddr, site)
	cn := &conn{deviceID: src.id, proto: p.Protocol, flow: flow, decision: dec, start: now, mesh: true}
	cn.pol.Store(dst.compiled.Load())
	if dec.Action != policy.ActionAllow {
		cn.blocked.Store(true)
		if f.ct.add(key, cn, now, len(pkt), &p) {
			f.e.flows.add(cn.record(now))
		}
		return false
	}
	return f.ct.add(key, cn, now, len(pkt), &p)
}
