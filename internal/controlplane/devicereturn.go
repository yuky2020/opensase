package controlplane

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
	"github.com/yuky2020/opensase/pkg/pqsession"
	"github.com/yuky2020/opensase/pkg/store"
)

// Return with an expired certificate (ADR-0074). A device, Connector or isolation node that was
// off for more than a day opens a connection whose first ALPN protocol is api.ReturnALPN. Only
// there the Control Plane reads a certificate that has expired: TLS still proves that the client
// has its key, and requireReturning makes every other check of a normal connection. Such a
// connection has no verified chain, so every other route that needs a certificate refuses it.

const (
	// isolationReturnWindow applies to isolation nodes, which belong to no tenant.
	isolationReturnWindow = 30 // days
	readmitValidity       = 24 * time.Hour
	returnCodeTTL         = 5 * time.Minute
	returnCodeMaxLen      = 128
	returnRateLimit       = 30 // refused returns per identity in returnRateWindow
	returnRateWindow      = time.Hour
	returnAlertEvery      = 24 * time.Hour
)

// returning reports whether a client asks to return with an expired certificate.
func returning(hello *tls.ClientHelloInfo) bool {
	return len(hello.SupportedProtos) > 0 && hello.SupportedProtos[0] == api.ReturnALPN
}

// returnTLSConfig accepts any client certificate, whose key the handshake then proves. Session
// tickets are off, so nothing carries over to or from a normal connection.
func returnTLSConfig(cert tls.Certificate) *tls.Config {
	return pqsession.Harden(&tls.Config{
		Certificates:           []tls.Certificate{cert},
		ClientAuth:             tls.RequireAnyClientCert, // verified by requireReturning
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
	})
}

// returningPeer is the authenticated peer of a return route.
type returningPeer struct {
	id     pki.Identity
	leaf   *x509.Certificate
	kind   string       // store.ReturnDevice, ...
	ident  string       // its ID
	tenant string       // "" for an isolation node
	device store.Device // set for a device
}

func (p returningPeer) serial() string { return p.leaf.SerialNumber.String() }

func returningFrom(ctx context.Context) returningPeer {
	p, _ := ctx.Value(keyReturning).(returningPeer)
	return p
}

func refuseReturn(w http.ResponseWriter, code int, reason, msg string) {
	writeJSON(w, code, api.ReturnRefused{Error: msg, Reason: reason})
}

// requireReturning lets a known identity through that is not revoked and presents the last
// certificate issued to it, or the one before if the last was never used (a lost response).
//
// Certificates that are not ours count towards the per-address limit of failed enrolments. Ours
// do not, so a whole office can return at once; they have a limit of their own per identity.
func (s *Server) requireReturning(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, leaf, err := s.identifyReturning(r)
		if err != nil {
			ip := limitKey(r.RemoteAddr)
			if s.enrollLimit.take(ip, 1) == 0 {
				w.Header().Set("Retry-After", "60")
				refuseReturn(w, http.StatusTooManyRequests, "", "too many failed attempts; retry later")
				return
			}
			s.log.InfoContext(r.Context(), "return refused: certificate not accepted", "remote", ip, "err", err)
			refuseReturn(w, http.StatusUnauthorized, "", "valid client certificate required")
			return
		}
		p := returningPeer{id: id, leaf: leaf, tenant: id.TenantID}
		var known, revoked bool
		var cur, prev string
		switch id.Kind {
		case pki.PeerDevice:
			p.kind, p.ident = store.ReturnDevice, id.DeviceID
			p.device, err = s.cfg.Store.GetDevice(r.Context(), id.DeviceID)
			d := p.device
			known, revoked, cur, prev = d.TenantID == id.TenantID, d.Revoked, d.CertSerial, d.PrevCertSerial
		case pki.PeerConnector:
			p.kind, p.ident = store.ReturnConnector, id.ConnectorID
			var c store.Connector
			c, err = s.cfg.Store.GetConnector(r.Context(), id.ConnectorID)
			known, revoked, cur, prev = c.TenantID == id.TenantID, c.Revoked, c.CertSerial, c.PrevCertSerial
		case pki.PeerIsolationNode:
			p.kind, p.ident = store.ReturnIsolationNode, id.NodeID
			var n store.IsolationNode
			n, err = s.cfg.Store.GetIsolationNode(r.Context(), id.NodeID)
			known, revoked, cur, prev = true, n.Revoked, n.CertSerial, n.PrevCertSerial
		default:
			refuseReturn(w, http.StatusForbidden, api.ReturnRevoked, "certificate role not allowed on this route")
			return
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.internalErr(w, r, "returning peer", err)
			return
		}
		release, ok := s.returnLimit.reserve(p.kind + ":" + p.ident)
		if !ok {
			w.Header().Set("Retry-After", "3600")
			refuseReturn(w, http.StatusTooManyRequests, "", "too many refused attempts; retry later")
			return
		}
		if err != nil || !known || revoked {
			refuseReturn(w, http.StatusForbidden, api.ReturnRevoked, "revoked or unknown")
			return
		}
		serial := p.serial()
		if serial != cur && (prev == "" || serial != prev) {
			s.supersededReturn(r, p)
			refuseReturn(w, http.StatusForbidden, api.ReturnSuperseded, "a newer certificate was issued and used; enroll again")
			return
		}
		if p.device.UserID != "" {
			active, err := s.cfg.Store.UserActive(r.Context(), p.tenant, p.device.UserID)
			if err != nil {
				s.internalErr(w, r, "device owner", err)
				return
			}
			if !active {
				refuseReturn(w, http.StatusForbidden, api.ReturnRevoked, "the user of this device is not active")
				return
			}
		}
		sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
		next.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), keyReturning, p)))
		if sw.code < 400 || sw.code >= 500 {
			release()
		}
	})
}

// identifyReturning returns who the certificate of a return connection was issued to.
func (s *Server) identifyReturning(r *http.Request) (pki.Identity, *x509.Certificate, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return pki.Identity{}, nil, errors.New("client certificate required")
	}
	if len(r.TLS.VerifiedChains) != 0 {
		return pki.Identity{}, nil, errors.New("not a return connection")
	}
	id, err := pki.VerifyReturningPeer(r.TLS.PeerCertificates, s.cfg.Authority.Root.Cert, s.pool.Load(), s.now())
	return id, r.TLS.PeerCertificates[0], err
}

// supersededReturn records that somebody has the key of a certificate that was replaced: the
// device was restored from an old backup, or its key was copied.
func (s *Server) supersededReturn(r *http.Request, p returningPeer) {
	s.log.WarnContext(r.Context(), "return refused: superseded certificate", "tenant", p.tenant, "kind", p.kind, "id", p.ident, "remote", limitKey(r.RemoteAddr))
	if s.supersededLimit.first(p.kind + ":" + p.ident) {
		s.auditReturn(r, p, "return.superseded", "", http.StatusForbidden)
	}
}

func (s *Server) auditReturn(r *http.Request, p returningPeer, method, detail string, status int) {
	path := p.kind + "=" + p.ident
	if detail != "" {
		path += " " + detail
	}
	if err := s.cfg.Store.AddAudit(context.WithoutCancel(r.Context()), store.AuditEntry{
		At: s.now(), Actor: p.kind + ":" + p.ident, TenantID: p.tenant, Method: method, Path: path, Status: status,
	}); err != nil {
		s.log.ErrorContext(r.Context(), "audit write failed", "err", err, "method", method)
	}
}

func (s *Server) handleReturnChallenge(w http.ResponseWriter, r *http.Request) {
	p := returningFrom(r.Context())
	if p.kind != store.ReturnDevice {
		wrongReturnRoute(w)
		return
	}
	s.issueChallenge(w, r, renewSubject(p.ident), maxRenewChallenges)
}

func wrongReturnRoute(w http.ResponseWriter) {
	refuseReturn(w, http.StatusForbidden, "", "certificate role not allowed on this route")
}

func (s *Server) handleDeviceReturn(w http.ResponseWriter, r *http.Request) {
	p := returningFrom(r.Context())
	var req api.DeviceReturnRequest
	if p.kind != store.ReturnDevice {
		wrongReturnRoute(w)
		return
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if len(req.Code) > returnCodeMaxLen {
		refuseReturn(w, http.StatusBadRequest, "", "invalid code")
		return
	}
	s.finishReturn(w, r, p, req)
}

func (s *Server) handleConnectorReturn(w http.ResponseWriter, r *http.Request) {
	s.returnWithoutUser(w, r, store.ReturnConnector)
}

func (s *Server) handleIsolationReturn(w http.ResponseWriter, r *http.Request) {
	s.returnWithoutUser(w, r, store.ReturnIsolationNode)
}

func (s *Server) returnWithoutUser(w http.ResponseWriter, r *http.Request, kind string) {
	p := returningFrom(r.Context())
	var req api.RenewRequest
	if p.kind != kind {
		wrongReturnRoute(w)
		return
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	s.finishReturn(w, r, p, api.DeviceReturnRequest{RenewRequest: req})
}

// inReturnWindow reports whether the certificate still works or expired so recently that
// nothing else is needed.
func (s *Server) inReturnWindow(ctx context.Context, p returningPeer) (bool, error) {
	days := isolationReturnWindow
	if p.kind != store.ReturnIsolationNode {
		var err error
		if days, err = s.cfg.Store.ReturnWindowDays(ctx, p.tenant); err != nil {
			return false, err
		}
	}
	return !s.now().After(p.leaf.NotAfter.AddDate(0, 0, days)), nil
}

// finishReturn issues a new certificate for a new key, like a renewal.
func (s *Server) finishReturn(w http.ResponseWriter, r *http.Request, p returningPeer, req api.DeviceReturnRequest) {
	ctx, now := r.Context(), s.now()
	inWindow, err := s.inReturnWindow(ctx, p)
	if err != nil {
		s.internalErr(w, r, "return window", err)
		return
	}
	if !inWindow && req.Code == "" {
		// Checked again by ReturnCert; here it saves signing a certificate for nothing.
		st, err := s.cfg.Store.ReturnState(ctx, p.kind, p.ident)
		if err != nil {
			s.internalErr(w, r, "return state", err)
			return
		}
		if !st.Allows(p.serial(), now) {
			s.returnNotAllowed(w, r, p)
			return
		}
	}
	csr, err := pki.ParseCSR([]byte(req.CSRPEM))
	if err != nil {
		refuseReturn(w, http.StatusBadRequest, "", "invalid CSR")
		return
	}
	if k, ok := csr.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || k.Equal(p.leaf.PublicKey) {
		refuseReturn(w, http.StatusBadRequest, "", "a return requires a newly generated key")
		return
	}
	chain, cert, caPEM, err := s.signReturn(ctx, p, []byte(req.CSRPEM))
	if errors.Is(err, errReturnCSR) {
		refuseReturn(w, http.StatusBadRequest, "", "CSR rejected: the key must be ECDSA P-256")
		return
	}
	if err != nil {
		s.internalErr(w, r, "return certificate", err)
		return
	}
	in := store.CertReturn{
		Kind: p.kind, TenantID: p.tenant, ID: p.ident,
		Presented: p.serial(), NewSerial: cert.SerialNumber.String(), Now: now, InWindow: inWindow,
	}
	if req.Code != "" {
		in.CodeHash = hexSum([]byte(req.Code))
	}
	if p.kind == store.ReturnDevice {
		old, err := s.cfg.Store.DeviceKey(ctx, p.ident)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.internalErr(w, r, "device key", err)
			return
		}
		if in.Key, err = s.checkAttestation(ctx, req.Attestation, csr.PublicKey, renewSubject(p.ident), old.InHardware()); err != nil {
			s.internalErr(w, r, "attestation", err)
			return
		}
	}
	how, err := s.cfg.Store.ReturnCert(ctx, in)
	switch {
	case errors.Is(err, store.ErrNotAllowed):
		s.returnNotAllowed(w, r, p)
		return
	case errors.Is(err, store.ErrHardwareKey):
		s.log.WarnContext(ctx, "return refused: the device's key is in hardware and the new one is not verified",
			"tenant", p.tenant, "device", p.ident, "result", keyInfo(in.Key).KeyResult, "attestationOn", s.attest != nil)
		refuseReturn(w, http.StatusUnprocessableEntity, api.ReturnHardwareKey, "this device needs a new key in its security hardware, with a valid attestation")
		return
	case errors.Is(err, store.ErrRevoked), errors.Is(err, store.ErrNotFound):
		refuseReturn(w, http.StatusForbidden, api.ReturnRevoked, "revoked or unknown")
		return
	case errors.Is(err, store.ErrConflict):
		refuseReturn(w, http.StatusConflict, "", "a certificate was issued at the same time; use the newest one")
		return
	case err != nil:
		s.internalErr(w, r, "return", err)
		return
	}
	expired := max(0, now.Sub(p.leaf.NotAfter)).Truncate(time.Minute)
	s.log.InfoContext(ctx, "returned with an expired certificate", "tenant", p.tenant, "kind", p.kind, "id", p.ident,
		"by", how, "expiredFor", expired.String(), "notAfter", cert.NotAfter)
	s.auditReturn(r, p, "return", fmt.Sprintf("by=%s expiredDays=%d", how, int(expired.Hours()/24)), http.StatusOK)
	s.afterReturn(ctx, p, how)
	writeJSON(w, http.StatusOK, api.RenewResponse{CertificatePEM: string(chain), CAPEM: caPEM})
}

// afterReturn brings what depends on the return up to date. The return itself is done, so a
// failure here is only logged.
func (s *Server) afterReturn(ctx context.Context, p returningPeer, how string) {
	switch {
	case p.kind == store.ReturnIsolationNode:
		s.wake(ctx, notifyEdges)
	case p.kind == store.ReturnDevice && how == store.ReturnBySignIn:
		dev, err := s.cfg.Store.GetDevice(ctx, p.ident)
		if err == nil {
			_, err = s.compileDevices(ctx, p.tenant, []store.Device{dev}) // the sign-in time changed
		}
		if err != nil {
			s.log.WarnContext(ctx, "snapshot after a return failed", "device", p.ident, "err", err)
		}
	}
}

var errReturnCSR = errors.New("CSR rejected")

// signReturn issues the certificate of p's kind. It returns the chain, the certificate and the
// CA bundle in PEM, as for a renewal.
func (s *Server) signReturn(ctx context.Context, p returningPeer, csrPEM []byte) ([]byte, *x509.Certificate, string, error) {
	if p.kind == store.ReturnIsolationNode {
		chain, cert, err := s.cfg.Authority.Root.SignIsolationNodeCSR(csrPEM, p.ident, isolationNodeValidity())
		if err != nil {
			return nil, nil, "", errors.Join(errReturnCSR, err)
		}
		return chain, cert, string(s.cfg.Authority.Root.CertPEM()), nil
	}
	ca, err := s.cfg.Authority.TenantCA(ctx, p.tenant)
	if err != nil {
		return nil, nil, "", err
	}
	sign := ca.SignDeviceCSR
	if p.kind == store.ReturnConnector {
		sign = ca.SignConnectorCSR
	}
	chain, cert, err := sign(csrPEM, p.tenant, p.ident, pki.DeviceValidity)
	if err != nil {
		return nil, nil, "", errors.Join(errReturnCSR, err)
	}
	return chain, cert, s.caBundle(ca), nil
}

// returnNotAllowed tells the client what it needs, and administrators that it asked.
func (s *Server) returnNotAllowed(w http.ResponseWriter, r *http.Request, p returningPeer) {
	reason, msg := api.ReturnNeedsReadmission, "the certificate expired too long ago; an administrator has to readmit it"
	if p.kind == store.ReturnDevice {
		why, err := s.signInUnavailable(r.Context(), p.device)
		if err != nil {
			s.internalErr(w, r, "device sign-in", err)
			return
		}
		if why == "" {
			reason, msg = api.ReturnNeedsSignIn, "the certificate expired too long ago; the user has to sign in"
		}
	}
	if err := s.cfg.Store.NoteReturnAsked(r.Context(), p.kind, p.tenant, p.ident, s.now()); err != nil {
		s.internalErr(w, r, "return state", err)
		return
	}
	refuseReturn(w, http.StatusForbidden, reason, msg)
}

// handleReturnSignIn starts the sign-in that lets a device return after the window.
func (s *Server) handleReturnSignIn(w http.ResponseWriter, r *http.Request) {
	p := returningFrom(r.Context())
	var req api.ReauthRequest
	if p.kind != store.ReturnDevice {
		wrongReturnRoute(w)
		return
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if !validReauthReturnTo(req.ReturnTo) {
		refuseReturn(w, http.StatusBadRequest, "", "invalid returnTo: must be opensase://reauth or a loopback http URL")
		return
	}
	why, err := s.signInUnavailable(r.Context(), p.device)
	if err != nil {
		s.internalErr(w, r, "device sign-in", err)
		return
	}
	if why != "" {
		refuseReturn(w, http.StatusConflict, api.ReturnNeedsReadmission, why)
		return
	}
	s.startReauth(w, r, p.device, req.ReturnTo, store.ReauthReturn)
}

// sendSignInCode sends the browser back to the client with a one-time code, for a return or a
// step-up. The sign-in alone changes nothing: the client that has the device's key presents the
// code.
func (s *Server) sendSignInCode(w http.ResponseWriter, r *http.Request, req store.ReauthRequest, dev store.Device, actor, auditPath string, authAt time.Time) {
	method := "return.sign-in"
	if req.Purpose == store.ReauthStepUpCode {
		method = "device.reauth.sign-in"
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		s.internalErr(w, r, "random", err)
		return
	}
	code := base64.RawURLEncoding.EncodeToString(raw)
	now := s.now()
	if err := s.cfg.Store.PutReauthCode(r.Context(), hexSum([]byte(code)), dev.ID, req.Purpose, authAt, now.Add(returnCodeTTL)); err != nil {
		s.internalErr(w, r, "store sign-in code", err)
		return
	}
	if err := s.cfg.Store.AddAudit(context.WithoutCancel(r.Context()), store.AuditEntry{
		At: now, Actor: actor, TenantID: dev.TenantID, Method: method, Path: auditPath, Status: http.StatusOK,
	}); err != nil {
		s.log.ErrorContext(r.Context(), "audit write failed", "err", err)
	}
	sep := "?"
	if strings.Contains(req.ReturnTo, "?") {
		sep = "&"
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, req.ReturnTo+sep+"result=ok&code="+url.QueryEscape(code), http.StatusSeeOther)
}

// --- administration ---

func (s *Server) returnInfo(st store.ReturnState) api.ReturnInfo {
	out := api.ReturnInfo{ReturnAskedAt: st.AskedAt}
	if st.ReadmitUntil.After(s.now()) {
		out.ReadmittedUntil = st.ReadmitUntil
	}
	return out
}

func (s *Server) handleReadmitDevice(w http.ResponseWriter, r *http.Request) {
	if t, ok := s.tenantParam(w, r); ok {
		s.readmit(w, r, store.ReturnDevice, t, chi.URLParam(r, "d"))
	}
}

func (s *Server) handleReadmitConnector(w http.ResponseWriter, r *http.Request) {
	if t, ok := s.tenantParam(w, r); ok {
		s.readmit(w, r, store.ReturnConnector, t, chi.URLParam(r, "c"))
	}
}

func (s *Server) handleReadmitIsolationNode(w http.ResponseWriter, r *http.Request) {
	s.readmit(w, r, store.ReturnIsolationNode, "", chi.URLParam(r, "n"))
}

func (s *Server) readmit(w http.ResponseWriter, r *http.Request, kind, tenant, id string) {
	until := s.now().Add(readmitValidity).UTC().Truncate(time.Second)
	switch err := s.cfg.Store.Readmit(r.Context(), kind, tenant, id, until); {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not found or never enrolled")
	case errors.Is(err, store.ErrRevoked):
		writeErr(w, http.StatusConflict, "it is revoked: enroll it again")
	case err != nil:
		s.internalErr(w, r, "readmit", err)
	default:
		s.log.InfoContext(r.Context(), "readmitted", "tenant", tenant, "kind", kind, "id", id, "until", until)
		writeJSON(w, http.StatusOK, api.Readmission{Until: until})
	}
}

func (s *Server) handleGetDeviceReturn(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	days, err := s.cfg.Store.ReturnWindowDays(r.Context(), t)
	if err != nil {
		s.internalErr(w, r, "return window", err)
		return
	}
	writeJSON(w, http.StatusOK, api.DeviceReturnSettings{WindowDays: days})
}

func (s *Server) handlePutDeviceReturn(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	// A pointer, so that a body without the field is not taken for 0.
	var req struct {
		WindowDays *int `json:"windowDays"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.WindowDays == nil || *req.WindowDays < 0 || *req.WindowDays > api.MaxReturnWindowDays {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("windowDays must be 0 to %d", api.MaxReturnWindowDays))
		return
	}
	if err := s.cfg.Store.SetReturnWindowDays(r.Context(), t, *req.WindowDays); err != nil {
		s.internalErr(w, r, "return window", err)
		return
	}
	writeJSON(w, http.StatusOK, api.DeviceReturnSettings{WindowDays: *req.WindowDays})
}
