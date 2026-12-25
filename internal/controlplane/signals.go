package controlplane

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yuky2020/opensase/internal/ssf"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/oidc"
	"github.com/yuky2020/opensase/pkg/store"
)

// Security events of the tenants' identity providers (ADR-0066). The leader polls each tenant's
// stream, checks the event tokens and records them. Recording is all they do for now.
const (
	signalInterval  = 30 * time.Second
	signalRunLimit  = 25 * time.Second // one tenant's turn
	signalMaxPolls  = 10               // per turn, when the provider has more events
	signalReconnect = time.Hour        // read the stream's configuration again
	// signalKeep must be longer than ssf.MaxAge plus the clock difference it allows: a stored
	// event is also the memory that its token was used.
	signalKeep = ssf.MaxAge + 24*time.Hour
	// signalMaxEvents bounds what one tenant's provider can store here. Polling stops at the
	// limit instead of forgetting events, and the provider keeps the rest.
	signalMaxEvents = 250_000

	signalMaxField    = 1024 // longest issuer, subject and setting
	signalMaxSecret   = 4096
	signalEventsLimit = 500
)

func oidcIdentity(c *oidc.Claims) store.UserIdentity {
	iss, _ := c.Raw["iss"].(string) // checked against the configured issuer
	return store.UserIdentity{Issuer: iss, Subject: c.Subject}
}

// saveIdentity keeps who the user is at the OpenID provider, so that its events can name them.
func (s *Server) saveIdentity(ctx context.Context, tenantID, userID string, id store.UserIdentity) error {
	if id.Issuer == "" || id.Subject == "" || len(id.Issuer) > signalMaxField || len(id.Subject) > signalMaxField {
		return nil
	}
	return s.cfg.Store.SetUserIdentity(ctx, tenantID, userID, id, s.now())
}

// signalPoller is the state of the polling on this replica.
type signalPoller struct {
	slots *exportShipper // back-off, and a limit on tenants polled at the same time
	mu    sync.Mutex
	conns map[string]*signalConn // by tenant
}

// signalConn is the connection of one tenant's stream. Only the goroutine that holds the
// tenant's slot uses it.
type signalConn struct {
	revision string
	rcv      *ssf.Receiver
	since    time.Time
	answer   ssf.Answer // about stored and refused tokens, for the next poll
}

func newSignalPoller() *signalPoller {
	return &signalPoller{slots: newExportShipper(), conns: map[string]*signalConn{}}
}

func (p *signalPoller) conn(tenant, revision string) *signalConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.conns[tenant]
	if c == nil || c.revision != revision {
		c = &signalConn{revision: revision}
		p.conns[tenant] = c
	}
	return c
}

func (p *signalPoller) forget(tenant string) {
	p.mu.Lock()
	delete(p.conns, tenant)
	p.mu.Unlock()
	p.slots.reset(tenant)
}

func (s *Server) signalsLoop(ctx context.Context) {
	t := time.NewTicker(signalInterval)
	defer t.Stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if s.cfg.Store.IsLeader() {
			s.pollSignals(ctx, &wg)
		}
	}
}

// pollSignals starts one goroutine per tenant that is due and does not wait for them.
func (s *Server) pollSignals(ctx context.Context, wg *sync.WaitGroup) {
	s.compileSignIns(ctx, "") // left over from a leader that stopped, or a failed compilation
	tenants, err := s.cfg.Store.SignalTenants(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.log.WarnContext(ctx, "list event streams failed", "err", err)
		}
		return
	}
	p := s.signals
	first := p.slots.next
	for i := range tenants {
		k := (first + i) % len(tenants)
		t := tenants[k]
		if !p.slots.ready(t, s.now()) || !p.slots.start(t, t) {
			continue
		}
		p.slots.next = k + 1
		wg.Go(func() {
			defer p.slots.done(t)
			s.pollTenantSignals(ctx, t)
		})
	}
}

// pollTenantSignals polls one tenant's stream and stores the outcome in its status.
func (s *Server) pollTenantSignals(ctx context.Context, tenant string) {
	cfg, err := s.cfg.Store.GetSignalStream(ctx, tenant)
	if errors.Is(err, store.ErrNotFound) {
		s.signals.forget(tenant)
		return
	}
	if err != nil {
		if ctx.Err() == nil {
			s.log.WarnContext(ctx, "read event stream failed", "tenant", tenant, "err", err)
			s.signals.slots.fail(tenant, s.now())
		}
		return
	}
	conn := s.signals.conn(tenant, cfg.Revision)
	run, cancel := context.WithTimeout(ctx, signalRunLimit)
	defer cancel()
	refused, reason, err := s.receiveSignals(run, cfg, conn)
	if ctx.Err() != nil {
		return
	}
	errText := ""
	if err != nil {
		conn.rcv = nil // a new token and configuration the next time
		errText = signalErrText(err)
		delay := s.signals.slots.fail(tenant, s.now())
		s.log.WarnContext(ctx, "polling the event stream failed", "tenant", tenant, "err", errText, "retry", delay)
	} else {
		s.signals.slots.succeed(tenant)
	}
	if refused > 0 {
		s.log.WarnContext(ctx, "security event tokens refused", "tenant", tenant, "count", refused, "last", reason)
	}
	switch err := s.cfg.Store.SetSignalPoll(ctx, tenant, cfg.Revision, s.now(), errText, refused, reason); {
	case errors.Is(err, store.ErrNotFound): // deleted or saved again meanwhile
		s.signals.forget(tenant)
	case err != nil && ctx.Err() == nil:
		s.log.WarnContext(ctx, "store event stream status failed", "tenant", tenant, "err", err)
	}
}

// errSignalsFull stops the polling of a tenant with signalMaxEvents stored events.
var errSignalsFull = errors.New("too many stored events; polling continues when old ones expire")

// receiveSignals polls until the provider has no more events. A token is acknowledged in the
// poll after the one that brought it, once its event is stored: if this process stops between
// the two, the token comes again and AddSignalEvent knows it.
func (s *Server) receiveSignals(ctx context.Context, cfg store.SignalStream, conn *signalConn) (refused int, reason string, err error) {
	n, err := s.cfg.Store.CountSignalEvents(ctx, cfg.TenantID)
	if err != nil {
		return 0, "", err
	}
	if n >= signalMaxEvents {
		return 0, "", errSignalsFull
	}
	if conn.rcv == nil || s.now().Sub(conn.since) > signalReconnect {
		conn.rcv, err = ssf.Connect(ctx, ssf.Config{
			Issuer: cfg.Issuer, StreamID: cfg.StreamID, TokenURL: cfg.TokenURL,
			ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, HTTP: s.oidcClient, Now: s.now,
		})
		if err != nil {
			return 0, "", err
		}
		conn.since = s.now()
	}
	for range signalMaxPolls {
		b, err := conn.rcv.Poll(ctx, conn.answer)
		if err != nil {
			return refused, reason, err
		}
		conn.answer = ssf.Answer{Refuse: b.Refused}
		for _, ref := range b.Refused {
			refused++
			reason = ref.Error()
		}
		for _, ev := range b.Events {
			if err := s.recordSignal(ctx, cfg, ev); err != nil {
				return refused, reason, err
			}
			conn.answer.Ack = append(conn.answer.Ack, ev.ID)
		}
		if !b.More {
			break
		}
	}
	return refused, reason, nil
}

func (s *Server) recordSignal(ctx context.Context, cfg store.SignalStream, ev ssf.Event) error {
	rec := store.SignalEvent{
		TenantID: cfg.TenantID, Issuer: cfg.Issuer, JTI: ev.ID, Type: ev.Type, Detail: ev.Detail,
		EventAt: ev.At, ReceivedAt: s.now(),
	}
	switch ev.Type {
	case "":
		rec.Type, rec.Result = "other", store.SignalIgnored
	case "verification", "stream-updated": // about the stream, not a user
		rec.Result = store.SignalIgnored
	}
	out, err := s.cfg.Store.AddSignalEvent(ctx, cfg.Revision, rec, store.SignalSubject{
		Identity: store.UserIdentity{Issuer: ev.Subject.Issuer, Subject: ev.Subject.Subject}, Email: ev.Subject.Email,
	})
	if err != nil {
		return fmt.Errorf("store security event: %w", err)
	}
	if out.Added {
		s.log.InfoContext(ctx, "security event received", "tenant", cfg.TenantID, "type", rec.Type, "detail", rec.Detail, "result", out.Result)
	}
	if out.Paused {
		s.log.WarnContext(ctx, "events asked too many users for a new sign-in: reactions are paused until an admin saves the event stream again", "tenant", cfg.TenantID)
	}
	if out.Result == store.SignalSignIn {
		s.compileSignIns(ctx, cfg.TenantID)
	}
	return nil
}

// compileSignIns gives the devices whose required sign-in started or ended their new snapshot.
// tenantID "" means every tenant. After an error the devices stay pending for the next poll.
func (s *Server) compileSignIns(ctx context.Context, tenantID string) {
	devs, err := s.cfg.Store.PendingSignIns(ctx, tenantID)
	if err != nil {
		if ctx.Err() == nil {
			s.log.WarnContext(ctx, "list devices with a changed sign-in requirement failed", "err", err)
		}
		return
	}
	for len(devs) > 0 {
		t := devs[0].TenantID
		n := slices.IndexFunc(devs, func(d store.Device) bool { return d.TenantID != t })
		if n < 0 {
			n = len(devs)
		}
		_, err := s.compileDevices(ctx, t, devs[:n])
		for _, d := range devs[:n] {
			if err == nil {
				err = s.cfg.Store.SignInCompiled(ctx, d)
			}
		}
		if err != nil && ctx.Err() == nil {
			s.log.WarnContext(ctx, "compile snapshots after a changed sign-in requirement failed", "tenant", t, "err", err)
		}
		devs = devs[n:]
	}
}

// Event types that can require a new sign-in, as in api.SignalStream.SignInOn.
const (
	signInOnSession    = "session-revoked"
	signInOnCredential = "credential-change" //nolint:gosec // G101: an event type
)

// signalErrText is the text of a failed poll for the tenant's admins: no address, token or
// internal error.
func signalErrText(err error) string {
	var se *ssf.Error
	switch {
	case errors.Is(err, errSignalsFull):
		return err.Error()
	case errors.Is(err, errOIDCAddrDisallowed):
		return errOIDCAddrDisallowed.Error()
	case !errors.As(err, &se):
		return "internal error"
	case se.Err == nil:
		return se.Error()
	}
	msg := sanitizeExportError(se.Err)
	if msg == "delivery failed" {
		msg = "request failed"
	}
	return se.Op + ": " + msg
}

func toAPISignalStream(c store.SignalStream) api.SignalStream {
	var signInOn []string
	if c.ReactSession {
		signInOn = append(signInOn, signInOnSession)
	}
	if c.ReactCredential {
		signInOn = append(signInOn, signInOnCredential)
	}
	return api.SignalStream{
		SignInOn: signInOn,
		Issuer:   c.Issuer, StreamID: c.StreamID, TokenURL: c.TokenURL, ClientID: c.ClientID,
		HasSecret: c.ClientSecret != "", MatchEmail: c.MatchEmail,
		Status: &api.SignalStreamStatus{
			LastPollAt: c.Status.LastPollAt, LastSuccessAt: c.Status.LastSuccessAt, LastError: c.Status.LastError,
			Refused: c.Status.Refused, LastRefusedAt: c.Status.LastRefusedAt, LastRefused: c.Status.LastRefused,
			PausedAt: c.Status.PausedAt,
		},
	}
}

func toAPISignalEvent(e store.SignalEvent) api.SignalEvent {
	out := api.SignalEvent{ID: e.ID, Type: e.Type, Detail: e.Detail, Result: e.Result, EventAt: e.EventAt, ReceivedAt: e.ReceivedAt}
	for _, u := range e.Users {
		out.Users = append(out.Users, api.AdminUser{ID: u.ID, Email: u.Email, Name: u.Name})
	}
	return out
}

const noSignalsMsg = "no event stream is configured for this tenant"

func (s *Server) handleGetSignals(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	c, err := s.cfg.Store.GetSignalStream(r.Context(), t)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, noSignalsMsg)
		return
	}
	if err != nil {
		s.internalErr(w, r, "get event stream", err)
		return
	}
	w.Header().Set("ETag", revisionETag(c.Revision))
	writeJSON(w, http.StatusOK, toAPISignalStream(c))
}

// checkSignalURL applies the rules for identity provider addresses.
func (s *Server) checkSignalURL(field, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || !oidc.AllowedEndpoint(raw) || len(raw) > signalMaxField {
		return fmt.Errorf("%s must be an https address (or http on localhost)", field)
	}
	if u.User != nil || u.Fragment != "" {
		return fmt.Errorf("%s must not have a user name or a fragment", field)
	}
	return checkOIDCIssuer(u, s.cfg.OIDCAllowPrivate)
}

var errSignalSecret = errors.New("clientSecret is required for a new issuer or token address")

func (s *Server) handlePutSignals(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	var req api.SignalStream
	if !decodeJSON(w, r, &req) {
		return
	}
	next := store.SignalStream{
		Issuer: strings.TrimSpace(req.Issuer), StreamID: strings.TrimSpace(req.StreamID), TokenURL: strings.TrimSpace(req.TokenURL),
		ClientID: strings.TrimSpace(req.ClientID), ClientSecret: req.ClientSecret, MatchEmail: req.MatchEmail,
	}
	err := s.checkSignalURL("issuer", next.Issuer)
	if err == nil && next.TokenURL != "" {
		err = s.checkSignalURL("tokenUrl", next.TokenURL)
	}
	switch {
	case err != nil:
	case next.ClientID == "" || len(next.ClientID) > signalMaxField:
		err = errors.New("clientId is required and must be at most 1024 characters")
	case len(next.StreamID) > signalMaxField || len(next.ClientSecret) > signalMaxSecret:
		err = errors.New("streamId or clientSecret is too long")
	}
	for _, typ := range req.SignInOn {
		switch typ {
		case signInOnSession:
			next.ReactSession = true
		case signInOnCredential:
			next.ReactCredential = true
		default:
			err = errors.Join(err, fmt.Errorf("signInOn must contain only %q and %q", signInOnSession, signInOnCredential))
		}
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.SignInOn) > 0 {
		// Without a sign-in at the provider nobody could get their access back.
		switch ok, err := s.hasIdentityProvider(r.Context(), t); {
		case err != nil:
			s.internalErr(w, r, "get sign-in settings", err)
			return
		case !ok:
			writeErr(w, http.StatusConflict, "signInOn needs OpenID Connect or SAML sign-in for this tenant")
			return
		}
	}
	row, err := s.cfg.Store.UpdateSignalStream(r.Context(), t, func(cur *store.SignalStream) (store.SignalStream, error) {
		revision := ""
		if cur != nil {
			revision = cur.Revision
		}
		if err := checkSignInPreconditions(r, revision); err != nil {
			return store.SignalStream{}, err
		}
		if next.ClientSecret == "" {
			// The stored secret goes only where it went before: whoever can change the address
			// must not be able to have it sent to them.
			if cur == nil || cur.Issuer != next.Issuer || cur.TokenURL != next.TokenURL {
				return store.SignalStream{}, errSignalSecret
			}
			next.ClientSecret = cur.ClientSecret
		}
		next.UpdatedAt = s.now().UTC()
		return next, nil
	})
	switch {
	case err == nil:
		s.compileSignIns(r.Context(), t)
		w.Header().Set("ETag", revisionETag(row.Revision))
		writeJSON(w, http.StatusOK, toAPISignalStream(row))
	case writeSignInChanged(w, err):
	case errors.Is(err, errSignalSecret):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "tenant not found")
	default:
		s.internalErr(w, r, "store event stream", err)
	}
}

// hasIdentityProvider reports whether the tenant's users can sign in with OpenID Connect or SAML.
func (s *Server) hasIdentityProvider(ctx context.Context, tenantID string) (bool, error) {
	_, err := s.cfg.Store.GetTenantOIDC(ctx, tenantID)
	if errors.Is(err, store.ErrNotFound) {
		_, err = s.cfg.Store.GetTenantSAML(ctx, tenantID)
	}
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

func (s *Server) handleDeleteSignals(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	err := deleteSignIn(r,
		func(ctx context.Context) (string, error) {
			cur, err := s.cfg.Store.GetSignalStream(ctx, t)
			return cur.Revision, err
		},
		func(ctx context.Context, revision string) error {
			return s.cfg.Store.DeleteSignalStream(ctx, t, revision)
		},
		func(ctx context.Context) error { return s.cfg.Store.DeleteSignalStream(ctx, t, "") })
	switch {
	case writeSignInChanged(w, err):
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, noSignalsMsg)
	case err != nil:
		s.internalErr(w, r, "delete event stream", err)
	default:
		s.compileSignIns(r.Context(), t)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleListSignalEvents(w http.ResponseWriter, r *http.Request) {
	t, ok := s.tenantParam(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit, before := 100, int64(0)
	var err error
	if v := q.Get("limit"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil || limit < 1 || limit > signalEventsLimit {
			writeErr(w, http.StatusBadRequest, "limit must be 1 to 500")
			return
		}
	}
	if v := q.Get("before"); v != "" {
		if before, err = strconv.ParseInt(v, 10, 64); err != nil || before < 1 {
			writeErr(w, http.StatusBadRequest, "before must be an event ID")
			return
		}
	}
	events, err := s.cfg.Store.ListSignalEvents(r.Context(), t, "", before, limit)
	if err != nil {
		s.internalErr(w, r, "list security events", err)
		return
	}
	out := make([]api.SignalEvent, len(events))
	for i, e := range events {
		out[i] = toAPISignalEvent(e)
	}
	writeJSON(w, http.StatusOK, out)
}
