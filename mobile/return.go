package mobile

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/yuky2020/opensase/internal/certreturn"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/pki"
)

// Return with an expired certificate (ADR-0074). A device that was off for longer than its
// certificate lasts gets a new one over a return connection, which proves the key of the expired
// certificate. After a longer absence the Control Plane wants the user to sign in first
// (StartReauth, then CompleteReauth), or an administrator to readmit the device.

// returnRefusal is the last answer that a new attempt alone does not change.
type returnRefusal struct {
	err error // certreturn.ErrSignIn, ErrReadmit or ErrFinal
	at  time.Time
}

// askAgainAfter is the least time between two returns that nobody asked for while a refusal
// stands: the Control Plane limits refused returns.
const askAgainAfter = 7 * time.Minute

// returnClient makes return connections with the current certificate.
func (e *Engine) returnClient(id *identity) *http.Client {
	cfg := certreturn.TLSConfig(mtlsConfig(id.enrollment, pki.ServerControlPlane, ""))
	return &http.Client{Transport: pqTransport(cfg, e.protect, e.hosts, false)}
}

// returnLocked gets a new certificate with an expired one. A refusal is one of the certreturn
// errors, and is kept for Status. The caller holds renewMu.
func (e *Engine) returnLocked(ctx context.Context, id *identity, code string) error {
	err := e.replaceCert(ctx, id, e.returnClient(id), "/v1/device/return", code)
	if err == nil {
		e.returned(id)
		return nil
	}
	return e.returnFailed(id, fmt.Errorf("return: %w", err))
}

// returnFailed maps the error of a return route and keeps a refusal.
func (e *Engine) returnFailed(id *identity, err error) error {
	var refusal error
	var he *httpError
	if errors.As(err, &he) {
		refusal = certreturn.Refusal(he.Status, he.Body)
		if last := id.refusal.Load(); refusal == nil && he.Status == http.StatusTooManyRequests && last != nil {
			return last.err // asked too often; the reason is still the same
		}
	} else if certreturn.IsTooOld(err) {
		refusal = certreturn.ErrFinal
	}
	if refusal == nil {
		return err
	}
	e.log.Warn("return with an expired certificate refused", "err", err)
	id.refusal.Store(&returnRefusal{err: refusal, at: time.Now()})
	e.setState(StateError, refusal.Error())
	return refusal
}

// returned clears a refusal after the device got a new certificate.
func (e *Engine) returned(id *identity) {
	old := id.refusal.Swap(nil)
	rs := e.running.Load()
	if rs != nil {
		rs.returned.Store(true)
	}
	if old == nil {
		return
	}
	e.statusMu.Lock()
	shown := e.state == StateError && e.lastErr == old.err.Error()
	e.statusMu.Unlock()
	switch {
	case !shown:
	case rs != nil:
		e.setState(StateConnecting, "")
	default:
		e.setState(StateStopped, "")
	}
}

// returnIfExpired gets a new certificate if the current one has expired. asked is true if the
// user is waiting; otherwise a recent refusal is repeated without asking again.
func (e *Engine) returnIfExpired(ctx context.Context, id *identity, asked bool) error {
	if !certExpired(id.enrollment, time.Now()) {
		return nil
	}
	e.renewMu.Lock()
	defer e.renewMu.Unlock()
	if !certExpired(id.enrollment, time.Now()) {
		return nil // another goroutine was faster
	}
	if r := id.refusal.Load(); r != nil && !asked && (errors.Is(r.err, certreturn.ErrFinal) || time.Since(r.at) < askAgainAfter) {
		return r.err
	}
	return e.returnLocked(ctx, id, "")
}

// firstSession sets up the session of a new tunnel. A device that returns first gets its new
// certificate and the policy that it missed.
func (e *Engine) firstSession(ctx context.Context, id *identity) (*session, error) {
	expired := certExpired(id.enrollment, time.Now())
	if err := e.returnIfExpired(ctx, id, true); err != nil {
		return nil, err
	}
	if !expired {
		s, err := e.sessionWithin(ctx, id)
		if !certreturn.IsExpired(err) {
			return s, err
		}
		// The local clock is late.
		if err := e.renew(ctx, id); err != nil {
			return nil, err
		}
	}
	pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	if err := e.pollSnapshot(pctx, id, 0); err != nil {
		e.log.Warn("no policy yet after the return", "err", err)
	}
	cancel()
	return e.sessionWithin(ctx, id)
}

func (e *Engine) sessionWithin(ctx context.Context, id *identity) (*session, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	return e.newSession(ctx, id, "")
}

// startReturnSignIn is StartReauth for a device whose certificate, leaf, has expired.
func (e *Engine) startReturnSignIn(ctx context.Context, id *identity, leaf *x509.Certificate, returnTo string) (string, error) {
	e.renewMu.Lock()
	defer e.renewMu.Unlock()
	if !id.leaf().Equal(leaf) {
		return "", errors.New("the device has just returned; no sign-in is needed")
	}
	var resp api.ReauthResponse
	_, err := doJSON(ctx, e.returnClient(id), http.MethodPost, joinURL(id.resp.ControlURL, "/v1/device/return/sign-in"), nil, &api.ReauthRequest{ReturnTo: returnTo}, &resp)
	if err != nil {
		return "", e.returnFailed(id, fmt.Errorf("sign in to return: %w", err))
	}
	return resp.URL, nil
}

// CompleteReauth finishes a sign-in that StartReauth began, with the code that the browser
// brought back to returnTo (?result=ok&code=...): a step-up (ADR-0048), or the return of a device
// whose certificate has expired.
func (e *Engine) CompleteReauth(code string) error {
	id := e.en.Load()
	if id == nil {
		return errors.New("mobile: not enrolled")
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return errors.New("mobile: complete reauth: code is required")
	}
	e.renewMu.Lock()
	defer e.renewMu.Unlock()
	if certExpired(id.enrollment, time.Now()) || id.refusal.Load() != nil {
		return e.returnLocked(context.Background(), id, code)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := doJSON(ctx, id.cp, http.MethodPost, joinURL(id.resp.ControlURL, "/v1/device/reauth/complete"), nil, &api.ReauthComplete{Code: code}, nil); err != nil {
		return fmt.Errorf("mobile: complete reauth: %w", err)
	}
	return nil
}
