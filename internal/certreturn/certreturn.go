// Package certreturn is the client side of a return with an expired certificate (ADR-0074), for
// devices, Connectors and isolation nodes.
package certreturn

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/yuky2020/opensase/pkg/api"
)

var (
	// ErrSignIn: the user has to sign in before the device can return.
	ErrSignIn = errors.New("this device was off for too long: sign in again to use it")
	// ErrReadmit: an administrator has to readmit the client.
	ErrReadmit = errors.New("off for too long: an administrator has to readmit it")
	// ErrFinal: no return is possible, only a new enrolment.
	ErrFinal = errors.New("certificate expired, re-enrollment required")
	// ErrTooOld: the Control Plane does not know about returns. For the user it is ErrFinal, but
	// clients go on asking: an upgrade solves it, and a TLS alert proves little, because anybody
	// on the path can send one before the handshake ends.
	ErrTooOld error = tooOld{}
)

type tooOld struct{}

func (tooOld) Error() string        { return ErrFinal.Error() }
func (tooOld) Is(target error) bool { return target == ErrFinal } //nolint:errorlint // compares the sentinel itself

// Final reports whether asking again is of no use.
func Final(err error) bool { return errors.Is(err, ErrFinal) && !errors.Is(err, ErrTooOld) }

const (
	retryFirst = 5 * time.Second
	retryMax   = 10 * time.Minute
	// askEvery is the average time between two attempts while somebody has to act first. The
	// Control Plane allows 30 refusals per hour.
	askEvery = 15 * time.Minute
)

// TLSConfig turns the client configuration of a normal connection to the Control Plane into the
// one of a return connection. It changes cfg.
func TLSConfig(cfg *tls.Config) *tls.Config {
	cfg.NextProtos = []string{api.ReturnALPN, "http/1.1"}
	cfg.ClientSessionCache = nil
	return cfg
}

// Refusal explains an HTTP error of a return route: ErrSignIn, ErrReadmit, ErrFinal, ErrTooOld,
// or nil if trying again soon may help.
func Refusal(status int, body string) error {
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
		return ErrTooOld
	}
	var r api.ReturnRefused
	if json.Unmarshal([]byte(body), &r) != nil {
		return nil
	}
	switch r.Reason {
	case api.ReturnNeedsSignIn:
		return ErrSignIn
	case api.ReturnNeedsReadmission:
		return ErrReadmit
	case api.ReturnSuperseded, api.ReturnRevoked:
		return ErrFinal
	}
	return nil
}

// TLS alerts of a server that refuses a client certificate.
const (
	alertBadCertificate     = tls.AlertError(42)
	alertCertificateExpired = tls.AlertError(45)
)

// remoteAlert reports whether err is the TLS alert a, sent by the server. Outside QUIC,
// crypto/tls returns alerts in a type that it does not export, so the text is compared.
func remoteAlert(err error, a tls.AlertError) bool {
	for err != nil {
		if op, ok := err.(*net.OpError); ok && op.Op == "remote error" { //nolint:errorlint // walks the tree itself
			return op.Err != nil && op.Err.Error() == a.Error()
		}
		if m, ok := err.(interface{ Unwrap() []error }); ok { //nolint:errorlint // as above
			return slices.ContainsFunc(m.Unwrap(), func(e error) bool { return remoteAlert(e, a) })
		}
		err = errors.Unwrap(err)
	}
	return false
}

// IsExpired reports whether the server refused the connection because the client certificate has
// expired. The clock of a machine that was off for long can be late, so the client may not know.
func IsExpired(err error) bool { return remoteAlert(err, alertCertificateExpired) }

// IsTooOld reports whether a return connection failed because the Control Plane does not know
// about returns: it then verifies the expired certificate like any other.
func IsTooOld(err error) bool {
	return remoteAlert(err, alertCertificateExpired) || remoteAlert(err, alertBadCertificate)
}

// NeedsSomebody reports whether err is a refusal that lasts until the user or an administrator
// acts.
func NeedsSomebody(err error) bool {
	return errors.Is(err, ErrSignIn) || errors.Is(err, ErrReadmit) || errors.Is(err, ErrTooOld)
}

// WaitAsking is a random time to wait after an error for which NeedsSomebody is true.
func WaitAsking() time.Duration { return jitter(askEvery) }

// jitter is a random time between d/2 and 3d/2.
func jitter(d time.Duration) time.Duration {
	return d/2 + rand.N(d) //nolint:gosec // G404: spreads the load, not security relevant
}

// Loop calls attempt until the client has a valid certificate again. It returns an error only if
// ctx is done or no return is possible (ErrFinal). Attempts are at random times, so that many
// clients do not come back at once after an outage.
func Loop(ctx context.Context, log *slog.Logger, attempt func(context.Context) error) error {
	wait := retryFirst
	for {
		err := attempt(ctx)
		if err == nil || Final(err) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var d time.Duration
		if NeedsSomebody(err) {
			d = WaitAsking()
			log.Error("the certificate has expired and cannot be replaced yet", "err", err, "retryIn", d.Round(time.Second).String())
		} else {
			d, wait = jitter(wait), min(2*wait, retryMax)
			log.Warn("no new certificate yet", "err", err, "retryIn", d.Round(time.Second).String())
		}
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}
