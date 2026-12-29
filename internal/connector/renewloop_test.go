package connector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/yuky2020/opensase/pkg/pki"
)

// shortLivedConnector enrolls a Connector and gives it a certificate with the given validity.
func shortLivedConnector(t *testing.T, f *fakeCP, control string, validity time.Duration) *Connector {
	t.Helper()
	c, err := New(t.Context(), Config{ControlURL: control, ProvisioningKey: "pk-secret", StateDir: filepath.Join(t.TempDir(), "state"), Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	key, csr, err := newKeyAndCSR("connector")
	if err != nil {
		t.Fatal(err)
	}
	ca, err := f.auth.TenantCA(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	chainPEM, _, err := ca.SignConnectorCSR([]byte(csr), "acme", "c1", validity)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := pki.ParseCertsPEM(chainPEM)
	if err != nil {
		t.Fatal(err)
	}
	raw := make([][]byte, len(certs))
	for i, cert := range certs {
		raw[i] = cert.Raw
	}
	c.id.cert.Store(&tls.Certificate{Certificate: raw, PrivateKey: key, Leaf: certs[0]})
	return c
}

func startRenewLoop(t *testing.T, c *Connector) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	c.wg.Add(1)
	go c.renewLoop(ctx)
	var once sync.Once
	return func() {
		t.Helper()
		once.Do(func() {
			cancel()
			done := make(chan struct{})
			go func() {
				c.wg.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("renewal loop did not stop")
			}
		})
	}
}

func waitRenewed(t *testing.T, c *Connector, old *x509.Certificate) *x509.Certificate {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		if cur := c.id.leaf(); !cur.Equal(old) {
			return cur
		}
		if time.Now().After(deadline) {
			t.Fatal("certificate was not renewed before timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// failFirst records when each request is sent and fails the first one.
type failFirst struct {
	base  http.RoundTripper
	mu    sync.Mutex
	times []time.Time
}

func (f *failFirst) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.times = append(f.times, time.Now())
	first := len(f.times) == 1
	f.mu.Unlock()
	if first {
		return nil, errors.New("connection refused")
	}
	return f.base.RoundTrip(r)
}

// TestRenewLoopAtHalfLife verifies that renewLoop renews and persists the certificate at its half-life and then sleeps.
func TestRenewLoopAtHalfLife(t *testing.T) {
	f, control := newFakeCP(t, "")
	// NotBefore is back-dated by 5 minutes, so the half-life is about 3 seconds from now.
	c := shortLivedConnector(t, f, control, 5*time.Minute+6*time.Second)
	old := c.id.leaf()
	at := renewAt(old)
	if at.Sub(old.NotBefore) != old.NotAfter.Sub(at) {
		t.Fatalf("renewAt(%v) is not the midpoint between %v and %v", at, old.NotBefore, old.NotAfter)
	}
	if !at.After(time.Now()) {
		t.Fatalf("renewAt(%v) is not in the future", at)
	}

	stop := startRenewLoop(t, c)
	defer stop()

	got := waitRenewed(t, c, old)
	if time.Now().Before(at) {
		t.Fatalf("renewed before half-life %v", at)
	}
	f.mu.Lock()
	renewed := f.renewed
	f.mu.Unlock()
	if renewed != 1 {
		t.Fatalf("renewed = %d, want 1", renewed)
	}
	id, err := loadIdentity(c.cfg.StateDir)
	if err != nil {
		t.Fatalf("loadIdentity: %v", err)
	}
	if !id.leaf().Equal(got) {
		t.Fatal("persisted certificate does not match the renewed leaf")
	}

	time.Sleep(300 * time.Millisecond) // a loop that does not sleep now would renew again
	stop()
	f.mu.Lock()
	renewed = f.renewed
	f.mu.Unlock()
	if renewed != 1 {
		t.Fatalf("renewed after stop = %d, want 1", renewed)
	}
}

// TestRenewLoopRetriesAfterFailure verifies that renewLoop backs off after a failed renewal and succeeds before expiry.
func TestRenewLoopRetriesAfterFailure(t *testing.T) {
	f, control := newFakeCP(t, "")
	c := shortLivedConnector(t, f, control, 6*time.Second)
	old := c.id.leaf()
	rt := &failFirst{base: c.cpTr}
	c.cp = &http.Client{Transport: rt}

	stop := startRenewLoop(t, c)
	defer stop()

	waitRenewed(t, c, old)
	renewedAt := time.Now()
	stop()

	rt.mu.Lock()
	times := append([]time.Time(nil), rt.times...)
	rt.mu.Unlock()
	if len(times) != 2 {
		t.Fatalf("got %d renewal requests, want 2", len(times))
	}
	if gap := times[1].Sub(times[0]); gap < time.Second {
		t.Fatalf("retry gap = %v, want at least 1s", gap)
	}
	f.mu.Lock()
	renewed := f.renewed
	f.mu.Unlock()
	if renewed != 1 {
		t.Fatalf("renewed = %d, want 1", renewed)
	}
	if !renewedAt.Before(old.NotAfter) {
		t.Fatalf("renewed at %v, not before old NotAfter %v", renewedAt, old.NotAfter)
	}
}
