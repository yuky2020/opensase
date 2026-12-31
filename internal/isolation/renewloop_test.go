package isolation

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"
)

func startRenewLoop(t *testing.T, n *Node) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.renewLoop(ctx)
	}()
	var once sync.Once
	return func() {
		t.Helper()
		once.Do(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("renewal loop did not stop")
			}
		})
	}
}

func waitRenewed(t *testing.T, n *Node, old *x509.Certificate) *x509.Certificate {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		if cur := n.id.leaf(); !cur.Equal(old) {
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
	cp := newFakeCP(t)
	// NotBefore is back-dated by 5 minutes, so the half-life is about 3 seconds from now.
	cp.validity = 5*time.Minute + 6*time.Second
	n, err := New(t.Context(), testConfig(cp, t.TempDir(), "osi_good"))
	if err != nil {
		t.Fatal(err)
	}
	old := n.id.leaf()
	at := renewAt(n)
	if at.Sub(old.NotBefore) != old.NotAfter.Sub(at) {
		t.Fatalf("renewAt(%v) is not the midpoint between %v and %v", at, old.NotBefore, old.NotAfter)
	}
	if !at.After(time.Now()) {
		t.Fatalf("renewAt(%v) is not in the future", at)
	}

	stop := startRenewLoop(t, n)
	defer stop()

	got := waitRenewed(t, n, old)
	if time.Now().Before(at) {
		t.Fatalf("renewed before half-life %v", at)
	}
	if renews := cp.renews.Load(); renews != 1 {
		t.Fatalf("renews = %d, want 1", renews)
	}
	id, err := loadIdentity(n.cfg.StateDir)
	if err != nil {
		t.Fatalf("loadIdentity: %v", err)
	}
	if !id.leaf().Equal(got) {
		t.Fatal("persisted certificate does not match the renewed leaf")
	}

	time.Sleep(300 * time.Millisecond) // a loop that does not sleep now would renew again
	stop()
	if renews := cp.renews.Load(); renews != 1 {
		t.Fatalf("renews after stop = %d, want 1", renews)
	}
}

// TestRenewLoopRetriesAfterFailure verifies that renewLoop backs off after a failed renewal and succeeds before expiry.
func TestRenewLoopRetriesAfterFailure(t *testing.T) {
	cp := newFakeCP(t)
	cp.validity = 6 * time.Second
	n, err := New(t.Context(), testConfig(cp, t.TempDir(), "osi_good"))
	if err != nil {
		t.Fatal(err)
	}
	old := n.id.leaf()
	rt := &failFirst{base: n.cpTr}
	n.cp = &http.Client{Transport: rt}

	stop := startRenewLoop(t, n)
	defer stop()

	waitRenewed(t, n, old)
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
	if renews := cp.renews.Load(); renews != 1 {
		t.Fatalf("renews = %d, want 1", renews)
	}
	if !renewedAt.Before(old.NotAfter) {
		t.Fatalf("renewed at %v, not before old NotAfter %v", renewedAt, old.NotAfter)
	}
}
