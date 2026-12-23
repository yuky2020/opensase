package mobile

import (
	"context"
	"io"
	"log/slog"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// However long an Edge restart takes within the quick phase, the next attempt follows soon.
func TestReconnectBackoff(t *testing.T) {
	for range 50 {
		b := newReconnectBackoff()
		start := time.Unix(1_800_000_000, 0)
		now, attempts := start, 0
		for now.Sub(start) < b.quickFor {
			d := b.next(now)
			if d <= 0 || d > 12*time.Second {
				t.Fatalf("wait %v after %v", d, now.Sub(start))
			}
			now = now.Add(d)
			attempts++
		}
		if attempts > 40 {
			t.Fatalf("%d attempts in the quick phase", attempts)
		}
		var d time.Duration
		for range 6 {
			d = b.next(now)
			now = now.Add(d)
		}
		if d < time.Minute || d > 2*time.Minute {
			t.Fatalf("wait %v in a long outage", d)
		}
		b.reset()
		if d := b.next(now); d > 2*time.Second {
			t.Fatalf("wait %v after a success", d)
		}
	}
}

func TestWithUserTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // test listener
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	called := false
	var setErr error
	d := net.Dialer{}
	d.Control = withUserTimeout(func(_, _ string, c syscall.RawConn) error {
		called = true
		return c.Control(func(fd uintptr) { setErr = setTCPUserTimeout(fd, time.Second) })
	}, tunnelUserTimeout, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if !called {
		t.Fatal("the dialer's own Control function was not called")
	}
	if (runtime.GOOS == "linux" || runtime.GOOS == "windows") && setErr != nil {
		t.Fatalf("set the user timeout: %v", setErr)
	}
}
