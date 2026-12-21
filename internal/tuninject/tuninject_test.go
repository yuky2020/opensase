package tuninject

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

type fakeTUN struct {
	in     chan []byte
	out    chan []byte
	closed chan struct{}
}

func (f *fakeTUN) File() *os.File           { return nil }
func (f *fakeTUN) MTU() (int, error)        { return 1280, nil }
func (f *fakeTUN) Name() (string, error)    { return "fake", nil }
func (f *fakeTUN) Events() <-chan tun.Event { return nil }
func (f *fakeTUN) BatchSize() int           { return 2 }
func (f *fakeTUN) Close() error             { close(f.closed); return nil }
func (f *fakeTUN) Read(bufs [][]byte, sizes []int, off int) (int, error) {
	select {
	case p := <-f.in:
		sizes[0] = copy(bufs[0][off:], p)
		return 1, nil
	case <-f.closed:
		return 0, os.ErrClosed
	}
}

func (f *fakeTUN) Write(bufs [][]byte, off int) (int, error) {
	for _, b := range bufs {
		f.out <- bytes.Clone(b[off:])
	}
	return len(bufs), nil
}

func TestDevice(t *testing.T) {
	ft := &fakeTUN{in: make(chan []byte, 4), out: make(chan []byte, 4), closed: make(chan struct{})}
	var tapped []string
	d := New(ft, func(p []byte) bool {
		tapped = append(tapped, string(p))
		return string(p) == "mine"
	})

	read := func() string {
		t.Helper()
		bufs := [][]byte{make([]byte, 100)}
		sizes := []int{0}
		n, err := d.Read(bufs, sizes, 4)
		if err != nil || n != 1 {
			t.Fatalf("Read = %d, %v", n, err)
		}
		return string(bufs[0][4 : 4+sizes[0]])
	}
	ft.in <- []byte("kernel")
	if got := read(); got != "kernel" {
		t.Fatalf("read %q, want kernel", got)
	}
	// A queued packet comes out while the inner read blocks.
	if !d.Send([]byte("own")) {
		t.Fatal("Send refused")
	}
	if got := read(); got != "own" {
		t.Fatalf("read %q, want own", got)
	}

	if n, err := d.Write([][]byte{[]byte("--mine"), []byte("--other")}, 2); n != 2 || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if got := <-ft.out; string(got) != "other" || len(ft.out) != 0 || len(tapped) != 2 {
		t.Fatalf("written %q (+%d), tapped %q", got, len(ft.out), tapped)
	}

	for d.Send([]byte("x")) { // a full queue drops instead of blocking
	}
	done := make(chan error, 1)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			if _, err := d.Read([][]byte{make([]byte, 100)}, []int{0}, 0); err != nil {
				done <- err
				return
			}
		}
	}()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("Read after Close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read blocks after Close")
	}
}
