//go:build isolationsession

package session

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// startXvfb runs Xvfb on display :<n> at w x h, or skips the test without it.
func startXvfb(t *testing.T, n string, w, h int) string {
	t.Helper()
	bin, err := exec.LookPath("Xvfb")
	if err != nil {
		t.Skip("Xvfb not installed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, ":"+n, "-screen", "0", itoa(uint16(w))+"x"+itoa(uint16(h))+"x24", "-nolisten", "tcp")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	sock := filepath.Join("/tmp/.X11-unix", "X"+n)
	for range 100 {
		if _, err := os.Stat(sock); err == nil {
			return ":" + n
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("Xvfb did not start")
	return ""
}

func TestCaptureEncodeInject(t *testing.T) {
	disp := startXvfb(t, "97", 640, 480)
	s, err := OpenScreen(disp)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.W != 640 || s.H != 480 {
		t.Fatalf("screen %dx%d", s.W, s.H)
	}
	p := NewEncoderParams(s.W, s.H, 30)
	enc, err := NewEncoder(p)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	var keyframes, bytes int
	for i := range 10 {
		y, u, v, err := s.Grab()
		if err != nil {
			t.Fatal(err)
		}
		frame, key, err := enc.Encode(y, u, v, i == 0)
		if err != nil {
			t.Fatal(err)
		}
		if key {
			keyframes++
			// A VP8 keyframe starts with the frame tag and the start code 9d 01 2a.
			if len(frame) < 10 || frame[0]&1 != 0 || frame[3] != 0x9d || frame[4] != 0x01 || frame[5] != 0x2a {
				t.Fatalf("keyframe header % x", frame[:min(10, len(frame))])
			}
		}
		bytes += len(frame)
	}
	if keyframes == 0 || bytes == 0 {
		t.Fatalf("%d keyframes, %d bytes", keyframes, bytes)
	}
	enc.SetBitrate(500)

	in, err := OpenInjector(disp)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	for _, a := range []Action{
		{Kind: Move, X: 10, Y: 10},
		{Kind: ButtonDown, X: 10, Y: 10, Button: 1},
		{Kind: ButtonUp, X: 10, Y: 10, Button: 1},
		{Kind: Wheel, X: 5, Y: 5, ClicksY: 3, ClicksX: -1},
		{Kind: Key, Keysym: 'a', Down: true},
		{Kind: Key, Keysym: 'a'},
		{Kind: Key, Keysym: 0x010020ac, Down: true}, // € on the spare keycode
		{Kind: Key, Keysym: 0x010020ac},
		{Kind: Paste, Text: "héllo €\n"},
	} {
		in.Do(a) // XTest errors would kill the process (default X error handler)
	}
}
