package session

import (
	"testing"
	"time"
)

func TestFrameGate(t *testing.T) {
	a := []byte{1, 2, 3}
	b := []byte{4, 5, 6}
	u, v := []byte{0}, []byte{0}
	t0 := time.Unix(0, 0)
	frame := 40 * time.Millisecond
	g := NewFrameGate()
	at := func(i int) time.Time { return t0.Add(time.Duration(i) * frame) }

	// A still screen: the first frame and settleFrames-1 more, then nothing until the keepalive.
	var sent []int
	for i := range 40 {
		if g.Want(a, u, v, false, at(i)) {
			sent = append(sent, i)
		}
	}
	want := []int{0, 1, 2, 27} // keepalive: 1 s after frame 2
	if len(sent) != len(want) {
		t.Fatalf("sent %v, want %v", sent, want)
	}
	for i := range want {
		if sent[i] != want[i] {
			t.Fatalf("sent %v, want %v", sent, want)
		}
	}
	// A keyframe request passes on a still screen.
	if !g.Want(a, u, v, true, at(41)) {
		t.Fatal("forced frame dropped")
	}
	if g.Want(a, u, v, false, at(42)) {
		t.Fatal("still frame sent")
	}
	// A change is sent at once, and settles again.
	if !g.Want(b, u, v, false, at(43)) {
		t.Fatal("changed frame dropped")
	}
	for i := 44; i < 44+settleFrames-1; i++ {
		if !g.Want(b, u, v, false, at(i)) {
			t.Fatalf("settling frame %d dropped", i)
		}
	}
	if g.Want(b, u, v, false, at(44+settleFrames)) {
		t.Fatal("still after settling")
	}
	// A change in a chroma plane counts.
	if !g.Want(b, u, []byte{9}, false, at(60)) {
		t.Fatal("chroma change dropped")
	}
}

func BenchmarkFrameGate720p(b *testing.B) {
	y, u, v := make([]byte, 1280*720), make([]byte, 640*360), make([]byte, 640*360)
	g := NewFrameGate()
	now := time.Now()
	b.SetBytes(int64(len(y) + len(u) + len(v)))
	for b.Loop() {
		g.Want(y, u, v, false, now)
	}
}
