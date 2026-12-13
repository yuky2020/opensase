package mobile

import (
	"testing"
	"time"
)

// fbStep is one call to fallback.step: at offset at from t0, with the last WireGuard
// handshake at hs (offset; -1 = never) and udpRx packets received over UDP.
type fbStep struct {
	at    time.Duration
	hs    time.Duration
	udpRx uint64
	want  transportMode
}

func TestFallback(t *testing.T) {
	const never = -1
	tests := []struct {
		name   string
		forced bool
		steps  []fbStep
	}{
		{"handshake in time stays on UDP", false, []fbStep{
			{1 * time.Second, never, 0, modeUDP},
			{2 * time.Second, 2 * time.Second, 1, modeUDP},
			{10 * time.Second, 2 * time.Second, 1, modeUDP},
		}},
		{"no handshake in 5 s falls back to TCP", false, []fbStep{
			{4 * time.Second, never, 0, modeUDP},
			{5 * time.Second, never, 0, modeTCP},
			{6 * time.Second, 6 * time.Second, 0, modeTCP},
		}},
		{"probe after 5 min, UDP answers: back to UDP", false, []fbStep{
			{5 * time.Second, never, 0, modeTCP},
			{5*time.Second + 5*time.Minute - time.Second, 6 * time.Second, 0, modeTCP},
			{5*time.Second + 5*time.Minute, 6 * time.Second, 0, modeDual},
			{5*time.Second + 5*time.Minute + 30*time.Second, 6 * time.Second, 1, modeUDP},
			// UDP keeps working: no relapse.
			{10 * time.Minute, 6 * time.Second, 5, modeUDP},
		}},
		{"failed probes back off 5, 10, 20, 30, 30 min", false, []fbStep{
			{5 * time.Second, never, 0, modeTCP},
			{5*time.Second + 5*time.Minute, 6 * time.Second, 0, modeDual},
			{5*time.Second + 5*time.Minute + probeWindow, 6 * time.Second, 0, modeTCP},
			// next probe 10 min after the failed one
			{5*time.Second + 5*time.Minute + probeWindow + 10*time.Minute - time.Second, 0, 0, modeTCP},
			{5*time.Second + 5*time.Minute + probeWindow + 10*time.Minute, 0, 0, modeDual},
			{5*time.Second + 5*time.Minute + 2*probeWindow + 10*time.Minute, 0, 0, modeTCP},
			{5*time.Second + 5*time.Minute + 2*probeWindow + 30*time.Minute, 0, 0, modeDual},
			{5*time.Second + 5*time.Minute + 3*probeWindow + 30*time.Minute, 0, 0, modeTCP},
			{5*time.Second + 5*time.Minute + 3*probeWindow + 60*time.Minute - time.Second, 0, 0, modeTCP},
			{5*time.Second + 5*time.Minute + 3*probeWindow + 60*time.Minute, 0, 0, modeDual},
			{5*time.Second + 5*time.Minute + 4*probeWindow + 60*time.Minute, 0, 0, modeTCP},
			{5*time.Second + 5*time.Minute + 4*probeWindow + 90*time.Minute, 0, 0, modeDual},
		}},
		{"relapse within 2 min doubles the interval", false, []fbStep{
			{5 * time.Second, never, 0, modeTCP},
			{5*time.Second + 5*time.Minute, 6 * time.Second, 0, modeDual},
			{5*time.Second + 5*time.Minute + time.Second, 6 * time.Second, 1, modeUDP},
			// UDP dies again: no UDP packet and no handshake for udpStaleAfter, yet within
			// relapseWindow of the switch? udpStaleAfter > relapseWindow, so use first-wait:
			// the switch counts the probe's packet as proof, so a relapse is a stale UDP.
			{5*time.Second + 5*time.Minute + time.Second + udpStaleAfter, 6 * time.Second, 1, modeTCP},
			{5*time.Second + 5*time.Minute + time.Second + udpStaleAfter + 5*time.Minute, 0, 1, modeTCP},
			{5*time.Second + 5*time.Minute + time.Second + udpStaleAfter + 10*time.Minute, 0, 1, modeDual},
		}},
		{"UDP stale after 135 s falls back", false, []fbStep{
			{1 * time.Second, 1 * time.Second, 1, modeUDP},
			{1*time.Second + udpStaleAfter - time.Second, 1 * time.Second, 1, modeUDP},
			{1*time.Second + udpStaleAfter, 1 * time.Second, 1, modeTCP},
		}},
		{"UDP packets keep it fresh without a handshake", false, []fbStep{
			{1 * time.Second, 1 * time.Second, 1, modeUDP},
			{100 * time.Second, 1 * time.Second, 2, modeUDP},
			{200 * time.Second, 1 * time.Second, 3, modeUDP},
		}},
		{"forced TCP never probes", true, []fbStep{
			{0, never, 0, modeTCP},
			{time.Hour, never, 5, modeTCP},
		}},
	}
	t0 := time.Unix(1_800_000_000, 0)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFallback(tt.forced, t0)
			for i, s := range tt.steps {
				var hs time.Time
				if s.hs >= 0 {
					hs = t0.Add(s.hs)
				}
				if got := f.step(t0.Add(s.at), hs, s.udpRx); got != s.want {
					t.Fatalf("step %d at %s: mode %v, want %v", i, s.at, got, s.want)
				}
			}
		})
	}
}

func TestFallbackReset(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	f := newFallback(false, t0)
	f.step(t0.Add(5*time.Second), time.Time{}, 0) // TCP
	f.step(t0.Add(5*time.Second+5*time.Minute), time.Time{}, 0)
	f.step(t0.Add(5*time.Second+5*time.Minute+probeWindow), time.Time{}, 0) // failed: 10 min
	now := t0.Add(time.Hour)
	f.reset(now) // network change
	if got := f.step(now.Add(time.Second), time.Time{}, 0); got != modeUDP {
		t.Fatalf("after reset: %v, want UDP", got)
	}
	if got := f.step(now.Add(5*time.Second), time.Time{}, 0); got != modeTCP {
		t.Fatalf("no handshake after reset: %v, want TCP", got)
	}
	// The interval is back to 5 min.
	if got := f.step(now.Add(5*time.Second+5*time.Minute), time.Time{}, 0); got != modeDual {
		t.Fatalf("probe after reset: %v, want dual", got)
	}
}

func TestFallbackSetForced(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	f := newFallback(false, t0)
	if got := f.step(t0.Add(time.Second), t0.Add(time.Second), 1); got != modeUDP {
		t.Fatalf("auto: %v", got)
	}
	f.setForced(true, t0.Add(2*time.Second))
	if got := f.step(t0.Add(3*time.Second), t0.Add(time.Second), 2); got != modeTCP {
		t.Fatalf("forced: %v", got)
	}
	f.setForced(false, t0.Add(4*time.Second))
	if got := f.step(t0.Add(5*time.Second), t0.Add(time.Second), 2); got != modeUDP {
		t.Fatalf("back to auto starts on UDP: %v", got)
	}
}

// TestFallbackAwaitingProof: after a reset or leaving "always TCP" on a live session, UDP is
// unproven and nothing makes an idle Edge answer over UDP, so the loop must ask for a
// handshake; once UDP answers, or in TCP mode, it must not.
func TestFallbackAwaitingProof(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	tests := []struct {
		name string
		run  func(f *fallback)
		want bool
	}{
		{"new session on UDP", func(*fallback) {}, true},
		{"UDP answered", func(f *fallback) { f.step(t0.Add(time.Second), time.Time{}, 1) }, false},
		{"fell back to TCP", func(f *fallback) { f.step(t0.Add(5*time.Second), time.Time{}, 0) }, false},
		{"reset after UDP worked", func(f *fallback) {
			f.step(t0.Add(time.Second), t0.Add(time.Second), 1)
			f.reset(t0.Add(time.Minute))
		}, true},
		{"forced TCP", func(f *fallback) { f.setForced(true, t0.Add(time.Second)) }, false},
		{"forced off", func(f *fallback) {
			f.setForced(true, t0.Add(time.Second))
			f.step(t0.Add(2*time.Second), t0, 1)
			f.setForced(false, t0.Add(3*time.Second))
		}, true},
		{"probing (dual)", func(f *fallback) {
			f.step(t0.Add(5*time.Second), time.Time{}, 0)
			f.step(t0.Add(5*time.Second+probeEvery), time.Time{}, 0)
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFallback(false, t0)
			tt.run(f)
			if got := f.awaitingProof(); got != tt.want {
				t.Fatalf("awaitingProof() = %v, want %v (mode %v)", got, tt.want, f.mode)
			}
		})
	}
}
