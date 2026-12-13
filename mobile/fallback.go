package mobile

import "time"

// Transport fallback timers (ADR-0056).
const (
	// udpFirstWait is how long a new UDP attempt may go without a handshake or any UDP
	// packet from the Edge before the client switches to TCP.
	udpFirstWait = 5 * time.Second
	// udpStaleAfter: on a UDP path that worked, no handshake and no UDP packet for this long
	// means UDP stopped working. WireGuard rekeys every 2 minutes while keepalives flow, and
	// the session loop gives up on the Edge at defaultLivenessTimeout (3 min), so this sits
	// between the two.
	udpStaleAfter = 135 * time.Second
	// probeEvery is the first interval between UDP probes while on TCP; each failed probe,
	// and each relapse, doubles it up to probeMax.
	probeEvery = 5 * time.Minute
	probeMax   = 30 * time.Minute
	// probeWindow is how long a probe waits for a UDP packet. It covers WireGuard's next
	// rekey (every 2 minutes), so an idle tunnel is probed too.
	probeWindow = 150 * time.Second
	// relapseWindow: if UDP fails again within this time after it was detected stale (that
	// is, it did not last udpStaleAfter+relapseWindow after a probe), the next probe waits
	// longer, so a flaky UDP path does not flap.
	relapseWindow = 2 * time.Minute
)

// fallback decides the transport from WireGuard's last handshake and the count of packets
// received over UDP. It has no clock or I/O of its own, so it is tested with explicit
// times. Not safe for concurrent use.
type fallback struct {
	forced    bool
	mode      transportMode
	since     time.Time // when the current mode (or probe) began
	rxAt      uint64    // UDP packet count at since
	rx        uint64    // last UDP packet count seen
	lastRx    time.Time // when rx last grew
	proven    bool      // UDP mode: UDP worked since `since`
	fromProbe bool      // UDP mode: entered after a successful probe
	interval  time.Duration
	nextProbe time.Time
}

func newFallback(forced bool, now time.Time) *fallback {
	f := &fallback{forced: forced}
	f.reset(now)
	return f
}

// reset starts again from UDP with the first probe interval: a new network or a new
// session.
func (f *fallback) reset(now time.Time) {
	f.interval = probeEvery
	f.fromProbe = false
	f.enterUDP(now, false)
	if f.forced {
		f.mode = modeTCP
	}
}

// setForced turns "always TCP" on or off. Turning it off starts again from UDP.
func (f *fallback) setForced(forced bool, now time.Time) {
	f.forced = forced
	f.reset(now)
}

func (f *fallback) enterUDP(now time.Time, proven bool) {
	f.mode, f.since, f.rxAt, f.proven = modeUDP, now, f.rx, proven
}

func (f *fallback) enterTCP(now time.Time, backoff bool) {
	if backoff {
		f.interval = min(2*f.interval, probeMax)
	}
	f.mode, f.since, f.nextProbe = modeTCP, now, now.Add(f.interval)
}

// step returns the transport to use now. lastHandshake is WireGuard's last handshake (zero
// if none); udpRx is the number of packets received over UDP so far.
func (f *fallback) step(now, lastHandshake time.Time, udpRx uint64) transportMode {
	if udpRx != f.rx {
		f.rx, f.lastRx = udpRx, now
	}
	if f.forced {
		f.mode = modeTCP
		return f.mode
	}
	switch f.mode {
	case modeUDP:
		// Handshake times have a resolution of one second.
		if (!lastHandshake.IsZero() && lastHandshake.After(f.since.Add(-time.Second))) || f.rx > f.rxAt {
			f.proven = true
		}
		if !f.proven {
			if now.Sub(f.since) >= udpFirstWait {
				f.enterTCP(now, false)
			}
			break
		}
		lastOK := f.since
		if lastHandshake.After(lastOK) {
			lastOK = lastHandshake
		}
		if f.lastRx.After(lastOK) {
			lastOK = f.lastRx
		}
		if now.Sub(lastOK) >= udpStaleAfter {
			relapse := f.fromProbe && now.Sub(f.since) < udpStaleAfter+relapseWindow
			f.fromProbe = false
			f.enterTCP(now, relapse)
		}
	case modeTCP:
		if !now.Before(f.nextProbe) {
			f.mode, f.since, f.rxAt = modeDual, now, f.rx
		}
	case modeDual:
		switch {
		case f.rx > f.rxAt:
			f.fromProbe = true
			f.enterUDP(now, true)
			f.lastRx = now
		case now.Sub(f.since) >= probeWindow:
			f.enterTCP(now, true)
		}
	}
	return f.mode
}

// awaitingProof reports whether the transport is UDP that has not been shown to work yet.
// An idle Edge sends nothing over UDP on its own, so the caller should start a WireGuard
// handshake: its response, over UDP, is the proof. Without it an idle tunnel on a working
// UDP path would fall back to TCP after udpFirstWait.
func (f *fallback) awaitingProof() bool {
	return !f.forced && f.mode == modeUDP && !f.proven
}
