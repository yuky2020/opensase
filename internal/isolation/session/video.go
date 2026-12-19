package session

import (
	"sync"
	"time"

	"github.com/pion/rtp"
	"github.com/pion/rtp/codecs"
	"github.com/pion/webrtc/v4"
)

const (
	vp8ClockRate = 90000
	rtpMTU       = 1200 // pion's outbound MTU
)

// VideoWriter packetizes VP8 frames onto the peer's track with RTP timestamps from the
// capture time. Frames are not sent at a fixed rate (FrameGate skips a still screen), so the
// timestamp gap must be the real gap: a fixed per-frame step would make the browser see
// frames arriving late after every pause and grow its jitter buffer.
type VideoWriter struct {
	track *webrtc.TrackLocalStaticRTP
	mu    sync.Mutex
	pk    rtp.Packetizer
	last  time.Time
}

// NewVideoWriter writes to track.
func NewVideoWriter(track *webrtc.TrackLocalStaticRTP) *VideoWriter {
	return &VideoWriter{
		track: track,
		// SSRC and payload type are set per binding by the track.
		pk: rtp.NewPacketizer(rtpMTU, 0, 0, &codecs.VP8Payloader{EnablePictureID: true}, rtp.NewRandomSequencer(), vp8ClockRate),
	}
}

// Write sends one encoded frame captured at at.
func (w *VideoWriter) Write(frame []byte, at time.Time) error {
	w.mu.Lock()
	if !w.last.IsZero() && at.After(w.last) {
		w.pk.SkipSamples(ticks(at.Sub(w.last)))
	}
	w.last = at
	pkts := w.pk.Packetize(frame, 0) // the timestamp advances before the next frame instead
	w.mu.Unlock()
	for _, p := range pkts {
		if err := w.track.WriteRTP(p); err != nil {
			return err
		}
	}
	return nil
}

// ticks converts d to 90 kHz clock ticks.
func ticks(d time.Duration) uint32 {
	return uint32(d * vp8ClockRate / time.Second) //nolint:gosec // G115: wraps like the RTP timestamp itself
}
