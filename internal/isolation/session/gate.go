package session

import (
	"hash/maphash"
	"time"
)

// Defaults for FrameGate.
const (
	// settleFrames are encoded after the last change, so the encoder refines the picture of a
	// page that stopped moving.
	settleFrames = 3
	// keepalive is the longest gap between frames on a still screen.
	keepalive = time.Second
)

// FrameGate decides which captured frames to encode: a still screen is not encoded again
// (no CPU, no bandwidth) except for a few frames that let the quality settle, one frame per
// keepalive interval, and requested keyframes. Not safe for concurrent use.
type FrameGate struct {
	seed  maphash.Seed
	prev  uint64
	have  bool
	quiet int       // frames since the last change
	last  time.Time // last frame encoded
}

// NewFrameGate returns a gate that encodes the first frame.
func NewFrameGate() *FrameGate { return &FrameGate{seed: maphash.MakeSeed()} }

// Want reports whether the frame y, u, v captured at now should be encoded. force is a
// keyframe request.
func (g *FrameGate) Want(y, u, v []byte, force bool, now time.Time) bool {
	var h maphash.Hash
	h.SetSeed(g.seed)
	_, _ = h.Write(y)
	_, _ = h.Write(u)
	_, _ = h.Write(v)
	sum := h.Sum64()
	if !g.have || sum != g.prev {
		g.prev, g.have, g.quiet = sum, true, 0
	} else {
		g.quiet++
	}
	if force || g.quiet < settleFrames || now.Sub(g.last) >= keepalive {
		g.last = now
		return true
	}
	return false
}
