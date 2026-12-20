package session

// Encoder limits (ADR-0059): VP8 in real-time mode, 15 to 30 frames a second, at most
// 3 Mbit/s.
const (
	MinFPS         = 15
	MaxFPS         = 30
	MaxBitrateKbps = 3000
	minBitrateKbps = 300
	keyframeEvery  = 2 // seconds between forced keyframes
)

// EncoderParams are the VP8 encoder settings for one screen.
type EncoderParams struct {
	Width, Height int
	FPS           int
	BitrateKbps   int
	// KeyframeInterval is the most frames between two keyframes.
	KeyframeInterval int
}

// NewEncoderParams returns the settings for a w x h screen at fps: the frame rate clamped to
// [MinFPS, MaxFPS], dimensions made even (I420), and a bitrate of about 0.1 bit per pixel per
// frame within [300 kbit/s, MaxBitrateKbps].
func NewEncoderParams(w, h, fps int) EncoderParams {
	w = clamp(w, MinWidth, MaxWidth) &^ 1
	h = clamp(h, MinHeight, MaxHeight) &^ 1
	fps = clamp(fps, MinFPS, MaxFPS)
	kbps := w * h * fps / 10 / 1000
	return EncoderParams{Width: w, Height: h, FPS: fps, BitrateKbps: clamp(kbps, minBitrateKbps, MaxBitrateKbps),
		KeyframeInterval: fps * keyframeEvery}
}

// Adapt returns a bitrate for the estimate from congestion feedback (kbit/s, 0 = none),
// within the limits.
func (p EncoderParams) Adapt(estimateKbps int) int {
	if estimateKbps <= 0 {
		return p.BitrateKbps
	}
	return clamp(estimateKbps, minBitrateKbps, min(p.BitrateKbps, MaxBitrateKbps))
}
