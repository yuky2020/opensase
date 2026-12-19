package session

import "testing"

func TestEncoderParams(t *testing.T) {
	cases := []struct {
		w, h, fps int
		want      EncoderParams
	}{
		{1280, 720, 30, EncoderParams{Width: 1280, Height: 720, FPS: 30, BitrateKbps: 2764, KeyframeInterval: 60}},
		{1921, 1081, 60, EncoderParams{Width: 1920, Height: 1080, FPS: 30, BitrateKbps: 3000, KeyframeInterval: 60}},
		{100, 100, 1, EncoderParams{Width: 320, Height: 240, FPS: 15, BitrateKbps: 300, KeyframeInterval: 30}},
		{9999, 9999, 20, EncoderParams{Width: 3840, Height: 2160, FPS: 20, BitrateKbps: 3000, KeyframeInterval: 40}},
	}
	for _, tc := range cases {
		if got := NewEncoderParams(tc.w, tc.h, tc.fps); got != tc.want {
			t.Errorf("NewEncoderParams(%d, %d, %d) = %+v, want %+v", tc.w, tc.h, tc.fps, got, tc.want)
		}
	}
	p := NewEncoderParams(1280, 720, 30)
	for est, want := range map[int]int{0: 2764, 100: 300, 1500: 1500, 9000: 2764} {
		if got := p.Adapt(est); got != want {
			t.Errorf("Adapt(%d) = %d, want %d", est, got, want)
		}
	}
}
