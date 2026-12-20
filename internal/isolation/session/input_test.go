package session

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	const w, h = 1281, 721
	cases := []struct {
		name string
		raw  string
		ok   bool
		want Action
	}{
		{"move", `{"t":"move","x":0.5,"y":0.5}`, true, Action{Kind: Move, X: 640, Y: 360}},
		{"move clamped", `{"t":"move","x":-3,"y":9}`, true, Action{Kind: Move, X: 0, Y: 720}},
		{"move without y", `{"t":"move","x":0.5}`, false, Action{}},
		{"left down", `{"t":"down","x":0,"y":0,"b":0,"m":0}`, true, Action{Kind: ButtonDown, Button: 1}},
		{"right up", `{"t":"up","x":1,"y":1,"b":2}`, true, Action{Kind: ButtonUp, X: 1280, Y: 720, Button: 3}},
		{"back button", `{"t":"down","x":0,"y":0,"b":3}`, false, Action{}},
		{"wheel down", `{"t":"wheel","x":0,"y":0,"dx":0,"dy":120}`, true, Action{Kind: Wheel, ClicksY: 2}},
		{"wheel huge", `{"t":"wheel","x":0,"y":0,"dx":-100000,"dy":0}`, true, Action{Kind: Wheel, ClicksX: -10}},
		{"wheel zero", `{"t":"wheel","x":0,"y":0,"dx":0,"dy":0}`, false, Action{}},
		{"key a", `{"t":"key","d":true,"k":"a","c":"KeyA","m":0}`, true, Action{Kind: Key, Keysym: 'a', Down: true}},
		{"key enter up", `{"t":"key","d":false,"k":"Enter"}`, true, Action{Kind: Key, Keysym: 0xff0d}},
		{"ctrl+c", `{"t":"key","d":true,"k":"c","m":2}`, true, Action{Kind: Key, Keysym: 'c', Down: true}},
		{"euro", `{"t":"key","d":true,"k":"€"}`, true, Action{Kind: Key, Keysym: 0x010020ac, Down: true}},
		{"super", `{"t":"key","d":true,"k":"Meta"}`, false, Action{}},
		{"meta+l", `{"t":"key","d":true,"k":"l","m":8}`, false, Action{}},
		{"ctrl+alt+f1", `{"t":"key","d":true,"k":"F1","m":6}`, false, Action{}},
		{"ctrl+alt+delete", `{"t":"key","d":true,"k":"Delete","m":6}`, false, Action{}},
		{"f13", `{"t":"key","d":true,"k":"F13"}`, false, Action{}},
		{"two chars", `{"t":"key","d":true,"k":"ab"}`, false, Action{}},
		{"control char", `{"t":"key","d":true,"k":"\u0007"}`, false, Action{}},
		{"paste", `{"t":"paste","s":"hi\u0007\tthere\n"}`, true, Action{Kind: Paste, Text: "hi\tthere\n"}},
		{"paste only controls", `{"t":"paste","s":"\u0001\u0002"}`, false, Action{}},
		{"size clamped", `{"t":"size","w":10,"h":99999}`, true, Action{Kind: Resize, W: MinWidth, H: MaxHeight}},
		{"unknown", `{"t":"exec","s":"sh"}`, false, Action{}},
		{"not json", `move`, false, Action{}},
	}
	for _, tc := range cases {
		got, ok := Parse([]byte(tc.raw), w, h)
		if ok != tc.ok || got != tc.want {
			t.Errorf("%s: Parse = %+v %v, want %+v %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParsePasteCap(t *testing.T) {
	long := strings.Repeat("x", MaxPaste+500)
	a, ok := Parse([]byte(`{"t":"paste","s":"`+long+`"}`), 100, 100)
	if !ok || len(a.Text) != MaxPaste {
		t.Fatalf("paste of %d bytes: %v len %d", len(long), ok, len(a.Text))
	}
	if _, ok := Parse([]byte(`{"t":"paste","s":"`+strings.Repeat("x", 2*MaxPaste)+`"}`), 100, 100); ok {
		t.Fatal("oversized message accepted")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"t":"move","x":0.5,"y":0.5}`))
	f.Add([]byte(`{"t":"key","d":true,"k":"a"}`))
	f.Add([]byte(`{"t":"paste","s":"x"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		a, ok := Parse(raw, 1280, 720)
		if !ok {
			return
		}
		if a.X < 0 || a.X >= 1280 || a.Y < 0 || a.Y >= 720 || len(a.Text) > MaxPaste {
			t.Fatalf("out of bounds: %+v", a)
		}
		if a.Kind == Key && (a.Keysym == 0xffeb || a.Keysym == 0xffe7) {
			t.Fatalf("super or meta key allowed: %+v", a)
		}
	})
}
