// Package session is the helper that runs inside an isolation session container (ADR-0059):
// it streams the remote browser's screen to the viewer over WebRTC, injects the viewer's input
// and carries the browser's connections to the node agent. The parts in this file set are
// plain Go; screen capture, VP8 encoding and input injection need cgo and the build tag
// isolationsession.
package session

import (
	"encoding/json"
	"math"
	"unicode/utf8"
)

// Input limits.
const (
	MaxPaste       = 64 << 10 // bytes of pasted text
	maxWheelClicks = 10
	wheelStep      = 100 // pixels of delta per wheel click
	MinWidth       = 320
	MaxWidth       = 3840
	MinHeight      = 240
	MaxHeight      = 2160
)

// Kind is the kind of an input action.
type Kind uint8

// Input kinds.
const (
	Move Kind = iota + 1
	ButtonDown
	ButtonUp
	Wheel
	Key
	Paste
	Resize
)

// Action is one validated input action, in screen pixels.
type Action struct {
	Kind   Kind
	X, Y   int
	Button int // X button: 1 left, 2 middle, 3 right
	// Clicks is the number of wheel clicks (positive: down or right).
	ClicksX, ClicksY int
	Keysym           uint32
	Down             bool
	Text             string // Paste: printable text only
	W, H             int    // Resize
}

// message is the viewer's wire format (viewer.js).
type message struct {
	T  string   `json:"t"`
	X  *float64 `json:"x"`
	Y  *float64 `json:"y"`
	B  int      `json:"b"`
	DX float64  `json:"dx"`
	DY float64  `json:"dy"`
	D  bool     `json:"d"`
	K  string   `json:"k"`
	C  string   `json:"c"`
	M  int      `json:"m"`
	S  string   `json:"s"`
	W  int      `json:"w"`
	H  int      `json:"h"`
}

// Parse validates one viewer message for a screen of w x h pixels. ok is false for anything
// unknown, malformed or not allowed; such messages are dropped.
func Parse(raw []byte, w, h int) (Action, bool) {
	var m message
	if len(raw) > MaxPaste+1024 || json.Unmarshal(raw, &m) != nil {
		return Action{}, false
	}
	switch m.T {
	case "move", "down", "up", "wheel":
		x, y, ok := scale(m.X, m.Y, w, h)
		if !ok {
			return Action{}, false
		}
		a := Action{X: x, Y: y}
		switch m.T {
		case "move":
			a.Kind = Move
		case "down", "up":
			b, ok := button(m.B)
			if !ok {
				return Action{}, false
			}
			a.Kind, a.Button = ButtonDown, b
			if m.T == "up" {
				a.Kind = ButtonUp
			}
		case "wheel":
			a.Kind, a.ClicksX, a.ClicksY = Wheel, clicks(m.DX), clicks(m.DY)
			if a.ClicksX == 0 && a.ClicksY == 0 {
				return Action{}, false
			}
		}
		return a, true
	case "key":
		sym, ok := Keysym(m.K, m.M)
		if !ok {
			return Action{}, false
		}
		return Action{Kind: Key, Keysym: sym, Down: m.D}, true
	case "paste":
		s := printable(m.S)
		if s == "" {
			return Action{}, false
		}
		return Action{Kind: Paste, Text: s}, true
	case "size":
		return Action{Kind: Resize, W: clamp(m.W, MinWidth, MaxWidth), H: clamp(m.H, MinHeight, MaxHeight)}, true
	}
	return Action{}, false
}

// scale maps fractions of the picture to pixels, clamped to the screen.
func scale(fx, fy *float64, w, h int) (int, int, bool) {
	if fx == nil || fy == nil || math.IsNaN(*fx) || math.IsNaN(*fy) || w <= 0 || h <= 0 {
		return 0, 0, false
	}
	x := int(math.Round(clampF(*fx) * float64(w-1)))
	y := int(math.Round(clampF(*fy) * float64(h-1)))
	return x, y, true
}

func clampF(v float64) float64 { return math.Min(1, math.Max(0, v)) }

func clamp(v, lo, hi int) int { return min(hi, max(lo, v)) }

// button maps a DOM button (0 left, 1 middle, 2 right) to an X button.
func button(b int) (int, bool) {
	switch b {
	case 0:
		return 1, true
	case 1:
		return 2, true
	case 2:
		return 3, true
	}
	return 0, false
}

func clicks(delta float64) int {
	if math.IsNaN(delta) || delta == 0 {
		return 0
	}
	n := int(math.Ceil(math.Abs(delta) / wheelStep))
	n = min(n, maxWheelClicks)
	if delta < 0 {
		return -n
	}
	return n
}

// printable keeps the first MaxPaste bytes of s, dropping control characters other than tab
// and newline and any invalid UTF-8.
func printable(s string) string {
	if len(s) > MaxPaste {
		s = s[:MaxPaste]
	}
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r == utf8.RuneError || (r < 0x20 && r != '\t' && r != '\n') || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			continue
		}
		out = append(out, r)
	}
	return string(out)
}

// Modifier bits of the viewer's m field.
const (
	modShift = 1 << iota
	modCtrl
	modAlt
	modMeta
)

// namedKeys maps DOM key names to X keysyms. Keys not listed (Meta, OS, ContextMenu, media
// keys, F13 and above...) are not allowed.
var namedKeys = map[string]uint32{
	"Enter": 0xff0d, "Tab": 0xff09, "Backspace": 0xff08, "Escape": 0xff1b, "Delete": 0xffff,
	"Insert": 0xff63, "Home": 0xff50, "End": 0xff57, "PageUp": 0xff55, "PageDown": 0xff56,
	"ArrowLeft": 0xff51, "ArrowUp": 0xff52, "ArrowRight": 0xff53, "ArrowDown": 0xff54,
	"Shift": 0xffe1, "Control": 0xffe3, "Alt": 0xffe9, "CapsLock": 0xffe5,
	"F1": 0xffbe, "F2": 0xffbf, "F3": 0xffc0, "F4": 0xffc1, "F5": 0xffc2, "F6": 0xffc3,
	"F7": 0xffc4, "F8": 0xffc5, "F9": 0xffc6, "F10": 0xffc7, "F11": 0xffc8, "F12": 0xffc9,
	" ": 0x20,
}

// Keysym returns the X keysym for a DOM key value with modifiers mods, or false when the key
// is not allowed: Meta/Super, unknown names, control characters, and any key with Meta or
// with both Ctrl and Alt held (VT switching, desktop shortcuts).
func Keysym(k string, mods int) (uint32, bool) {
	if mods&modMeta != 0 || (mods&modCtrl != 0 && mods&modAlt != 0) {
		return 0, false
	}
	if sym, ok := namedKeys[k]; ok {
		return sym, true
	}
	r, size := utf8.DecodeRuneInString(k)
	if size == 0 || size != len(k) || r == utf8.RuneError {
		return 0, false
	}
	switch {
	case r >= 0x20 && r <= 0x7e, r >= 0xa0 && r <= 0xff:
		return uint32(r), true // Latin-1 keysyms are the code points
	case r > 0xff && r <= 0x10ffff && r != 0xfffe && r != 0xffff:
		return 0x01000000 | uint32(r), true // Unicode keysyms
	}
	return 0, false
}
