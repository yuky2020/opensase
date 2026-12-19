package node

import (
	"encoding/json"
	"errors"
	"math"
	"unicode/utf8"

	"github.com/yuky2020/opensase/internal/isolation"
)

// Viewport limits. The viewer asks for its size; the node clamps it.
const (
	MinViewport = 320
	MaxWidth    = 1920
	MaxHeight   = 1200
	// maxInputMessage bounds one message from the viewer.
	maxInputMessage = 1024
	maxKeyField     = 32
	maxText         = 8 // one key press produces at most a few characters
	maxWheel        = 10000
)

// Input is one message from the viewer to the isolated browser. Kind selects the fields that
// count:
//
//   - "mouse": Event (down, up, move, wheel), X, Y, Button (left, middle, right, none), Clicks,
//     DeltaX and DeltaY (wheel), Modifiers.
//   - "key": Event (down, up), Key, Code, Text (the characters a down produces), Modifiers.
//   - "nav": Action (back, forward, reload).
//   - "go": URL to open.
//   - "size": Width, Height of the viewer's view.
//   - "close": end the session.
type Input struct {
	Kind      string  `json:"t"`
	Event     string  `json:"e,omitempty"`
	X         float64 `json:"x,omitempty"`
	Y         float64 `json:"y,omitempty"`
	Button    string  `json:"b,omitempty"`
	Clicks    int64   `json:"c,omitempty"`
	DeltaX    float64 `json:"dx,omitempty"`
	DeltaY    float64 `json:"dy,omitempty"`
	Modifiers int64   `json:"m,omitempty"`
	Key       string  `json:"key,omitempty"`
	Code      string  `json:"code,omitempty"`
	Text      string  `json:"text,omitempty"`
	Action    string  `json:"a,omitempty"`
	URL       string  `json:"url,omitempty"`
	Width     int64   `json:"w,omitempty"`
	Height    int64   `json:"h,omitempty"`
}

// ErrBadInput is the error of a viewer message the node refuses.
var ErrBadInput = errors.New("isolation: bad input message")

// ParseInput decodes and validates one viewer message for a view of width x height. Clipboard
// and file transfer have no message kind: nothing but pointer, key, navigation and size input
// reaches the browser (ADR-0059).
func ParseInput(b []byte, width, height int64) (Input, error) {
	var in Input
	if len(b) > maxInputMessage || json.Unmarshal(b, &in) != nil {
		return Input{}, ErrBadInput
	}
	if in.Modifiers < 0 || in.Modifiers > 15 {
		return Input{}, ErrBadInput
	}
	switch in.Kind {
	case "mouse":
		switch in.Event {
		case "down", "up", "move", "wheel":
		default:
			return Input{}, ErrBadInput
		}
		switch in.Button {
		case "", "none", "left", "middle", "right":
		default:
			return Input{}, ErrBadInput
		}
		if !finite(in.X, in.Y, in.DeltaX, in.DeltaY) || in.X < 0 || in.Y < 0 || in.X >= float64(width) || in.Y >= float64(height) ||
			math.Abs(in.DeltaX) > maxWheel || math.Abs(in.DeltaY) > maxWheel || in.Clicks < 0 || in.Clicks > 3 {
			return Input{}, ErrBadInput
		}
	case "key":
		if in.Event != "down" && in.Event != "up" {
			return Input{}, ErrBadInput
		}
		if in.Key == "" || len(in.Key) > maxKeyField || len(in.Code) > maxKeyField ||
			!utf8.ValidString(in.Key) || !utf8.ValidString(in.Text) || utf8.RuneCountInString(in.Text) > maxText {
			return Input{}, ErrBadInput
		}
		if in.Event == "up" {
			in.Text = ""
		}
	case "nav":
		switch in.Action {
		case "back", "forward", "reload":
		default:
			return Input{}, ErrBadInput
		}
	case "go":
		if isolation.CheckTargetURL(in.URL) != nil {
			return Input{}, ErrBadInput
		}
	case "close":
	case "size":
		if in.Width < MinViewport || in.Height < MinViewport/2 || in.Width > 4*MaxWidth || in.Height > 4*MaxHeight {
			return Input{}, ErrBadInput
		}
		in.Width, in.Height = min(in.Width, MaxWidth), min(in.Height, MaxHeight)
	default:
		return Input{}, ErrBadInput
	}
	return in, nil
}

func finite(fs ...float64) bool {
	for _, f := range fs {
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return false
		}
	}
	return true
}
