// Package mcp reads Model Context Protocol messages for the Edge's tool rules (ADR-0065).
//
// The Edge decides on what it reads here, and the MCP server then reads the same bytes with its
// own parser. A body that two parsers could read differently is therefore an error, not a guess.
package mcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxBody is the largest message Parse accepts.
const MaxBody = 1 << 20

// Request headers of MCP 2026-07-28 and later.
const (
	HeaderVersion = "MCP-Protocol-Version"
	HeaderMethod  = "Mcp-Method"
	HeaderName    = "Mcp-Name"
)

// MethodToolsCall is the method that runs a tool.
const MethodToolsCall = "tools/call"

var (
	ErrTooLarge  = errors.New("mcp: message too large")
	ErrBatch     = errors.New("mcp: JSON-RPC batch")
	ErrMalformed = errors.New("mcp: malformed message")
	ErrHeader    = errors.New("mcp: header does not match the body")
)

// Message is one JSON-RPC message sent by an MCP client.
type Message struct {
	// ID is the raw JSON id (string, number or null); nil in a notification.
	ID jsontext.Value
	// Method is empty in a response to a request of the server (versions up to 2025-11-25).
	Method string
	// Name is what Mcp-Name repeats: the tool of tools/call, the prompt of prompts/get or the
	// URI of resources/read. A URI can be sensitive: do not log it.
	Name string
}

// Tool returns the tool that the message calls.
func (m *Message) Tool() (string, bool) {
	return m.Name, m.Method == MethodToolsCall
}

// nameMember is the member of params that names the target of a method.
func nameMember(method string) string {
	switch method {
	case MethodToolsCall, "prompts/get":
		return "name"
	case "resources/read":
		return "uri"
	}
	return ""
}

// Parse reads the body of a POST: exactly one JSON-RPC 2.0 object. Duplicate member names and
// invalid UTF-8 are refused at any depth. So are members that differ from a member used here only
// by case, because some JSON parsers would accept them in its place.
func Parse(body []byte) (*Message, error) {
	if len(body) > MaxBody {
		return nil, ErrTooLarge
	}
	dec := jsontext.NewDecoder(bytes.NewReader(body))
	if dec.PeekKind() == '[' {
		return nil, ErrBatch
	}
	top, err := members(dec, "jsonrpc", "id", "method", "params", "result", "error")
	if err != nil {
		return nil, err
	}
	if _, err := dec.ReadToken(); err != io.EOF {
		return nil, fmt.Errorf("%w: data after the message", ErrMalformed)
	}
	if v, ok := str(top["jsonrpc"]); !ok || v != "2.0" {
		return nil, fmt.Errorf("%w: not JSON-RPC 2.0", ErrMalformed)
	}
	m := &Message{ID: top["id"]}
	if m.ID != nil {
		switch m.ID.Kind() {
		case '"', '0', 'n':
		default:
			return nil, fmt.Errorf("%w: id", ErrMalformed)
		}
	}
	_, hasResult := top["result"]
	_, hasError := top["error"]
	method, hasMethod := top["method"]
	if !hasMethod {
		if hasResult == hasError || m.ID == nil {
			return nil, fmt.Errorf("%w: neither a request nor a response", ErrMalformed)
		}
		return m, nil
	}
	var ok bool
	if m.Method, ok = str(method); !ok || m.Method == "" || hasResult || hasError {
		return nil, fmt.Errorf("%w: method", ErrMalformed)
	}
	member := nameMember(m.Method)
	if member == "" {
		return m, nil
	}
	params, err := members(jsontext.NewDecoder(bytes.NewReader(top["params"])), member)
	if err != nil {
		return nil, err
	}
	if m.Name, ok = str(params[member]); !ok || m.Name == "" {
		return nil, fmt.Errorf("%w: params.%s", ErrMalformed, member)
	}
	return m, nil
}

// members reads one JSON object and returns the raw values of the wanted members.
func members(dec *jsontext.Decoder, want ...string) (map[string]jsontext.Value, error) {
	if dec.PeekKind() != '{' {
		return nil, fmt.Errorf("%w: not an object", ErrMalformed)
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	out := make(map[string]jsontext.Value, len(want))
	for dec.PeekKind() != '}' {
		tok, err := dec.ReadToken()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
		}
		name := tok.String()
		val, err := dec.ReadValue()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
		}
		for _, w := range want {
			if name == w {
				out[w] = val.Clone()
			} else if strings.EqualFold(name, w) {
				return nil, fmt.Errorf("%w: member differs from %q only by case", ErrMalformed, w)
			}
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return out, nil
}

// str decodes a JSON string value.
func str(v jsontext.Value) (string, bool) {
	if v.Kind() != '"' {
		return "", false
	}
	b, err := jsontext.AppendUnquote(nil, v)
	return string(b), err == nil
}

// CheckHeaders compares Mcp-Method and Mcp-Name, when present, with the body. Versions before
// 2026-07-28 do not have them, so a missing header is not an error.
func CheckHeaders(h http.Header, m *Message) error {
	if v := h.Values(HeaderMethod); len(v) > 1 || len(v) == 1 && v[0] != m.Method {
		return fmt.Errorf("%w: %s", ErrHeader, HeaderMethod)
	}
	v := h.Values(HeaderName)
	if len(v) == 0 {
		return nil
	}
	if len(v) == 1 {
		if name, ok := decodeName(v[0]); ok && name == m.Name && name != "" {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrHeader, HeaderName)
}

// decodeName decodes the =?base64?...?= form of Mcp-Name.
func decodeName(s string) (string, bool) {
	enc, ok := strings.CutPrefix(s, "=?base64?")
	if !ok {
		return s, true
	}
	if enc, ok = strings.CutSuffix(enc, "?="); !ok {
		return "", false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(enc)
	return string(b), err == nil && utf8.Valid(b)
}

// LogName makes a tool name from the wire safe to log: no control or invisible formatting
// characters, at most 128 characters.
func LogName(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == 128 {
			break
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			continue
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
