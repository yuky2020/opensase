package mcp

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestParse(t *testing.T) {
	call := func(params string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":` + params + `}`
	}
	for _, tc := range []struct {
		name, body         string
		err                error
		id, method, target string
	}{
		{name: "tool call", body: call(`{"name":"delete_repo","arguments":{"name":"x"}}`), id: "1", method: "tools/call", target: "delete_repo"},
		{name: "escaped names", body: `{"jsonrpc":"2.0","id":"a","\u006dethod":"tools\/call","params":{"n\u0061me":"\u0064elete"}}`, id: `"a"`, method: "tools/call", target: "delete"},
		{name: "resource", body: `{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"file:///a"}}`, id: "2", method: "resources/read", target: "file:///a"},
		{name: "prompt", body: `{"jsonrpc":"2.0","id":2,"method":"prompts/get","params":{"name":"p"}}`, id: "2", method: "prompts/get", target: "p"},
		{name: "initialize", body: `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`, id: "0", method: "initialize"},
		{name: "list without params", body: `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, id: "3", method: "tools/list"},
		{name: "notification", body: `{"jsonrpc":"2.0","method":"notifications/initialized"}`, method: "notifications/initialized"},
		{name: "response", body: `{"jsonrpc":"2.0","id":4,"result":{}}`, id: "4"},
		{name: "case in arguments is free", body: call(`{"name":"t","arguments":{"Name":"x","NAME":"y"}}`), id: "1", method: "tools/call", target: "t"},
		{name: "spaces around", body: " \n" + call(`{"name":"t"}`) + "\r\n", id: "1", method: "tools/call", target: "t"},

		{name: "empty", body: "", err: ErrMalformed},
		{name: "batch", body: `[` + call(`{"name":"t"}`) + `]`, err: ErrBatch},
		{name: "two messages", body: call(`{"name":"t"}`) + call(`{"name":"u"}`), err: ErrMalformed},
		{name: "trailing bytes", body: call(`{"name":"t"}`) + "x", err: ErrMalformed},
		{name: "trailing NUL", body: call(`{"name":"t"}`) + "\x00", err: ErrMalformed},
		{name: "byte order mark", body: "\ufeff" + call(`{"name":"t"}`), err: ErrMalformed},
		{name: "comment", body: `/**/` + call(`{"name":"t"}`), err: ErrMalformed},
		{name: "duplicate method", body: `{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{"name":"t"}}`, err: ErrMalformed},
		{name: "duplicate method, escaped", body: `{"jsonrpc":"2.0","id":1,"method":"tools/list","\u006dethod":"tools/call"}`, err: ErrMalformed},
		{name: "duplicate tool", body: call(`{"name":"ok","name":"delete"}`), err: ErrMalformed},
		{name: "duplicate in arguments", body: call(`{"name":"t","arguments":{"a":[{"b":1,"b":2}]}}`), err: ErrMalformed},
		{name: "method in other case", body: `{"jsonrpc":"2.0","id":1,"method":"tools/list","Method":"tools/call"}`, err: ErrMalformed},
		{name: "tool in other case", body: call(`{"name":"ok","NAME":"delete"}`), err: ErrMalformed},
		{name: "params in other case, long s", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ok"},"param\u017f":{"name":"delete"}}`, err: ErrMalformed},
		{name: "invalid UTF-8", body: call("{\"name\":\"a\xff\"}"), err: ErrMalformed},
		{name: "lone surrogate", body: call(`{"name":"a\ud800"}`), err: ErrMalformed},
		{name: "no tool", body: call(`{}`), err: ErrMalformed},
		{name: "empty tool", body: call(`{"name":""}`), err: ErrMalformed},
		{name: "tool is a number", body: call(`{"name":1}`), err: ErrMalformed},
		{name: "params is an array", body: call(`["t"]`), err: ErrMalformed},
		{name: "params missing", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`, err: ErrMalformed},
		{name: "method is null", body: `{"jsonrpc":"2.0","id":1,"method":null}`, err: ErrMalformed},
		{name: "request and response", body: `{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`, err: ErrMalformed},
		{name: "id is an object", body: `{"jsonrpc":"2.0","id":{},"method":"ping"}`, err: ErrMalformed},
		{name: "version 1", body: `{"jsonrpc":"1.0","id":1,"method":"ping"}`, err: ErrMalformed},
		{name: "cut short", body: `{"jsonrpc":"2.0","id":1,"method":"ping"`, err: ErrMalformed},
		{name: "too deep", body: call(`{"name":"t","arguments":` + strings.Repeat("[", 20000) + strings.Repeat("]", 20000) + `}`), err: ErrMalformed},
		{name: "too large", body: call(`{"name":"t","arguments":"` + strings.Repeat("a", MaxBody) + `"}`), err: ErrTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Parse([]byte(tc.body))
			if tc.err != nil {
				if !errors.Is(err, tc.err) {
					t.Fatalf("Parse = %+v, %v; want %v", m, err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(m.ID) != tc.id || m.Method != tc.method || m.Name != tc.target {
				t.Errorf("Parse = %q %q %q; want %q %q %q", m.ID, m.Method, m.Name, tc.id, tc.method, tc.target)
			}
			if tool, ok := m.Tool(); ok != (tc.method == "tools/call") || ok && tool != tc.target {
				t.Errorf("Tool = %q %v", tool, ok)
			}
		})
	}
}

func TestCheckHeaders(t *testing.T) {
	b64 := func(s string) string { return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(s)) + "?=" }
	call := &Message{Method: "tools/call", Name: "caffè"}
	for _, tc := range []struct {
		name string
		msg  *Message
		h    http.Header
		ok   bool
	}{
		{"none (older version)", call, http.Header{}, true},
		{"both", call, http.Header{"Mcp-Method": {"tools/call"}, "Mcp-Name": {b64("caffè")}}, true},
		{"plain name", &Message{Method: "tools/call", Name: "t"}, http.Header{"Mcp-Name": {"t"}}, true},
		{"other method", call, http.Header{"Mcp-Method": {"tools/list"}}, false},
		{"method in other case", call, http.Header{"Mcp-Method": {"Tools/Call"}}, false},
		{"method twice", call, http.Header{"Mcp-Method": {"tools/call", "tools/call"}}, false},
		{"other name", call, http.Header{"Mcp-Name": {b64("the")}}, false},
		{"name twice", call, http.Header{"Mcp-Name": {b64("caffè"), "x"}}, false},
		{"bad base64", call, http.Header{"Mcp-Name": {"=?base64?!!?="}}, false},
		{"open base64", call, http.Header{"Mcp-Name": {"=?base64?dA=="}}, false},
		{"name without a target", &Message{Method: "ping"}, http.Header{"Mcp-Name": {"t"}}, false},
		{"empty name without a target", &Message{Method: "ping"}, http.Header{"Mcp-Name": {""}}, false},
	} {
		if err := CheckHeaders(tc.h, tc.msg); (err == nil) != tc.ok || err != nil && !errors.Is(err, ErrHeader) {
			t.Errorf("%s: CheckHeaders = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

func TestLogName(t *testing.T) {
	if got := LogName("a\n\x1b[31mb\u202e\u2028c"); got != "a[31mbc" {
		t.Errorf("LogName = %q", got)
	}
	if got := LogName(strings.Repeat("è", 500)); utf8.RuneCountInString(got) != 128 {
		t.Errorf("LogName keeps %d characters", utf8.RuneCountInString(got))
	}
}

// FuzzParse checks that a lenient parser (encoding/json v1: any case, last duplicate wins) sees
// the same method and tool as Parse in every message that Parse accepts.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"a":1}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","Name":"u"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping","\u004dethod":"tools/call"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":"x","result":{}}`,
		`[]`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		m, err := Parse(body)
		if err != nil {
			return
		}
		var v struct {
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(body, &v); err != nil {
			t.Fatalf("lenient parser refuses an accepted message: %v", err)
		}
		if v.Method != m.Method {
			t.Fatalf("method %q, lenient parser reads %q", m.Method, v.Method)
		}
		if tool, ok := m.Tool(); ok {
			var p struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(v.Params, &p); err != nil || p.Name != tool {
				t.Fatalf("tool %q, lenient parser reads %q (%v)", tool, p.Name, err)
			}
		}
	})
}

// BenchmarkParse measures the bodies that cost the most: they come from the network.
func BenchmarkParse(b *testing.B) {
	const head, tail = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":`, `}}`
	var names strings.Builder
	for i := 0; names.Len() < MaxBody-200; i++ {
		fmt.Fprintf(&names, `"%x":0,`, i)
	}
	for name, args := range map[string]string{
		"small":      `{"a":1}`,
		"string":     `"` + strings.Repeat("a", MaxBody-200) + `"`,
		"escapes":    `"` + strings.Repeat(`\u0061`, (MaxBody-200)/6) + `"`,
		"many names": `{` + strings.TrimSuffix(names.String(), ",") + `}`,
		"objects":    `[` + strings.Repeat(`{"a":0},`, (MaxBody-200)/8) + `0]`,
	} {
		body := []byte(head + args + tail)
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Parse(body); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
