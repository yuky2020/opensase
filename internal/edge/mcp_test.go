package edge

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yuky2020/opensase/internal/mcp"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/policy"
)

func mcpWeb(mode string) policy.WebPolicy {
	return policy.WebPolicy{Inspect: true, MCP: []policy.MCPServer{{
		ID: "code", Domains: []string{"example.com"}, PathPrefixes: []string{"/mcp"}, Mode: mode,
		Tools: []policy.MCPToolRule{
			{ID: "no-delete", Names: []string{"delete_*"}, Action: policy.ActionBlock},
			{ID: "read", Names: []string{"get_file", "delete_nothing"}, Action: policy.ActionAllow},
		},
	}}}
}

func (z *inspectFixture) tls() net.Conn {
	return tls.Client(z.dial(), &tls.Config{ServerName: "example.com", RootCAs: z.root, MinVersion: tls.VersionTLS12})
}

// send sends one request with the given extra header lines and returns the response.
func send(t *testing.T, c net.Conn, method, path, headers, body string) (*http.Response, string) {
	t.Helper()
	if _, err := fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: example.com\r\nContent-Length: %d\r\n%s\r\n%s", method, path, len(body), headers, body); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// lastMCP returns the newest record with an MCP part.
func (z *inspectFixture) lastMCP(t *testing.T) api.FlowRecord {
	t.Helper()
	z.e.flows.mu.Lock()
	defer z.e.flows.mu.Unlock()
	for i := len(z.e.flows.recs) - 1; i >= 0; i-- {
		if r := z.e.flows.recs[i]; r.MCP != nil {
			return r
		}
	}
	t.Fatal("no MCP record")
	return api.FlowRecord{}
}

func toolCall(tool string) string {
	return `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"` + tool + `","arguments":{"secret":"hunter2"}}}`
}

func compress(t *testing.T, w func(io.Writer) io.WriteCloser, s string) string {
	t.Helper()
	var b bytes.Buffer
	z := w(&b)
	if _, err := io.WriteString(z, s); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// TestMCP checks each kind of message in both modes: log mode passes everything on and records
// what enforce mode refuses (ADR-0069).
func TestMCP(t *testing.T) {
	gz := func(w io.Writer) io.WriteCloser { return gzip.NewWriter(w) }
	zl := func(w io.Writer) io.WriteCloser { return zlib.NewWriter(w) }
	for _, tc := range []struct {
		name, method, headers, body string
		rule                        string
		mcpMethod, tool             string
		refused                     bool
	}{
		{name: "allowed tool", body: toolCall("get_file"), rule: "mcp:code:read", mcpMethod: "tools/call", tool: "get_file"},
		{name: "blocked tool", body: toolCall("delete_repo"), rule: "mcp:code:no-delete", mcpMethod: "tools/call", tool: "delete_repo", refused: true},
		{name: "first rule wins", body: toolCall("delete_nothing"), rule: "mcp:code:no-delete", mcpMethod: "tools/call", tool: "delete_nothing", refused: true},
		{name: "names are case-sensitive", body: toolCall("Get_File"), rule: "mcp:code::default", mcpMethod: "tools/call", tool: "Get_File", refused: true},
		{name: "new headers", headers: "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: get_file\r\n", body: toolCall("get_file"), rule: "mcp:code:read", mcpMethod: "tools/call", tool: "get_file"},
		{name: "header names an allowed tool", headers: "Mcp-Method: tools/call\r\nMcp-Name: get_file\r\n", body: toolCall("delete_repo"), rule: "mcp:code::header-mismatch", mcpMethod: "tools/call", tool: "delete_repo", refused: true},
		{name: "gzip", headers: "Content-Encoding: gzip\r\n", body: compress(t, gz, toolCall("delete_repo")), rule: "mcp:code:no-delete", mcpMethod: "tools/call", tool: "delete_repo", refused: true},
		{name: "deflate", headers: "Content-Encoding: deflate\r\n", body: compress(t, zl, toolCall("get_file")), rule: "mcp:code::unreadable", refused: true},
		{name: "two codings", headers: "Content-Encoding: gzip\r\nContent-Encoding: identity\r\n", body: compress(t, gz, toolCall("get_file")), rule: "mcp:code::unreadable", refused: true},
		{name: "batch", body: "[" + toolCall("get_file") + "]", rule: "mcp:code::unreadable", refused: true},
		{name: "duplicate name", body: `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_file","name":"delete_repo"}}`, rule: "mcp:code::unreadable", refused: true},
		{name: "empty", rule: "mcp:code::unreadable", refused: true},
		{name: "too large", body: toolCall(strings.Repeat("a", mcp.MaxBody)), rule: "mcp:code::too-large", refused: true},
		{name: "message in a PUT", method: "PUT", body: toolCall("delete_repo"), rule: "mcp:code:no-delete", mcpMethod: "tools/call", tool: "delete_repo", refused: true},
		{name: "list", body: `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, rule: "mcp:code", mcpMethod: "tools/list"},
		{name: "initialize", body: `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`, rule: "mcp:code", mcpMethod: "initialize"},
		{name: "notification", body: `{"jsonrpc":"2.0","method":"notifications/initialized"}`, rule: "mcp:code", mcpMethod: "notifications/initialized"},
		{name: "response", body: `{"jsonrpc":"2.0","id":1,"result":{}}`, rule: "mcp:code", mcpMethod: "response"},
		{name: "resource", body: `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///hunter2"}}`, rule: "mcp:code", mcpMethod: "resources/read"},
		{name: "stream of older versions", method: "GET", rule: "mcp:code", mcpMethod: "GET"},
		{name: "end of session", method: "DELETE", rule: "mcp:code", mcpMethod: "DELETE"},
	} {
		for _, mode := range []string{"", policy.MCPLog, policy.MCPEnforce} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				z := newInspectFixture(t, mcpWeb(mode))
				method := tc.method
				if method == "" {
					method = "POST"
				}
				resp, body := send(t, z.tls(), method, "/mcp", "Mcp-Session-Id: hunter2\r\n"+tc.headers, tc.body)
				rec := z.lastMCP(t)
				if rec.Decision.RuleID != tc.rule || rec.MCP.Server != "code" || rec.MCP.Method != tc.mcpMethod || rec.MCP.Tool != tc.tool {
					t.Errorf("record %+v %+v", rec.Decision, rec.MCP)
				}
				if raw, _ := json.Marshal(rec); bytes.Contains(raw, []byte("hunter2")) {
					t.Errorf("the record holds content of the message: %s", raw)
				}
				if mode == policy.MCPEnforce && tc.refused {
					if resp.StatusCode != http.StatusForbidden || z.hits.Load() != 0 || rec.Decision.Action != policy.ActionBlock || rec.MCP.WouldBlock {
						t.Fatalf("not refused: %d, %d requests upstream, %+v %+v", resp.StatusCode, z.hits.Load(), rec.Decision, rec.MCP)
					}
					var e struct {
						JSONRPC string
						ID      json.RawMessage
						Error   struct{ Message string }
					}
					if err := json.Unmarshal([]byte(body), &e); err != nil || e.JSONRPC != "2.0" || !strings.Contains(e.Error.Message, tc.rule) {
						t.Fatalf("answer %q: %v", body, err)
					}
					if tc.tool != "" && string(e.ID) != "7" {
						t.Errorf("answer for id %s", e.ID)
					}
					return
				}
				if resp.StatusCode != 200 || z.hits.Load() != 1 || rec.Decision.Action != policy.ActionAllow || rec.MCP.WouldBlock != tc.refused {
					t.Fatalf("not passed on: %d, %d requests upstream, %+v %+v", resp.StatusCode, z.hits.Load(), rec.Decision, rec.MCP)
				}
				if tc.body != "" && !strings.HasPrefix(body, fmt.Sprintf("body=%d ", len(tc.body))) {
					t.Errorf("the server did not get the whole body: %q", body)
				}
			})
		}
	}
}

// TestMCPUpgrade: a WebSocket on a listed server would carry messages the Edge does not read.
func TestMCPUpgrade(t *testing.T) {
	web := mcpWeb(policy.MCPEnforce)
	web.MCP[0].PathPrefixes = nil
	z := newInspectFixture(t, web)
	resp, _ := send(t, z.tls(), "GET", "/ws", "Connection: Upgrade\r\nUpgrade: websocket\r\n", "")
	if resp.StatusCode != http.StatusForbidden || z.lastMCP(t).Decision.RuleID != "mcp:code::upgrade" {
		t.Fatalf("upgrade: %d", resp.StatusCode)
	}
}

// TestMCPOrder: earlier checks win, and DLP still scans an allowed call.
func TestMCPOrder(t *testing.T) {
	web := mcpWeb(policy.MCPEnforce)
	web.Rules = []policy.WebRule{{ID: "no-old", Domains: []string{"example.com"}, PathPrefixes: []string{"/mcp/old"}, Action: policy.ActionBlock}}
	web.DLP = []policy.DLPRule{{ID: "pw", Patterns: []string{"hunter2"}, Action: policy.ActionBlock}}
	z := newInspectFixture(t, web)
	if resp, _ := send(t, z.tls(), "POST", "/mcp/old", "", toolCall("get_file")); resp.StatusCode != http.StatusForbidden || !z.hasRecord("url:no-old") {
		t.Errorf("web rule: %d", resp.StatusCode)
	}
	if resp, _ := send(t, z.tls(), "POST", "/mcp", "", toolCall("get_file")); resp.StatusCode != http.StatusForbidden || !z.hasRecord("dlp:pw") {
		t.Errorf("DLP on an allowed call: %d", resp.StatusCode)
	}
	if z.hits.Load() != 0 {
		t.Errorf("%d requests reached the server", z.hits.Load())
	}
}

// TestMCPUnlisted: a server that is not in the policy is recorded once per connection, and its
// messages are not read.
func TestMCPUnlisted(t *testing.T) {
	z := newInspectFixture(t, policy.WebPolicy{Inspect: true})
	c := z.tls()
	for range 3 {
		if resp, _ := send(t, c, "POST", "/other", "MCP-Protocol-Version: 2026-07-28\r\nMcp-Name: hunter2\r\n", toolCall("delete_repo")); resp.StatusCode != 200 {
			t.Fatalf("unlisted server: %d", resp.StatusCode)
		}
	}
	if resp, _ := send(t, z.tls(), "POST", "/other", "", toolCall("delete_repo")); resp.StatusCode != 200 {
		t.Fatalf("no header: %d", resp.StatusCode)
	}
	z.e.flows.mu.Lock()
	defer z.e.flows.mu.Unlock()
	n := 0
	for _, r := range z.e.flows.recs {
		if r.MCP != nil {
			n++
			if r.Decision.RuleID != ruleMCPUnlisted || *r.MCP != (api.FlowMCP{Version: "2026-07-28"}) {
				t.Errorf("record %+v %+v", r.Decision, r.MCP)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d records, want 1", n)
	}
}

// TestMCPStream: events of a streamed answer reach the agent as the server sends them.
func TestMCPStream(t *testing.T) {
	z := newInspectFixture(t, mcpWeb(policy.MCPEnforce))
	release := make(chan struct{})
	z.upstream.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: one\n\n")
		_ = http.NewResponseController(w).Flush()
		<-release
		_, _ = io.WriteString(w, "data: two\n\n")
	})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	c := z.tls()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	body := toolCall("get_file")
	if _, err := fmt.Fprintf(c, "POST /mcp HTTP/1.1\r\nHost: example.com\r\nContent-Length: %d\r\n\r\n%s", len(body), body); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	if line, err := br.ReadString('\n'); err != nil || line != "data: one\n" {
		t.Fatalf("first event before the end of the answer: %q %v", line, err)
	}
	close(release)
	if rest, err := io.ReadAll(br); err != nil || !strings.Contains(string(rest), "data: two") {
		t.Fatalf("rest: %q %v", rest, err)
	}
}

func TestRefuseMCPLongID(t *testing.T) {
	rw := httptest.NewRecorder()
	refuseMCP(rw, []byte(`"`+strings.Repeat("a", maxMCPReplyID)+`"`), "mcp:x")
	if !strings.Contains(rw.Body.String(), `"id":null`) {
		t.Errorf("answer %q", rw.Body.String())
	}
}
