package edge

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/yuky2020/opensase/internal/mcp"
	"github.com/yuky2020/opensase/pkg/api"
	"github.com/yuky2020/opensase/pkg/dlp"
	"github.com/yuky2020/opensase/pkg/policy"
)

// Control of AI agent tools on the inspected path (ADR-0069).

const (
	ruleMCPUnlisted = "mcp:unlisted"

	// Reasons that take the place of a tool rule in "mcp:<server>::<reason>". The empty part
	// keeps them apart from rule IDs, which have no colon.
	mcpDefault    = ":default"
	mcpUnreadable = ":unreadable"
	mcpTooLarge   = ":too-large"
	mcpHeader     = ":header-mismatch"
	mcpUpgrade    = ":upgrade"

	maxMCPVersion = 32
	maxMCPReplyID = 256 // a longer request ID is not repeated in the refusal
)

// checkMCP applies the MCP rules to r and reports whether it may go on. In log mode it always
// does. On a refusal it has written the answer.
func (w *webFlow) checkMCP(rw http.ResponseWriter, r *http.Request) bool {
	srv := w.c.MCPServer(w.host, r.URL.Path)
	version := mcp.LogName(r.Header.Get(mcp.HeaderVersion))
	if len(version) > maxMCPVersion {
		version = ""
	}
	if srv == nil {
		// Discovery only: once per connection, whatever the number of messages.
		if r.Header.Get(mcp.HeaderVersion) != "" {
			w.mcpSeen.Do(func() {
				w.recordMCP(policy.ActionAllow, ruleMCPUnlisted, &api.FlowMCP{Version: version})
			})
		}
		return true
	}
	rec := &api.FlowMCP{Server: srv.ID, Version: version}
	act, reason, id := w.decideMCP(srv, r, rec)
	rule := "mcp:" + srv.ID
	if reason != "" {
		rule += ":" + reason
	}
	if act == policy.ActionBlock && !srv.Enforce {
		act, rec.WouldBlock = policy.ActionAllow, true
	}
	w.recordMCP(act, rule, rec)
	if act != policy.ActionBlock {
		return true
	}
	refuseMCP(rw, id, rule)
	return false
}

// decideMCP reads the message in r, fills rec and returns the action, what decided it and the
// request ID. The body stays readable for the next checks.
func (w *webFlow) decideMCP(srv *policy.MCPTarget, r *http.Request, rec *api.FlowMCP) (policy.Action, string, []byte) {
	if r.Header.Get("Upgrade") != "" || r.Method == http.MethodConnect {
		return policy.ActionBlock, mcpUpgrade, nil
	}
	// Only a POST carries a message, but a server may not check the method: any body counts.
	if r.Method != http.MethodPost && r.ContentLength == 0 {
		rec.Method = mcp.LogName(r.Method)
		return policy.ActionAllow, "", nil
	}
	body, complete, err := peekBody(r, mcp.MaxBody)
	if err != nil {
		return policy.ActionBlock, mcpUnreadable, nil
	}
	if !complete {
		return policy.ActionBlock, mcpTooLarge, nil
	}
	if body, complete = decodeMCP(r.Header, body); !complete {
		return policy.ActionBlock, mcpUnreadable, nil
	}
	m, err := mcp.Parse(body)
	if err != nil {
		return policy.ActionBlock, mcpUnreadable, nil
	}
	rec.Method = mcp.LogName(m.Method)
	if m.Method == "" {
		rec.Method = "response"
	}
	tool, isCall := m.Tool()
	if isCall {
		rec.Tool = mcp.LogName(tool)
	}
	if mcp.CheckHeaders(r.Header, m) != nil {
		return policy.ActionBlock, mcpHeader, m.ID
	}
	if !isCall {
		return policy.ActionAllow, "", m.ID
	}
	act, rule := srv.Decide(tool)
	if rule == "" {
		rule = mcpDefault
	}
	return act, rule, m.ID
}

// decodeMCP undoes the Content-Encoding. "deflate" is refused, because servers disagree on
// whether it has a zlib header, and so are several codings.
func decodeMCP(h http.Header, body []byte) ([]byte, bool) {
	enc := h.Values("Content-Encoding")
	if len(enc) == 0 {
		return body, true
	}
	if len(enc) > 1 || strings.EqualFold(strings.TrimSpace(enc[0]), "deflate") {
		return nil, false
	}
	return dlp.Decode(enc[0], body)
}

// peekBody returns up to limit bytes of r's body and puts them back. complete is false when
// there is more.
func peekBody(r *http.Request, limit int) (head []byte, complete bool, err error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, true, nil
	}
	head, err = io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), r.Body), r.Body}
	return head, len(head) <= limit, err
}

func (w *webFlow) recordMCP(act policy.Action, rule string, m *api.FlowMCP) {
	rec := w.flowRecord(time.Now(), act, rule)
	rec.MCP = m
	w.e.flows.add(rec)
}

// refuseMCP answers with a JSON-RPC error, which an MCP client can show; the block page is HTML.
func refuseMCP(rw http.ResponseWriter, id []byte, rule string) {
	if len(id) == 0 || len(id) > maxMCPReplyID {
		id = []byte("null")
	}
	type rpcError struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	b, err := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   rpcError        `json:"error"`
	}{"2.0", id, rpcError{-32000, "blocked by your organisation's policy (rule " + rule + ")"}})
	if err != nil {
		rw.WriteHeader(http.StatusForbidden)
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	rw.Header().Set("Cache-Control", "no-store")
	rw.WriteHeader(http.StatusForbidden)
	_, _ = rw.Write(b)
}
