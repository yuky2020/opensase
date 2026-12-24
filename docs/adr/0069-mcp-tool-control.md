# ADR-0069: Control of AI agent tools (MCP)

Status: Accepted (2026-12-24), with the recommended option of each open decision and the contract
changes below. Built in the steps of the rollout section. Builds on [ADR-0018](0018-tls-inspection.md) (TLS inspection),
[ADR-0057](0057-remote-browser-isolation.md) (read-only browsing) and
[ADR-0013](0013-ztna-connector.md) (private apps).

## Context

AI agents call tools on remote servers with the Model Context Protocol (MCP) over HTTP. Today the
Edge sees one `POST` to one path, so `WebRule` (host, method, path) cannot tell a tool that reads
from one that deletes.

The MCP HTTP transport differs across protocol versions:

- **MCP `2026-07-28`.** Each JSON-RPC request or notification is its own `POST` to a single
  endpoint. Requests must carry the headers `MCP-Protocol-Version` and `Mcp-Method`. Calls to
  `tools/call`, `resources/read` and `prompts/get` also carry `Mcp-Name`, which can be encoded as
  `=?base64?...?=`. Header values are case-sensitive. A server that processes the body must refuse
  a request whose headers and body differ (HTTP 400, error `-32020`). The protocol is stateless:
  `initialize`, sessions and the `GET` stream are gone. Answers can be SSE streams.
- **MCP `2025-03-26` to `2025-11-25`.** These versions have no `Mcp-Method` or `Mcp-Name`. They
  use `initialize`, `Mcp-Session-Id`, `GET` and `DELETE`, so only the body names the tool. Version
  `2025-03-26` also allows JSON-RPC batches (arrays).
- **MCP `2024-11-05`.** HTTP+SSE is deprecated.

Tool annotations (such as read-only hints) come from the server and are untrusted. Server names
are not unique, so rules identify servers by host.

## Decision

### Policy and request path

A new optional list `web.mcp` is added to `WebPolicy` in the tenant policy and copied into every
signed Policy Snapshot like the rest of `web`. It requires `web.inspect`
([ADR-0018](0018-tls-inspection.md)), checked by `policy.Compile`.

Each MCP server entry holds:

- `id`, `domains` (same syntax as `WebRule`) and optional `pathPrefixes`;
- `mode`: `"log"` (record what enforcement would have done, change nothing) or `"enforce"` (apply
  the verdict);
- `default`: action (`"allow"` or `"block"`) for tools that match no rule;
- `tools`: an ordered list of tool rules with tool names (exact or with a trailing `*`) and an
  action (`"allow"` or `"block"`). First match wins. Matching is case-sensitive.

```text
WebDecide -> category URL -> isolation -> read-only -> MCP -> DLP / malware -> upstream
```

In `internal/edge/inspect.go`, the MCP check sits in `webFlow.handle` after `WebDecide`, category
URL checks, isolation and read-only browsing, and before `scanBody` (DLP and malware upload
checks). An MCP rule can only restrict; it never allows what an earlier check blocked. DLP
([ADR-0019](0019-dlp-request-bodies.md)) and malware checks
([ADR-0020](0020-malware-scanning.md)) still run on allowed calls.

### Detection and strict parsing

Traffic to a listed server (matching host and optional path prefix) is always treated as MCP.
Elsewhere on the inspected path, a request carrying the `MCP-Protocol-Version` header is only
recorded as an unlisted MCP server, so that the admin discovers servers in use. That discovery
misses older or non-conforming MCP clients and says nothing about safety.

The body decides, not the headers. For a listed server, the Edge reads the `POST` body up to 1 MiB
for the MCP parse and replays the bytes onto the request body so `scanBody` and upstream
forwarding still receive them. The DLP scan limit (8 MiB in `internal/edge/inspect.go`) stays as
it is. If `Content-Encoding` is present, the Edge decodes it within the same 1 MiB bound.

The Edge parses the body strictly: one JSON object, duplicate member names refused, case-sensitive
member names, and no trailing data. If the Edge and the server read the same bytes differently, a
blocked tool gets through. Go 1.27 (used in `go.mod`) has `encoding/json/v2` and `jsontext`, which
fit this; the v1 package matches names without case and accepts duplicates.

When `Mcp-Method` or `Mcp-Name` is present, it must equal the body after decoding (including
`=?base64?...?=` decoding of `Mcp-Name`), otherwise the request is refused.

In `enforce` mode, the Edge fails closed and refuses:

- a body that does not parse strictly, is larger than 1 MiB, or has a `Content-Encoding` the Edge
  cannot decode;
- a JSON-RPC batch (array);
- a header/body mismatch;
- a WebSocket upgrade.

In `log` mode, all of these pass and are recorded with `wouldBlock: true`.

### Enforcement and responses

Tool rules apply to `tools/call`. Other methods (`initialize`, `tools/list`, notifications, `ping`,
resources, prompts, and `GET` and `DELETE` of older versions) pass in the first version and are
recorded. `tools/list` is not rewritten: the AI agent may see a tool that it cannot call.

A blocked call gets HTTP 403 with a JSON-RPC error containing the request's `id` and a short
message with the rule ID, not the HTML block page. Responses stream through as today; the Edge
must not buffer SSE. In `internal/edge/inspect.go`, `fileDownload` already skips `text/`
responses, and Go's `httputil.ReverseProxy` flushes `text/event-stream` responses immediately. A
test must keep it so.

### Logging and privacy

Each recorded MCP request emits a `FlowRecord` with `Decision.RuleID` (rule), `Decision.Action`
(result) and `FlowRecord.MCP` (server entry ID, protocol version, method, tool name and
`wouldBlock`). Never log arguments, results, tokens, `Mcp-Session-Id`, `Mcp-Param-*` headers (they
can carry argument values) or resource URIs (they can be sensitive). Tool names from the wire are
cut to 128 characters and control characters are removed.

## Limits

- A rule on a tool name does not control what the tool does. A malicious or changed server can do
  anything behind a harmless name.
- Not seen: local servers over stdio, bypassed or certificate-pinned hosts, traffic of devices
  that are off the tunnel or tenants without `web.inspect`, and AI agents that run in a vendor's
  cloud. QUIC of inspected devices is already blocked by the Edge (`web:quic`).
- Private apps ([ADR-0013](0013-ztna-connector.md)) use synthetic addresses, which TLS inspection
  excludes today (`internal/edge/inspect.go`), so MCP servers published through a Connector are
  not covered in the first version.
- It does not stop prompt injection. It reduces what an injected AI agent can reach.

## Approaches considered

1. **The Edge enforces on the inspected path (chosen).** Reuses TLS inspection, DLP and flow
   logging, with no change on the AI agent or the Client.
2. **Header-only checks.** Cheaper because the Edge skips body parsing, but `Mcp-Method` and
   `Mcp-Name` are absent in older versions (`2025-03-26` to `2025-11-25`) and the caller controls
   the headers.
3. **An MCP gateway configured on AI agents and holding credentials.** Gives more control and
   covers private apps, but adds a new component that would hold tokens; MCP rules forbid passing
   a client's token through, so the gateway would need its own authorization.
4. **Checks in the Client.** The Client cannot see inside TLS.

## Contract changes

In `pkg/policy/types.go`, `WebPolicy` gains `MCP []MCPServer` (`json:"mcp,omitempty"`):

```go
type MCPServer struct {
	ID           string        `json:"id"`
	Domains      []string      `json:"domains"`
	PathPrefixes []string      `json:"pathPrefixes,omitempty"`
	Mode         string        `json:"mode"`    // "log" or "enforce"
	Default      Action        `json:"default"` // "allow" or "block"
	Tools        []MCPToolRule `json:"tools,omitempty"`
}

type MCPToolRule struct {
	ID     string   `json:"id"`
	Names  []string `json:"names"`  // exact tool name or trailing "*"
	Action Action   `json:"action"` // "allow" or "block"
}
```

In `pkg/api/types.go`, `FlowRecord` gains `MCP *FlowMCP` (`json:"mcp,omitempty"`):

```go
type FlowMCP struct {
	Server     string `json:"server,omitempty"`
	Version    string `json:"version,omitempty"`
	Method     string `json:"method,omitempty"`
	Tool       string `json:"tool,omitempty"`
	WouldBlock bool   `json:"wouldBlock,omitempty"`
}
```

The Control Plane keeps `FlowRecord.MCP` only on records sent with an Edge certificate, like
`Alert` ([ADR-0046](0046-edge-ips.md)) and `Egress` ([ADR-0060](0060-forwarding-control.md)).

An Edge older than this change ignores the new `web.mcp` field in the Policy Snapshot, so it does
not enforce it. The portal must warn when an Edge of the tenant is too old. Today `EdgeSessions`
and `EdgeStatus` in `pkg/api/types.go` do not report an Edge version, so version or capability
reporting is needed before the portal can show that warning.

## Rollout

1. Strict parser with fuzz tests, `log` mode on the Edge, and a list of discovered servers and
   tools.
2. `enforce` mode on the Edge and the portal editor (with the warning for old Edges).
3. Private apps published through a Connector ([ADR-0013](0013-ztna-connector.md)).
4. Rules per user or group.

## Tests

- Header/body mismatch for `Mcp-Method` and `Mcp-Name`.
- Duplicate keys and wrong-case keys in JSON bodies.
- JSON-RPC batches (arrays).
- Base64-encoded `Mcp-Name` headers (`=?base64?...?=`).
- Compressed request bodies (supported and unsupported `Content-Encoding`).
- Oversize bodies above 1 MiB (and checking that the 8 MiB DLP limit stays unchanged).
- SSE responses not buffered.
- All listed protocol versions (`2026-07-28`, `2025-11-25`, `2025-03-26` and deprecated
  `2024-11-05`).
- No argument values (nor results, tokens, `Mcp-Session-Id`, `Mcp-Param-*` headers or resource
  URIs) in logs, plus truncation and control-character removal on tool names.
- Fuzzing of the parser.

## Open decisions

1. **Start in `log` mode or `enforce` at once?** Options: `log` mode first, or `enforce` at once.
   Recommended: `log` first, so admins can review real tool calls before blocking AI agents.
2. **Default for tools without a rule in `enforce` mode?** Options: `allow` or `block`.
   Recommended: `block`, since a server can add tools at any time.
3. **Unlisted MCP servers: record only, or an option to block?** Options: record only, or add an
   option to block. Recommended: record only first, because detection is incomplete.
4. **Tenant-wide or per-group rules in the first version?** Options: tenant-wide, or per user and
   group. Recommended: tenant-wide, as all `web` rules are.
5. **Are tool names in logs acceptable for privacy?** Options: log tool names without arguments,
   or omit tool names. Recommended: yes, without arguments, because tool names are needed to write
   rules without logging sensitive payloads.

## Consequences

- Tenants can discover remote HTTP MCP servers and block tools on inspected traffic without
  changing AI agents or the Client.
- The Edge buffers and strictly parses up to 1 MiB on `POST` requests to listed MCP servers; other
  hosts only check for the `MCP-Protocol-Version` header.
- Older Edges ignore `web.mcp` and do not enforce it until upgraded.
- Because `tools/list` is not rewritten, an AI agent still sees blocked tools and hits a JSON-RPC
  error only when calling one.
- Flow record volume grows for active MCP servers because allowed calls and non-tool methods are
  recorded.

## Sources

- <https://modelcontextprotocol.io/specification/2026-07-28/basic/transports>
- <https://modelcontextprotocol.io/specification/2025-11-25/basic/transports>
- <https://go.dev/doc/go1.27>
