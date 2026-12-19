# Pixel-streaming browser isolation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `isolate` becomes a web outcome: a top-level navigation to an isolated site opens it in a
disposable remote Chromium on an operator-run isolation node, shown to the user as a WebRTC video
relayed by their Edge.

**Architecture:** The isolation node dials out to its Edges over `pqsession` TLS (ALPN
`opensase-isolation/1`, on the existing Connector listener) and is an HTTP/2 client there. The Edge
answers an isolated navigation on the inspected path with its own viewer page and a signed ticket;
the viewer POSTs a WebRTC offer, the Edge starts a session on the least-loaded node and relays the
media UDP between the device and the node. Each session is one network-less container holding
Chromium on Xvfb plus a small Go helper (VP8 encoder, pion peer, XTest input, HTTP proxy over a Unix
socket); its egress goes back through the Edge web path as the device's traffic.

**Tech Stack:** Go 1.27 (stdlib crypto, `pqsession.Harden`, `golang.org/x/net/http2`),
`github.com/pion/webrtc/v4` (MIT), `libvpx` (BSD, cgo, in the session image only), Xvfb, Chromium,
rootless podman or Docker (gVisor optional), Flutter admin portal.

**Spec:** `docs/superpowers/specs/2026-12-16-pixel-streaming-isolation-design.md`

## Global Constraints

- All TLS through `pqsession.Harden`; stdlib crypto only; no classic fallback.
- Contract files change only as the spec's "Contract changes" lists (approved 2026-12-16):
  `pkg/policy/types.go` (`ActionIsolate` valid, no new field), `pkg/api/types.go` (wire types of
  Task 1). Auto mode refuses edits to them: prepare a patch and have the lead apply it, or ask the
  lead for permission, as for read-only browsing.
- Never log keys, tickets, provisioning keys, frame data, typed text or URL query strings.
- `go get` allowed; never `go mod tidy`. Commit per task; push and PRs only when the lead asks.
- Licences: Chromium BSD-3, pion MIT, libvpx BSD; no GPL code linked into any binary we ship.
- Read-only browsing is never called "browser isolation"; isolation is never called read-only.
- First version: `-sessions` default 2; session limits 1 GB RAM, 1 CPU; idle node under 300 MB.
- Timeouts: ticket 60 s single use; session 5 min without input, 60 min total; offer→answer 20 s.
- Media relay port range on the Edge: 40000–40999 (flag `-isolation-ports`), UDP to the Edge's
  tunnel address only, accepted only from the session's device.
- Viewer headers: `Content-Security-Policy: default-src 'none'; script-src 'self'; connect-src
  'self'; img-src 'self' data:; style-src 'self'; media-src 'self' blob:`, `Cache-Control: no-store`,
  `Cross-Origin-Opener-Policy: same-origin`, `Clear-Site-Data: "cache", "cookies", "storage",
  "executionContexts"`, no `Set-Cookie`. Reserved path prefix `/.opensase/isolate/`.
- Precedence: URL rule before categories; among categories `block` > `isolate` > `readonly`.
- `isolateMinClientVersion = "1.1.0"`: older clients get `isolate` rewritten to `block`.

## Deviations from the spec (decided here; the lead checks them with the plan)

1. **Signalling is one POST, not a WebSocket.** The viewer gathers its ICE candidates, then POSTs
   the offer with the ticket to `/.opensase/isolate/session`; the answer comes back in the
   response. The node's pion runs ICE-lite with the single relay candidate. No WebSocket library,
   no trickle ICE, one round trip. Teardown: `sendBeacon` to `/.opensase/isolate/end` on page
   close, plus media idle on the Edge.
2. **The pion peer and the encoder run inside the session container**, in the helper
   `cmd/isolation-session`, not in the node agent. Frames never leave the sandbox unencoded and the
   input parsing runs sandboxed; the agent only relays framed UDP, signalling and proxy streams
   over the container's Unix socket.

## Review Focus

1. A non-navigation request to an isolated host (image, XHR, POST, a `Sec-Fetch-Dest: iframe`
   navigation) must get 403 and no byte of the real site: pinned in Task 4.
2. A ticket replayed, expired, forged, or presented from another device's tunnel address must
   start nothing: pinned in Task 4.
3. UDP to a session's relay port from any source other than the session's device must be dropped,
   and a port must be free again after teardown: pinned in Task 5.
4. Session egress to a private address, a tenant zone name or a ZTNA app must be refused even when
   the URL rules allow it: pinned in Task 6.
5. A node that disconnects mid-session must end its sessions on the Edge (viewer shows "session
   ended") and free its slots, and must not leave containers behind on the node: pinned in Tasks 3
   and 7.

---

### Task 1: ADR, threat model and contract

**Files:**
- Create: `docs/adr/0059-pixel-streaming-browser-isolation.md`; Modify: `docs/adr/README.md`, `mkdocs.yml`
- Modify: `THREAT_MODEL.md` (new entries T26–T31 for the isolation node)
- Modify (contract, via the lead): `pkg/policy/types.go`, `pkg/api/types.go`
- Modify: `pkg/pki/identity.go`, Test: `pkg/pki/identity_fuzz_test.go`, `pkg/pki/pki_test.go`

**Interfaces:**
- Produces (`pkg/api`): the wire types below, used by Tasks 2–8.
- Produces (`pkg/pki`): `KindIsolationNode PeerKind`, `Identity.NodeID string`, URI
  `spiffe://opensase/isolation-node/<id>`, `pki.IsolationNodeURI(id string) string`.

- [ ] **Step 1: ADR-0059** (status Accepted, supersedes nothing, refines ADR-0057 option A): the
  decision, topology, the two deviations above, ownership by the deployment, Clear-Site-Data.
  Add it to the ADR index and the site nav (agy may draft; you review).
- [ ] **Step 2: Threat model**: entries for sandbox escape (cross-tenant, shared node), node
  compromise, ticket theft/replay, media injection into the relay, egress abuse from the remote
  browser, resource exhaustion (slots, ports). Each with the mitigation from the spec.
- [ ] **Step 3: Contract patch.** `pkg/policy/types.go`: update the `ActionIsolate` comment (valid
  in web rules and category rules; needs inspect). `pkg/api/types.go`, endpoint list and types:

```go
// Isolation nodes (ADR-0059). Certs: spiffe://opensase/isolation-node/<id>, deployment CA.
//	POST /v1/admin/isolation-nodes              AdminIsolationNodeRequest -> AdminIsolationNodeCreated (super-admin)
//	GET  /v1/admin/isolation-nodes              -> []AdminIsolationNode (super-admin)
//	POST /v1/admin/isolation-nodes/{n}/revoke   -> 204 | 404 (super-admin; audited)
//	GET  /v1/admin/tenants/{t}/isolation        -> IsolationStatus (tenant roles)
//	POST /v1/isolation/enroll                   IsolationEnrollRequest -> IsolationEnrollResponse (provisioning key)
//	GET  /v1/isolation/config                   -> IsolationNodeConfig (node cert; ETag/long-poll)
//	POST /v1/isolation/renew                    RenewRequest -> RenewResponse (node cert)
// Node link (node = HTTP/2 client, Edge = server; TLS ALPN IsolationALPN on the broker listener):
//	POST /v1/isolation/attach                   IsolationHello -> stream of JSON lines IsolationCommand
//	POST /v1/isolation/capacity                 IsolationHello -> 204
//	POST /v1/isolation/sessions/{id}/answer     IsolationAnswer -> 204
//	POST /v1/isolation/sessions/{id}/media      bidirectional stream of udpframe datagrams
//	POST /v1/isolation/sessions/{id}/ended      IsolationEnded -> 204
//	CONNECT host:port, header IsolationSessionHeader: id  -> 200 + bidirectional stream (egress)
const IsolationALPN = "opensase-isolation/1"
const IsolationSessionHeader = "Opensase-Isolation-Session"

type AdminIsolationNodeRequest struct{ Name string; Edges []string }        // Edges: edge IDs
type AdminIsolationNodeCreated struct{ Node AdminIsolationNode; ProvisioningKey string }
type AdminIsolationNode struct {
	ID, Name string; Edges []string; CreatedAt time.Time; Revoked bool
	LastSeen time.Time; Version, ChromiumVersion string; ChromiumBuilt time.Time
	Slots, InUse int; EdgesConnected []string
}
type IsolationStatus struct{ Available bool; Sessions, OldClients int }    // Available: a live node serves an Edge of the tenant; OldClients: devices below isolateMinClientVersion
type IsolationEnrollRequest struct{ ProvisioningKey string; CSR []byte }
type IsolationEnrollResponse struct{ NodeID string; Cert, CABundle []byte }
type IsolationNodeConfig struct{ NodeID string; Edges []IsolationEdge }
type IsolationEdge struct{ EdgeID, Addr string }                          // Addr: the Edge's broker host:port
type EdgeIsolationNode struct{ NodeID, Name, CertSerial string }          // in EdgePeers.IsolationNodes
type EdgeIsolationReport struct {                                          // in EdgeSessions.Isolation
	NodeID string; Slots, InUse int; Version, ChromiumVersion string; ChromiumBuilt time.Time
	PerTenant map[string]int
}
type IsolationHello struct{ Slots, Free int; Version, ChromiumVersion string; ChromiumBuilt time.Time }
type IsolationCommand struct {
	Op string // "start" | "stop"
	SessionID, Tenant, DeviceID, URL, Offer string // Offer: SDP with the browser's candidates
	Candidate string // "ip:port" the node's pion announces (Edge tunnel address + relay port)
	Width, Height int
}
type IsolationAnswer struct{ SDP string }
type IsolationEnded struct{ Reason string } // "idle" | "max-duration" | "viewer-closed" | "error" | "stopped"
```
  plus `EdgePeers.IsolationNodes []EdgeIsolationNode`, `EdgeSessions.Isolation
  []EdgeIsolationReport`, and `"isolation"` in the `FlowRecord.Where` comment. Generate the patch
  under the scratchpad, `git apply --check` it, and ask the lead to apply it (or for permission).
- [ ] **Step 4: Write the failing pki tests**: `ParseURI("spiffe://opensase/isolation-node/n1")`
  gives `Kind: KindIsolationNode, NodeID: "n1"`; `.../isolation-node/../x`, `.../isolation-node/`
  and `.../isolation-node/n1/x` are errors; fuzz seed added. Run `go test ./pkg/pki` → FAIL.
- [ ] **Step 5: Implement** the kind, parse and `IsolationNodeURI` in `pkg/pki/identity.go`.
  `go test ./pkg/pki` → PASS.
- [ ] **Step 6: Commit** `docs(adr): ADR-0059 pixel-streaming browser isolation` and
  `feat(pki): isolation node identity` (contract files in the second commit once applied).

### Task 2: Policy — `isolate` as an outcome

**Files:**
- Modify: `pkg/policy/web.go`, `pkg/policy/readonly.go` (rename file content stays; add isolate)
- Test: `pkg/policy/readonly_test.go`, `pkg/policy/web_test.go`

**Interfaces:**
- Produces: `func (c *Compiled) InspectedRule(host string) (Action, string, bool)` — first
  `readonly` or `isolate` web rule whose domains match host (replaces callers of `ReadOnlyRule`,
  which stays as a thin wrapper until Task 4 removes its last caller).
- Produces: `func (c *Compiled) IsolateCategories() []string`.
- Unchanged: `HostRule`, `FailOpenUninspected`, `ReadOnlyCategories`.

- [ ] **Step 1: Failing tests** (table): web rule `isolate` without inspect → error
  `web.rules[0].action: isolate requires inspect`; with inspect → compiles; domain also in
  `bypass` → error as for readonly; category rule `isolate` → compiles and appears in
  `IsolateCategories()`; same category as `readonly` and `isolate` → `duplicate`; `InspectedRule`
  returns `(ActionIsolate, id, true)` for an isolate rule and `(ActionReadOnly, …)` for readonly,
  first match wins; `block` category rule still refused.
- [ ] **Step 2:** `go test ./pkg/policy -run 'Isolate|ReadOnly|Inspected'` → FAIL.
- [ ] **Step 3: Implement**: accept `ActionIsolate` wherever `ActionReadOnly` is accepted in web
  and category rules, with the same checks (`checkReadOnlyRule` becomes `checkInspectedRule` and
  names the action in its messages); `compiledCategoryRules.isolate []string`.
- [ ] **Step 4:** `go test -race ./pkg/policy` → PASS (the readonly tests still pass unchanged).
- [ ] **Step 5: Commit** `feat(policy): isolate outcome in web and category rules`.

### Task 3: Control Plane — nodes, validation, snapshots, status

**Files:**
- Create: `internal/controlplane/isolation.go`, Test: `internal/controlplane/isolation_test.go`
- Modify: `internal/controlplane/server.go` (routes), `handlers.go` (`handleEdgePeers`, edge
  sessions report), `snapshot.go` (validation, per-device rewrite)
- Modify: `pkg/store` (table `isolation_nodes`: id, name, edges JSON, created, revoked, cert
  serial, provisioning key hash, last report JSON) for SQLite and Postgres, plus the
  SQLite→Postgres migration list
- Modify: `cmd/opensasectl` (`isolation-nodes add|list|revoke`)

**Interfaces:**
- Consumes: Task 1 wire types and `pki.IsolationNodeURI`; Task 2 compile.
- Produces: `func downgradeIsolate(s *policy.Snapshot)` — web rules `isolate`→`block`; category
  rules `isolate` move into `web.categories` (blocked) and are dropped from `categoryRules`.
- Produces: store methods `CreateIsolationNode`, `ListIsolationNodes`, `RevokeIsolationNode`,
  `IsolationNodeByKey`, `SetIsolationNodeCert`, `SetIsolationReport` on the existing `Store`
  interface (both backends).

- [ ] **Step 1: Failing tests**:
  - super-admin creates a node (key returned once, stored hashed), a tenant admin gets 403; list;
    revoke is audited and removes the node from `GET /v1/edge/peers` of every Edge;
  - enrol with the key → cert with URI `spiffe://opensase/isolation-node/<id>`; the key cannot be
    reused; a revoked node's renew → 403; `GET /v1/isolation/config` returns only its Edges;
  - `PUT` of a tenant policy with an `isolate` rule while no non-revoked node exists → 400
    `isolate requires an isolation node`; with a node → 200;
  - snapshot for a device whose last posture `ClientVersion` is `1.0.3` or `1.1.0-rc.1` →
    `isolate` rules appear as `block`, isolate categories in `web.categories`; for `1.1.0` → kept;
    unknown version → downgraded;
  - Edge sessions report with `Isolation` entries updates `ListIsolationNodes` (slots, in use,
    versions, edges connected) and `GET /v1/admin/tenants/{t}/isolation` (`Available` true only
    when a node reported by one of the tenant's Edges in the last 2 minutes; `Sessions` from
    `PerTenant`; `OldClients` counts the tenant's devices whose last `ClientVersion` is below
    `isolateMinClientVersion`).
  Run against SQLite and Postgres as the other store tests do → FAIL.
- [ ] **Step 2: Implement** the routes and handlers mirroring `connector.go` (enrol, config with
  ETag/long-poll, renew) and `AdminEdge` (super-admin gate). Provisioning key: 32 random bytes,
  base64url, stored as SHA-256; never logged.
- [ ] **Step 3:** `go test -race ./internal/controlplane ./pkg/store/...` (and the Postgres run)
  → PASS; `opensasectl isolation-nodes add -name n1 -edges edge-1` prints the key once.
- [ ] **Step 4: Commit** `feat(controlplane): isolation nodes, isolate validation and status`.

### Task 4: Edge — viewer, ticket and the inspected path

**Files:**
- Create: `internal/edge/isolate.go` (ticket, navigation detection, viewer handler),
  `internal/edge/isolate/viewer/{index.html,viewer.js,viewer.css}` (embedded with `embed`)
- Modify: `internal/edge/inspect.go` (`handle`: isolate branch before read-only),
  `internal/edge/web.go` and `internal/edge/categories.go` (generalize read-only host checks)
- Test: `internal/edge/isolate_test.go`, existing `inspect_test.go`, `web_test.go`

**Interfaces:**
- Consumes: Task 2 `InspectedRule`, `IsolateCategories`.
- Produces: `func (e *Edge) inspectedHost(c *policy.Compiled, host string) (policy.Action, string, bool)`
  (URL rule first, then categories with `block` > `isolate` > `readonly`); replaces
  `readOnlyHost`/`readOnlyCategory` in `web.go`, `inspect.go`; the uninspected outcome
  (`failOpenUninspected`) applies to both actions, rule IDs `isolate:uninspected` /
  `readonly:uninspected`.
- Produces: `type ticketSigner struct` with `newTicketSigner() (*ticketSigner, error)` (fresh
  Ed25519 key in memory), `issue(t ticketClaims) (string, error)`, `redeem(tok string, deviceID
  string, now time.Time) (ticketClaims, error)`; `ticketClaims{DeviceID, Tenant, URL, Rule string;
  Exp time.Time; Nonce [16]byte}`. Token: `base64url(json) + "." + base64url(sig)`; redeem checks
  signature, expiry, device and single use (nonce set pruned at expiry).
- Produces: `func isNavigation(r *http.Request) bool`.

- [ ] **Step 1: Failing tests**:
  - `isNavigation` table: `GET` + `Sec-Fetch-Mode: navigate` + `Sec-Fetch-Dest: document` → true;
    `Sec-Fetch-Dest: iframe` → false; `POST` navigate → false; no `Sec-Fetch-*` and `Accept:
    text/html,*/*` → true; `Accept: image/*` → false; `Upgrade: websocket` → false;
  - ticket: valid once → ok, second redeem → error; expired (61 s) → error; other device →
    error; flipped byte in payload or signature → error; a token from another signer → error;
  - inspected request to an isolated host: navigation → 200 viewer with every header from Global
    Constraints, a `<meta name="opensase-ticket">`, no upstream request made (test upstream counts
    hits = 0); image/XHR/POST → 403, empty body, upstream hits = 0; `/.opensase/isolate/viewer.js`
    → the embedded asset;
  - precedence: host in a `block` category and an `isolate` category → blocked; `isolate` and
    `readonly` categories → isolate; URL `allow` rule on the host → allowed;
  - uninspected flow (bypass, inspection off) to an isolated host → blocked with
    `isolate:uninspected`, allowed and logged with `failOpenUninspected`.
  `go test ./internal/edge -run 'Isolate|Ticket|Navigation|ReadOnly'` → FAIL.
- [ ] **Step 2: Implement.** Viewer JS (no framework, no third-party code): read the ticket, build
  `RTCPeerConnection({iceServers: []})`, add a recvonly video transceiver and a DataChannel
  `input`, wait for ICE gathering complete, POST the offer (Task 5), show the video, send input
  events (`{t:"move"|"down"|"up"|"wheel"|"key"|"paste"|"size", …}`), top bar "Isolated browsing —
  page shown from a remote browser" with the host, "Session ended" and "No isolation capacity
  right now" states with retry. agy may draft the CSS and the top bar markup; you write the JS.
- [ ] **Step 3:** `go test -race ./internal/edge` → PASS (read-only tests unchanged).
- [ ] **Step 4: Commit** `feat(edge): isolate outcome serves the viewer with a signed ticket`.

### Task 5: Edge — node hub, dispatch and media relay

**Files:**
- Create: `internal/edge/isolationhub.go`, `internal/edge/isolationrelay.go`
- Modify: `internal/edge/connectors.go` (`brokerTLSConfig` NextProtos adds `IsolationALPN`;
  dispatch by negotiated protocol), `internal/edge/edge.go` (flags `-isolation-ports`, hub start,
  sessions report adds `Isolation`), the Edge's nftables input rules (UDP 40000–40999 to the
  tunnel address on the WireGuard interface)
- Test: `internal/edge/isolationhub_test.go`, `internal/edge/isolationrelay_test.go`

**Interfaces:**
- Consumes: Task 1 node-link types; Task 4 `ticketSigner.redeem`.
- Produces: `type isolationHub struct` with `setAllowed([]api.EdgeIsolationNode)`,
  `admit(ctx, *tls.Conn) error` (cert pinned to an allowed node and serial, as `connectorHub`),
  `start(ctx, cmd api.IsolationCommand) (answer string, err error)` (least loaded node with a free
  slot; `errNoCapacity`), `stop(sessionID, reason string)`, `reports() []api.EdgeIsolationReport`.
- Produces: `type mediaRelay struct` with `open(sessionID string, device netip.Addr) (port
  uint16, err error)`, `attach(sessionID string, stream io.ReadWriteCloser)`, `close(sessionID)`.
- Produces: viewer endpoints on the inspected origin: `POST /.opensase/isolate/session` (body
  `{ticket, offer, width, height}` → `{answer}` | 503 no capacity) and `POST
  /.opensase/isolate/end`.

- [ ] **Step 1: Failing tests** (fake node = an HTTP/2 client over `net.Pipe` with TLS from a test
  CA, like `http2ServerConnector` in `broker_udp_test.go`):
  - a node not in `setAllowed`, with a revoked serial, or with the broker ALPN on the isolation
    handler → refused;
  - two nodes with 2 and 1 free slots → `start` picks the first; all full → `errNoCapacity`, the
    viewer endpoint returns 503 and the flow record has `isolate:no-capacity`;
  - fairness: tenant A holds 1 of 2 slots, tenant B was refused in the last 60 s → A's second
    start refused; without B's refusal → allowed;
  - the answer arrives through `/v1/isolation/sessions/{id}/answer` within 20 s, else the
    session is stopped and the viewer gets 504;
  - node link drops mid-session → its sessions end, slots freed, relay ports closed;
  - relay: datagrams from the session's device tunnel address reach the node stream framed with
    `udpframe`; datagrams from another address are dropped (counter
    `opensase_isolation_relay_dropped_total`); node→device datagrams go to the device's last source
    port; after `close` the port is reusable; the pool refuses a 1001st session;
  - a device with an open session disconnecting from the Edge ends the session (`stop` with
    `device-disconnected`).
  `go test ./internal/edge -run 'IsolationHub|MediaRelay'` → FAIL.
- [ ] **Step 2: Implement.** The hub serves each admitted conn with `http2.Server.ServeConn`;
  `attach` holds the node's command stream; `start` sends `IsolationCommand{Op:"start",
  Candidate: tunnelAddr:port}` after `mediaRelay.open`. Edge flow record for the session:
  `isolate:<rule>`, Start/End, Where `"edge"`.
- [ ] **Step 3:** `go test -race ./internal/edge` → PASS.
- [ ] **Step 4: Commit** `feat(edge): isolation node link, dispatch and media relay`.

### Task 6: Edge — session egress through the web path

**Files:**
- Modify: `internal/edge/isolationhub.go` (CONNECT handler), `internal/edge/inspect.go`
  (`webConn` takes a flow origin), `internal/edge/web.go`
- Test: `internal/edge/isolation_egress_test.go`

**Interfaces:**
- Consumes: Task 5 hub sessions (session → device, tenant); existing `webConn(ctx, c, src, dst)`.
- Produces: `type flowOrigin uint8` with `originDevice`, `originIsolation`; `webConn` gains the
  origin; under `originIsolation` `isolate` and `readonly` act as `allow`, `ask` and step-up act
  as `block`, flow records use Where `"isolation"` and the session's device ID.

- [ ] **Step 1: Failing tests**: CONNECT with an unknown or ended session ID → 403; to a host
  whose rule is `block` → blocked page inside the tunnel and a record `where: "isolation"`; to an
  `isolate` host → passes (no second viewer); to a `readonly` host → passes unrestricted; to a
  name resolving to a private/CGNAT address, a tenant zone name or a ZTNA app domain → 403 even
  with an `allow` rule; an `ask` rule → blocked; DLP on a POST body inside the session still
  blocks; TLS inspection uses the device tenant's CA.
- [ ] **Step 2:** `go test ./internal/edge -run IsolationEgress` → FAIL.
- [ ] **Step 3: Implement**: resolve the CONNECT host with the Edge resolver, refuse with
  `upstreamOK` and the tenant's private app and zone sets, then call `webConn` with the stream,
  `src` = the device's tunnel address, origin `originIsolation`.
- [ ] **Step 4:** `go test -race ./internal/edge` → PASS. **Commit** `feat(edge): isolation session egress through the web path`.

### Task 7: Node agent `cmd/isolation-node`

**Files:**
- Create: `cmd/isolation-node/main.go`, `internal/isolation/agent.go`, `internal/isolation/runtime.go`,
  `internal/isolation/socket.go`
- Test: `internal/isolation/agent_test.go`, `internal/isolation/runtime_test.go`, `internal/isolation/socket_test.go`

**Interfaces:**
- Consumes: Task 1 API (enrol, config, node link).
- Produces: `type Runtime interface { Start(ctx context.Context, s SessionSpec) (string, error);
  Stop(ctx context.Context, id string) error; List(ctx context.Context) ([]string, error) }`;
  `SessionSpec{ID, SocketDir, Image, Runtime string; Width, Height int}`; `cliRuntime{Bin string}`
  (podman or docker) building `run --rm -d --name opensase-iso-<id> --label opensase.isolation=1
  --network none --read-only --cap-drop ALL --security-opt no-new-privileges --security-opt
  seccomp=<profile> --memory 1g --cpus 1 --pids-limit 512 --tmpfs /tmp:size=256m --tmpfs
  /home/chrome:size=512m -v <SocketDir>:/run/opensase [--runtime runsc] <image>`.
- Produces: socket protocol between agent and helper (one Unix socket `/run/opensase/agent.sock`,
  one connection per stream, first line JSON `{"kind":"signal"|"media"|"proxy"|"event", "target":
  "host:port"}`): `signal` carries `{offer,candidate,width,height}` → `{answer}`; `media` carries
  `udpframe` datagrams; `proxy` is a raw byte stream for one CONNECT; `event` carries
  `{"input": true}` heartbeats and `{"ended": reason}`.
- Flags: `-control-url`, `-provisioning-key-file`, `-state-dir`, `-sessions 2`, `-image`,
  `-container-cli podman`, `-runtime ""|runsc`, `-seccomp <path>`.

- [ ] **Step 1: Failing tests** (fake Runtime, fake Edge over `net.Pipe`):
  - enrol once, then reuse the cert; renew before expiry;
  - connect to every Edge of the config, reconnect with backoff, drop Edges removed from config;
  - `-sessions 2`: a third start → the agent answers `IsolationEnded{Reason:"error"}` and reports
    `Free: 0`; capacity is reported after each change;
  - start → Runtime.Start with the spec above (args asserted), signal → answer posted to the Edge;
    a CONNECT from the helper's proxy stream is sent to the Edge with `IsolationSessionHeader`;
  - teardown: no input event for 5 min (fake clock) → `idle`; 60 min → `max-duration`; Edge
    `stop` → `stopped`; container exits → `error`; in every case Runtime.Stop is called and the
    socket dir is removed;
  - at start-up, containers labelled `opensase.isolation=1` from a previous run are stopped;
  - node link lost → all sessions stopped.
  `go test ./internal/isolation` → FAIL.
- [ ] **Step 2: Implement.** Logs: session ID, reason, durations; never URLs' queries or input.
- [ ] **Step 3:** `go test -race ./internal/isolation ./cmd/isolation-node` → PASS.
- [ ] **Step 4: Commit** `feat(isolation): node agent`.

### Task 8: Session image and helper `cmd/isolation-session`

**Files:**
- Create: `cmd/isolation-session/main.go`, `internal/isolation/session/{capture.go,encode.go,input.go,peer.go,proxy.go}`
  (cgo: libX11/XShm, libXtst, libvpx; build tag `isolationsession`)
- Create: `deploy/isolation/Dockerfile`, `deploy/isolation/chromium-policies.json`,
  `deploy/isolation/seccomp-chromium.json`, `deploy/isolation/entrypoint.sh`
- Test: `internal/isolation/session/*_test.go` (pure-Go parts without the build tag), an image
  smoke test script `deploy/isolation/smoke.sh`

**Interfaces:**
- Consumes: Task 7 socket protocol.
- Produces: the image `opensase/isolation-session:<version>` with labels
  `org.opensase.chromium.version` and `org.opensase.chromium.built` (the agent reports both).

- [ ] **Step 1: Failing tests** (pure Go): input message parsing table (each `t`, coordinates
  clamped to the screen, unknown `t` ignored, `paste` text capped at 64 KiB, no key outside the
  allowed set such as `Super`/`Ctrl+Alt+F1`); proxy turns `GET http://h/p` into a CONNECT to
  `h:80` and CONNECT `h:443` into one `proxy` stream; peer config is ICE-lite with exactly the one
  candidate from the signal and no STUN/TURN; encoder parameters (VP8, real-time, ≤3 Mbit/s,
  15–30 fps). `go test ./internal/isolation/session` → FAIL.
- [ ] **Step 2: Implement.** Entry point: start Xvfb `:1` at the requested size, Chromium headed
  `--kiosk --proxy-server=http://127.0.0.1:3128 --user-data-dir=/home/chrome/profile
  --disable-gpu --no-first-run` (its sandbox on: no `--no-sandbox`), managed policies from
  `chromium-policies.json` (downloads blocked, printing, extensions, password manager, autofill,
  developer tools off), then the helper. pion with `SettingEngine.SetLite(true)`, an ICE UDP mux
  over a `net.PacketConn` backed by the `media` socket stream, one VP8 track, the `input`
  DataChannel feeding XTest; input heartbeats to the agent.
- [ ] **Step 3:** `go test -race ./internal/isolation/session` → PASS; build the image; `smoke.sh`
  starts one container with the Task 7 runtime args and a fake agent socket and checks: Chromium
  running without `--no-sandbox`, the sandbox status page reports the namespace and seccomp
  sandboxes, an offer gets an answer, and a decoded frame arrives in a pion test receiver.
- [ ] **Step 4: Commit** `feat(isolation): session image with Chromium, VP8 and pion`.

### Task 9: Admin portal, CLI docs and user docs

**Files:**
- Modify: `clients/admin/lib/src/ui/infra_screens.dart` (Isolation nodes page, super-admin),
  `clients/admin/lib/src/ui/web_screen.dart` (Isolate in the action menus of URL rules and category
  rules), `clients/admin/lib/src/api/*` (types), `clients/admin/lib/src/l10n/*.arb`
- Test: `clients/admin/test/screens_test.dart`
- Docs: `docs/admin/web-security.md` (isolation section), `docs/operations/isolation-nodes.md`
  (new: requirements 2 vCPU/4 GB for 2 sessions, podman or Docker, gVisor recommended, enrolment,
  Chromium image rebuild every two weeks, ports), `docs/kb/*` troubleshooting entry, `CHANGELOG.md`

- [ ] **Step 1: Failing widget tests**: nodes page lists name, status, edges connected,
  in-use/slots, versions, a warning when Chromium is older than 21 days; enrol shows the key once;
  revoke asks for confirmation; tenant admin does not see the page; the page warns about an Edge
  that has no connected node. The tenant web page shows "N devices run a client too old for
  isolation: they get a block" when `OldClients` > 0. In web rules and category
  rules, "Isolate" is disabled with the reason "No isolation node is available" when
  `IsolationStatus.Available` is false and "Turn on TLS inspection first" when inspection is off.
- [ ] **Step 2:** `flutter test` → FAIL. **Step 3: Implement** (agy drafts the screens, the ARB
  strings and the docs; you review every file and write the API types). The docs never call
  read-only browsing isolation.
- [ ] **Step 4:** `flutter analyze` clean, `flutter test` → PASS, `mkdocs build --strict` → PASS.
- [ ] **Step 5: Commit** `feat(admin): isolation nodes page and isolate action` and `docs: browser isolation`.

### Task 10: Dev stack, e2e and benchmark

**Files:**
- Modify: `deploy/dev/compose.yml` (service `isolation` running the agent with rootless podman in
  the container, or Docker socket for the dev stack only — documented as dev-only), `deploy/dev/bootstrap.sh`
  (enrol the node), `deploy/dev/e2e.sh` (section 17), `Makefile` (`isolation-image`)
- Create: `deploy/dev/isolation-check/` (a small Go program using pion as a headless viewer:
  fetches the viewer through the client container's tunnel, POSTs the offer, waits for decoded
  frames), `scripts/bench-isolation.sh`

- [ ] **Step 1: e2e section 17** (fails before the service exists): set an `isolate` rule for
  `origin.test` in tenant acme; from the client container, a navigation to
  `https://origin.test/` returns the viewer (headers checked), an image request returns 403; the
  isolation check receives ≥10 decoded frames; the Edge flow log has `isolate:<rule>` for the
  device and `where: "isolation"` records for `origin.test` from the node; `blocked.test` (a
  blocked rule) stays blocked inside the session; after `end`, the node has no container left.
- [ ] **Step 2:** run the full e2e → section 17 FAIL; add the service and bootstrap → all PASS
  (expect 116 + the new checks, 0 FAIL).
- [ ] **Step 3: Benchmark** `scripts/bench-isolation.sh`: idle node RSS, per-session RSS and CPU on
  a static page and on a scrolling page, bandwidth; record the numbers in
  `docs/operations/isolation-nodes.md`. If a session exceeds 1 GB or the idle node 300 MB, report
  it to the lead instead of raising the limits.
- [ ] **Step 4: Commit** `test(e2e): browser isolation in the dev stack`.
