# WireGuard over TLS on TCP 443 — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Clients connect from networks that allow only direct TCP 443, by carrying WireGuard packets in a PQ TLS stream on the Edge's session port, selected by ALPN `opensase-wg/1`.

**Architecture:** A shared framing/endpoint package (`internal/wgtls`). The Edge adds an ALPN handler to its session `http.Server` and wraps its UDP bind in a bind that also accepts TCP endpoints. The client wraps its UDP bind in a bind with UDP / TCP / dual-send modes, driven by a pure fallback state machine in the engine.

**Tech Stack:** Go 1.27 stdlib (`crypto/tls`, `net/http`), `golang.zx2c4.com/wireguard` conn.Bind, `pkg/pqsession`, Flutter/Kotlin bridge.

**Spec:** `docs/superpowers/specs/2026-12-13-wireguard-over-tls-443-design.md`

## Global Constraints

- All TLS through `pqsession.Harden`; check `pqsession.CheckPostQuantum` after the handshake; mTLS device certificate.
- ALPN `opensase-wg/1`; frame = 2-byte big-endian length + payload; length 1..65535.
- Fallback: UDP first; no handshake in 5 s → TCP; on TCP retry UDP every 5 min, doubling to at most 30 min after a failed probe or a UDP relapse within 2 min; network change restarts at UDP; forced mode "tcp" skips UDP.
- Edge `-listen` default stays `:8443`. Old clients and Edges keep working on UDP.
- Never log keys, PSKs, tokens. `gofmt`, `go vet`, `-race` clean, table-driven tests, `log/slog`.
- Contract additions approved by the lead on 2026-12-13: `api.WGOverTLSALPN`, `Status().transport`, `Engine.SetTransport(mode string) error`.

## Review Focus

1. HTTP/2 on the session API after registering `TLSNextProto` → Task 2 test `TestSessionServerKeepsH2`.
2. A TCP endpoint must never be advertised as a mesh UDP endpoint (`parsePeerEndpoints`) → Task 2 test.
3. Bind `Close` then `Open` (wireguard-go `BindUpdate` on network change) must not leak goroutines or deliver to a closed receive func → Tasks 2 and 3 tests.
4. Session change to another Edge while on TCP must redial the new Edge, not the old one → Task 4 test.
5. Edge restart / TCP connection drop while in TCP mode: the client redials with back-off and the tunnel recovers → Task 3 test.

---

### Task 1: Framing and TCP endpoint (`internal/wgtls`)

**Files:** Create `internal/wgtls/wgtls.go`, `internal/wgtls/wgtls_test.go`, `internal/wgtls/fuzz_test.go`; Modify `pkg/api/types.go` (constant next to `BrokerALPN`).

**Interfaces — Produces:**
- `api.WGOverTLSALPN = "opensase-wg/1"`
- `wgtls.MaxFrame = 65535`
- `func WriteFrames(w io.Writer, bufs [][]byte) error` — all frames of one batch in one `Write`; rejects empty and oversize payloads (`ErrFrameSize`).
- `func ReadFrame(r io.Reader, buf []byte) (int, error)` — rejects length 0 (`ErrFrameSize`); `io.ErrUnexpectedEOF` on truncation; `io.EOF` only at a frame boundary.
- `type Endpoint struct` implementing `conn.Endpoint`; `NewEndpoint(c net.Conn) *Endpoint`; `(*Endpoint).Send(bufs [][]byte) error` (mutex, write deadline 10 s); `Close() error`; `Done() <-chan struct{}`. `DstToString()` returns `"tcp/" + remote` (must not parse as `netip.AddrPort`).

- [ ] Tests: round trip table (1 byte, 1420, 65535), oversize/empty rejected, truncated header/body, `DstToString` not parseable by `netip.ParseAddrPort`, concurrent `Send` keeps frames intact (`-race`). Fuzz `FuzzReadFrame`.
- [ ] Implement; run `go test -race ./internal/wgtls`; fuzz 30 s.

### Task 2: Edge — ALPN handler and multiplexing bind

**Files:** Create `internal/edge/wgbind.go`, `internal/edge/wgtls.go`, tests `internal/edge/wgbind_test.go`, `internal/edge/wgtls_test.go`; Modify `internal/edge/edge.go` (bind, `http.Server.TLSNextProto`, `Protocols`), `internal/edge/session.go` (NextProtos).

**Interfaces — Produces:**
- `func newEdgeBind(udp conn.Bind) *edgeBind`; methods of `conn.Bind`; `(*edgeBind).deliver(ep *wgtls.Endpoint, pkt []byte) bool` (false when closed/full).
- `func (e *Edge) serveWGTLS(c *tls.Conn)` — PQ check, device cert, device known + same tenant + `hasPeer` + current serial; per-device limit 2 (the oldest is closed); read deadline 90 s renewed per frame; device re-checked every 30 s; frames delivered to the bind.

- [ ] Tests: bind Send to UDP vs TCP endpoint; receive from TCP conn; Close returns `net.ErrClosed` from TCP receive func and Open again works; `parsePeerEndpoints` skips `tcp/` endpoints; `TestSessionServerKeepsH2`; ALPN `opensase-wg/1` without device cert / unknown device / no session refused; per-device limit evicts the oldest.
- [ ] Implement; `go test -race ./internal/edge`.

### Task 3: Client — transport bind

**Files:** Create `mobile/transport_bind.go`, `mobile/transport_bind_test.go`.

**Interfaces — Produces:**
- `type transportMode int` with `modeUDP`, `modeTCP`, `modeDual`.
- `func newTransportBind(udp conn.Bind, dial func(ctx context.Context) (net.Conn, error), log *slog.Logger) *transportBind`
- `SetMode(m transportMode)`, `Mode() transportMode`, `UDPRx() uint64` (UDP packets received), `ResetLink()` (close and redial on next need), conn.Bind methods.
- TCP link: dialed lazily when mode is TCP or dual; one reader goroutine; redial with back-off 1 s → 30 s while needed; Send with no link drops silently (WireGuard retransmits).

- [ ] Tests with a fake UDP bind and `net.Pipe`-based dialer: UDP mode never dials; TCP mode sends framed; dual sends both; ResetLink redials; redial after link drop; Close/Open.
- [ ] Implement; `go test -race ./mobile -run Transport`.

### Task 4: Client — fallback state machine and engine wiring

**Files:** Create `mobile/fallback.go`, `mobile/fallback_test.go`; Modify `mobile/engine.go` (bind construction, `SetTransport`, `Status`, network change hook), `mobile/loops.go` (`install` → `ResetLink`, new `transportLoop`), `mobile/api.go` (doc comment), `mobile/tlsclient.go` (dial for the link).

**Interfaces — Produces:**
- `type fallback struct` with `func newFallback(forced bool, now time.Time) *fallback`, `func (f *fallback) step(now time.Time, lastHandshake time.Time, udpRx uint64) transportMode`, `func (f *fallback) reset(now time.Time)`, `func (f *fallback) setForced(bool, time.Time)`.
- Constants: `udpFirstWait = 5*time.Second`, `udpStaleAfter = 135*time.Second`, `probeEvery = 5*time.Minute`, `probeMax = 30*time.Minute`, `probeWindow = 5*time.Second`, `relapseWindow = 2*time.Minute`.
- `func (e *Engine) SetTransport(mode string) error` — `"auto"` | `"tcp"`, persisted in `stateDir/transport`.
- `statusJSON.Transport string "transport"` — `"udp"` | `"tcp"` while running.

- [ ] Table tests with explicit times: handshake in time stays UDP; none in 5 s → TCP; probe at 5 min → dual; UDP rx during window → UDP; none → TCP and next probe at 10 min, … capped at 30 min; relapse within 2 min doubles; reset → UDP and interval 5 min; forced → TCP always, no probes; UDP stale after 135 s → TCP.
- [ ] Engine test: session moved to another Edge → link dials the new Edge's SessionURL (Review Focus 4).
- [ ] Implement; `go test -race ./mobile`.

### Task 5: Desktop and Android/Flutter surfaces

**Files:** Modify `cmd/opensase-client/main.go` (`-transport auto|tcp`), Kotlin bridge and Dart settings + connection card in `clients/mobile` (follow the kill-switch setting pattern).

- [ ] `go build ./...`; `flutter analyze` and `flutter test` in `clients/mobile`.

### Task 6: Deploy, e2e and docs

**Files:** `deploy/dev/docker-compose.yml`, `deploy/dev/bootstrap.sh` (Edge session on 443), `deploy/dev/e2e.sh` (new step: block UDP to the Edge in the client container, expect `"transport":"tcp"` and HTTPS working; unblock, expect return to UDP after a forced probe), Helm `values.yaml` comments, `docs/adr/0056-wireguard-over-tls-443.md`, amend ADR-0002 Consequences, `docs/mobile-client.md`, deployment guide, troubleshooting, `THREAT_MODEL.md`.

- [ ] `go vet ./...`, `go test -race ./...`, dev stack e2e step, `make sectest-unit`.
