# Design: WireGuard over TLS on TCP 443 (fallback transport)

- Date: 2026-12-13
- Status: approved approach (A), design awaiting owner review
- Scope: client core (`mobile`, `internal/clientnet`), Edge (`internal/edge`, `cmd/edge`),
  deploy, Flutter app, docs

## Intent

Clients must connect from networks that allow only outbound **TCP 443** (corporate Wi-Fi,
hotels, guest networks). Today a client needs three ports and fails on such networks:

| Path | Today | Blocked on a "443 only" network |
|---|---|---|
| Control Plane (enrol, renew, policy, `/v1/edges`) | TCP 9443 | yes |
| Edge session setup (PQ TLS, PSK exporter) | TCP 8443 | yes |
| Data plane (WireGuard) | UDP 51820 | yes |

ADR-0002 planned MASQUE over QUIC as the fallback. QUIC is UDP 443, so it does not help where
UDP is blocked. This design adds a TCP fallback instead; MASQUE stays a possible later step.

## Goals

- A client on a network that allows only direct TCP 443 connects and passes traffic.
- Automatic: the user does nothing. UDP stays the first choice because it is faster.
- Same security as today: WireGuard with the PQ PSK from ADR-0002, unchanged. The outer TLS
  goes through `pqsession.Harden` (TLS 1.3, X25519MLKEM768 only, mTLS device certificate).
- One public port on the Edge (443) for session setup and the TCP tunnel.

## Non-goals

- Networks that force an HTTP proxy or inspect TLS. The hybrid PQ handshake cannot pass a
  TLS-inspecting middlebox, and there is no classic fallback by design (fail-closed). The
  client reports the failure clearly; it does not try to work around it.
- Hiding that the traffic is OpenSASE (traffic obfuscation, domain fronting). The ALPN name
  is visible in the ClientHello unless ECH (ADR-0030) is used.
- TCP fallback for the device mesh (ADR-0034), the Edge backbone (ADR-0050), branch sites
  and Connectors. Mesh direct paths stay UDP; on TCP the client uses the Edge path only.
- MASQUE / HTTP/3.

## Anti-goals (a failure even if it "works")

- Any path where tunnel traffic flows without the PQ PSK, or over TLS that is not
  `pqsession.Harden`.
- A WireGuard fork or a change to the WireGuard wire protocol.
- Breaking existing deployments: an Edge without port 443 and an old client must keep working
  over UDP exactly as today.
- Fallback loops that flap between UDP and TCP and drop connections.

## Approaches considered

**A. One TLS listener on 443, protocol chosen by ALPN. Chosen.**
The Edge serves its session-setup HTTP server on 443. The TLS config also offers a new ALPN
protocol `opensase-wg/1`. A connection that negotiates it carries WireGuard packets, each
prefixed with a 2-byte big-endian length (as `internal/udpframe`). A custom `conn.Bind` on
both sides carries the frames, so wireguard-go and the PSK flow do not change. Costs two TLS
connections per client (setup and data).

**B. Reuse the session-setup connection for data.** One connection, but it multiplexes two
protocols on one stream, touches the `pkg/pqsession` contract and complicates PSK rotation
(each epoch runs a fresh handshake). Rejected.

**C. HTTP/2 CONNECT stream** (like the Connector `/v1/dial-udp`). Looks more like ordinary
HTTPS, but adds layers and code with no gain against a network that only filters ports.
Rejected.

The owner picked A on 2026-12-13.

## Design

### ALPN on the Edge

The session server is an `http.Server` whose TLS config offers `h2` and `http/1.1`
(`internal/edge/session.go`). Add `opensase-wg/1` (constant in `pkg/api`, next to
`BrokerALPN`) to `NextProtos` and register it in `http.Server.TLSNextProto`. The stdlib then
hands every connection that negotiated `opensase-wg/1` to our handler as a `*tls.Conn`, with
the handshake already done. No custom listener or connection sniffing.

Clients that offer only `h2`/`http/1.1` see no change.

Pitfall: a non-nil `TLSNextProto` map turns off the server's automatic HTTP/2. Keep `h2`
explicitly (`http.Server.Protocols`, or `http2.ConfigureServer` before adding our entry) and
add a test that a client offering `h2` still gets HTTP/2 on the session API.

### Authentication of the TCP tunnel connection

- mTLS with the device certificate, the same checks as session setup (revocation, tenant).
- The connection is accepted only if that device has an active session on this Edge. Otherwise
  the Edge closes it.
- WireGuard still authenticates every packet. The device check limits unauthenticated load and
  keeps one device from opening tunnel connections without a session.
- Per-device limit on concurrent tunnel connections (proposal: 2, to allow overlap during a
  reconnect). Idle timeout well above the WireGuard keepalive.

### Edge Bind

Replace `wgconn.NewDefaultBind()` (`internal/edge/edge.go`) with a bind that wraps the UDP
`StdNetBind` and adds TCP endpoints:

- Each accepted `opensase-wg/1` connection becomes an endpoint (`conn.Endpoint`) of type TCP.
- Receive: one goroutine per connection reads frames and feeds them to the receive function
  together with that endpoint. UDP receive is unchanged.
- Send: to a TCP endpoint, write the frame on its connection (one `Write` per frame, with a
  write deadline). If the connection is gone, return an error; WireGuard retries and the
  client reconnects.
- WireGuard roaming does the rest: a peer's endpoint becomes the source of its latest
  authenticated packet, so a client that moves from UDP to TCP (or back) is followed with no
  extra state.

### Client Bind and fallback

A client bind in `mobile` wraps the current `protectedBind` and adds a TCP mode:

- TCP mode dials the host:port of the Edge's `SessionURL` with the protected dialer
  (`VpnService.protect` on Android, routing marks on desktop) and `pqsession.Harden`, ALPN
  `opensase-wg/1`, device certificate.
- The bind exposes the mode to the engine; the WireGuard peer endpoint does not change, only
  how the bind delivers packets.

Fallback (proposed by Claude, accepted by the owner):

1. Every connect tries UDP first.
2. If no WireGuard handshake completes within **5 s**, switch to TCP 443.
3. On TCP, try UDP again in the background every **5 min** (handshake on UDP while traffic
   keeps flowing on TCP). Switch back only after a UDP handshake succeeds.
4. After a network change (`SetNetworkType`, Wi-Fi to cellular), start again from step 1.
5. A user setting **"Always use TCP 443"** skips UDP.
6. Hysteresis against flapping: after a switch back to UDP fails within a short time, stay
   on TCP longer (back-off up to 30 min).

Exact timers are left to the builder within these limits.

### Ports and deployment

- Edge: publish the session server on TCP 443. `-listen` keeps its default `:8443` so
  existing deployments do not change; deploy files and docs recommend `:443` (or a 443→8443
  port mapping) and a `SessionURL` without a port. The container needs
  `CAP_NET_BIND_SERVICE` if it binds 443 directly.
- The TCP fallback always uses the `SessionURL` host:port. An Edge whose `SessionURL` is not on
  443 still works on UDP, and its TCP fallback helps only where that port is open.
- Control Plane: recommend 443 in deploy files and docs (Helm `values.yaml`, compose, the
  install guide). No code change: the URL is already configurable.
- Dev stack: a compose override that drops UDP to the Edge (iptables in the client container)
  for the e2e test.

### Status and UI

- `Status()` JSON gains `"transport": "udp" | "tcp"`.
- Flutter: the connection card shows "Connected (TCP 443)" on TCP; a "Always use TCP 443"
  switch in the connection settings.
- A new engine method sets the transport preference (`"auto"` | `"tcp"`).

### MTU and performance

- TCP mode has no fragmentation issue; keep the session MTU from `SessionResponse`.
- TCP over TCP loses throughput under packet loss ("TCP meltdown"). This is acceptable for a
  fallback and is why UDP is retried. Measure throughput and latency against UDP in the dev
  stack and record it in the docs (ADR-0037 targets apply only to UDP).
- Disable Nagle (`SetNoDelay(true)`, the Go default) and write one frame per `Write`.

## Contract changes (need the lead's approval)

- `pkg/api/types.go`: add the constant `WGOverTLSALPN = "opensase-wg/1"`. No wire type change.
- `mobile/api.go`: `Status()` documents the new `transport` field, and a new method
  `SetTransport(mode string) error` (`"auto"`, `"tcp"`).
- `pkg/pqsession`: no change.

## Security notes

- The PQ property of the tunnel does not change: the inner WireGuard keeps the PSK from
  ADR-0002, and the outer TLS is hybrid PQ too.
- The new handler parses frame lengths from the network: bound them (maximum WireGuard
  packet size), add a fuzz target and table tests for the framing.
- Resource limits per device and per Edge (connections, buffered frames) so a device cannot
  exhaust the Edge.
- Threat model: add the TCP tunnel endpoint to `THREAT_MODEL.md`.

## Tests

- Unit: framing (table + fuzz), Edge bind (UDP and TCP endpoints, roaming between them),
  client bind modes, fallback state machine with a fake clock (UDP ok, UDP blocked, UDP
  returns, flapping, network change, forced TCP).
- Edge: a connection without a device cert, with a revoked cert, or without a session is
  refused; ALPN `h2` still reaches the session API.
- e2e (dev stack): UDP to the Edge blocked, the client connects over TCP 443 and passes
  traffic; UDP unblocked, the client returns to UDP.
- Android emulator: the TCP socket is protected (no loop into the TUN).

## Docs

- New ADR (next free number) that records this decision and amends the ADR-0002
  "Consequences" line on the fallback transport.
- `docs/mobile-client.md`, the deployment guide (ports), troubleshooting (networks with
  TLS inspection are not supported).

## Left to the builder

- Package layout of the binds and the fallback state machine.
- Exact timers within the limits above, buffer sizes, connection limits.
- How the desktop clients (Linux, Windows) expose the "Always TCP" setting, following the
  Android pattern.
