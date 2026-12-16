# ADR-0056: WireGuard over TLS on TCP 443

Status: Accepted (2026-12-13). Contract changes approved by the lead (`pkg/api/types.go`,
`mobile/api.go`). Design: `docs/superpowers/specs/2026-12-13-wireguard-over-tls-443-design.md`.

## Context

A client needs the Control Plane (TCP 9443 by default), the Edge session port (TCP 8443) and
WireGuard (UDP 51820). Corporate Wi-Fi, hotels and guest networks often allow only TCP 443,
so the client cannot connect there. ADR-0002 planned MASQUE over QUIC as the fallback, but
QUIC is UDP 443 and does not help where UDP is blocked.

## Decision

1. **Transport.** WireGuard packets are carried in a TLS stream to the Edge session port.
   Each packet is one frame: a 2-byte big-endian length and the packet (`internal/wgtls`).
   WireGuard itself, its handshake and the post-quantum PSK of ADR-0002 do not change.
2. **One port, selected by ALPN.** The Edge session server also offers ALPN
   `opensase-wg/1` (`api.WGOverTLSALPN`). The Go `http.Server` hands those connections to
   the tunnel handler (`TLSNextProto`); `h2` and `http/1.1` still reach the session API. The
   TLS is the session TLS: `pqsession.Harden` (X25519MLKEM768 only) and a device certificate.
3. **Admission.** The Edge accepts a tunnel connection only from a device that has a session
   on that Edge set up with the same certificate. It re-checks this every 30 s, closes idle
   connections after 90 s, and keeps at most 2 connections per device (a new one closes the
   oldest). Frames are bounded (1 to 65535 bytes) and the parser is fuzzed.
4. **Bind.** On the Edge, a `conn.Bind` wraps the UDP bind and adds the TCP connections as
   endpoints; WireGuard roaming moves a peer between UDP and TCP. TCP endpoints print as
   `tcp/<addr>`, so they are never reported as mesh UDP endpoints (ADR-0034). On the client,
   a bind has three modes: UDP, TCP, and dual (TCP for traffic, plus handshakes and
   keepalives over UDP too, to probe whether UDP works again).
5. **Fallback, automatic.** The client tries UDP first. With no handshake and no UDP packet
   from the Edge within 5 s, it switches to TCP; a UDP path that worked and goes silent for
   135 s also switches. On TCP it probes UDP after 5 minutes for up to 150 s (one WireGuard
   rekey); a probe that fails, or UDP that fails again soon after a probe, doubles the
   interval up to 30 minutes. A network change or a new session starts again from UDP.
6. **User setting.** "Always use TCP 443" (`Engine.SetTransport("tcp")`, saved in the state
   directory) skips UDP. `Status()` reports `"transport":"udp"|"tcp"`. The desktop daemon
   exposes `GET/POST /v1/transport`; the Linux CLI has `-transport`.
7. **Ports.** `-listen` keeps its default `:8443`. Operators who want the fallback publish
   the session port, and the Control Plane, on 443. The fallback always uses the session URL's
   host and port.

## Not covered

- Networks that force an HTTP proxy or inspect TLS: the hybrid PQ handshake cannot pass, and
  there is no classic fallback (fail-closed, ADR-0002).
- Hiding OpenSASE traffic: the ALPN name is visible in the ClientHello.
- Device mesh direct links, the Edge backbone, branch sites and Connectors stay UDP.

## Consequences

- Clients connect from networks that allow only TCP 443, with the same post-quantum
  protection.
- TCP inside TCP is slower under packet loss. The fallback is for reachability; the client
  returns to UDP when it can.
- An Edge or client older than this release keeps working over UDP. A new client with an old
  Edge stays on UDP: the Edge does not offer the ALPN and the dial fails.
- The Edge session port becomes part of the data plane: the threat model covers it.
