# ADR-0049: UDP applications through the Connector

Status: Proposed (2026-12-07). Tracks issue #108. Contract changes need the lead's approval
(`pkg/policy/types.go`, `pkg/api/types.go`).

## Context

ZTNA private applications (ADR-0013) carry TCP only (`PrivateApp.Ports` in
`pkg/policy/types.go` is TCP only). Internal DNS servers, VoIP, RADIUS, and industrial
protocols require UDP.

## Decision

- **Policy.** Add `PrivateApp.UDPPorts []PortRange`. `PrivateApp.Ports` stays TCP for backward
  compatibility.
- **Contract changes (need the lead's approval):**
  - `pkg/policy/types.go`: add `PrivateApp.UDPPorts []PortRange`.
  - `pkg/api/types.go`: update the broker channel comment and constants for `POST /v1/dial-udp`
    and the 8192-byte datagram framing limit.
- **Edge diversion and UDP listener.** The Edge diverts UDP packets from the tunnel to the
  synthetic prefix (`SyntheticPrefix` `100.96.0.0/12`, and `SyntheticPrefix6`
  `fd7a:5a5e:5::/96` when IPv6 is enabled) using an `iptables` (and `ip6tables`) `TPROXY` rule
  to a UDP listener. The rule is installed like `redirectZTNA` and `ensureRedirect` in
  `internal/edge/edge.go`. The listener enables `IP_TRANSPARENT` and recovers each datagram's
  original destination via `IP_RECVORIGDSTADDR`. Each `(device, source port, destination)`
  tuple forms one flow.
- **Broker protocol.** For each UDP flow, the Edge opens one HTTP/2 stream `POST /v1/dial-udp`
  over the existing inverted HTTP/2 Connector channel (`internal/edge/broker.go`), sending the
  same headers as `POST /v1/dial` (`BrokerHeaderTarget`, `BrokerHeaderApp`,
  `BrokerHeaderDevice`). Both directions frame each datagram as a 2-byte big-endian length
  followed by the payload, at most 8192 bytes per datagram.
- **Connector.** The Connector (`internal/connector/connector.go`) handles `POST /v1/dial-udp`,
  verifies the target name and port against `UDPPorts` in its `ConnectorConfig.Apps` (answering
  `403` otherwise, as with TCP), dials the target over UDP, and relays framed datagrams.
- **Limits, policy, and logging.**
  - Idle timeout is 60 seconds, or 30 seconds for destination port 53.
  - Each device is limited to 256 concurrent UDP flows per Edge.
  - Each flow is evaluated against the device's policy snapshot like TCP (protocol `udp`).
  - Flows emit `FlowRecord` entries with byte counts (`BytesOut`, `BytesIn`).

## Consequences

- Carrying UDP datagrams over an HTTP/2 TCP stream introduces head-of-line blocking, which adds
  latency under packet loss. This trade-off is acceptable for the first version.
- `TPROXY` adds `mangle` table rules and local policy routing on the Edge host alongside the
  existing `nat` `REDIRECT` rules, still covered by `CAP_NET_ADMIN`.
- Existing TCP private applications remain unchanged because `PrivateApp.Ports` keeps its
  meaning.

## Not decided here

- HTTP/3 datagrams (RFC 9297) once the broker moves to QUIC.
- UDP for Device mesh.
