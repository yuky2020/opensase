# Connector

A Connector gives users access to private apps without opening a port in your firewall. You install
it in the network where the apps are; it connects out to the Edges. To set one up, follow
[Publish a private app](../kb/publish-a-private-app.md).

```mermaid
flowchart LR
    U["User's device"] == "tunnel" ==> E["Edge"]
    C["Connector"] == "outgoing connection" ==> E
    C --> A[("Private app")]
    C --> D[("Company DNS")]
```

## What it does

- **Private apps.** When a permitted user opens an app, the Edge asks the Connector to connect to
  it. TCP and UDP apps are supported ([ADR-0013](../adr/0013-ztna-connector.md),
  [ADR-0049](../adr/0049-connector-udp.md)).
- **Internal DNS.** It asks your DNS servers for the zones you forward
  ([ADR-0063](../adr/0063-dns-zones-through-a-connector.md),
  [guide](../kb/set-up-internal-dns.md)).
- **Exit for chosen public sites.** Traffic can leave from your network instead of from the Edge
  ([ADR-0060](../adr/0060-forwarding-control.md),
  [guide](../kb/send-traffic-out-through-a-connector.md)).

## Groups and availability

Every Connector belongs to a *group*, and an app names the group that reaches it. Install two
Connectors in the same group for redundancy: each keeps a connection to every Edge, and an Edge uses
another one of the group when one is gone.

## Connections

| To | Protocol | For |
|---|---|---|
| Control Plane | Post-quantum mutual TLS | Enrolment, certificate renewal, configuration |
| Every Edge, TCP `8444` | Post-quantum mutual TLS with HTTP/2 | Requests from the Edge |
| Private apps | TCP or UDP | The app traffic |
| Your DNS servers | UDP or TCP `53` | Names of private apps and forwarded zones |

It opens no listening port.

## Security

- **Its own check.** The Connector connects only to the apps, DNS servers and names in its own
  configuration from the Control Plane. A compromised Edge cannot use it to explore your network.
- **Refused addresses.** Private apps never resolve to loopback or link-local addresses. Public
  names in forwarding rules never resolve to private ones.
- **Identity.** It enrols with a one-time key, then uses a 24-hour certificate that it renews
  itself.

## When something fails

- **The Control Plane does not answer:** a running Connector keeps its configuration and its
  connections to the Edges.
- **No Connector of the group is connected:** private apps and forwarded DNS zones of that group do
  not work. There is no fallback to the public DNS, which would see internal names.
- **It does not come online:** see
  [Private app unreachable](../kb/troubleshoot-private-app-unreachable.md).

## UDP applications

Private applications can expose UDP ports alongside or instead of TCP via `PrivateApp.UDPPorts` (ADR-0049, issue #108).

- **Broker stream (`POST /v1/dial-udp`).** Each client UDP 4-tuple opens one full-duplex HTTP/2 stream over the existing outbound PQ mTLS broker link. Request headers match `/v1/dial` (`X-OpenSASE-Target`, `X-OpenSASE-App`, `X-OpenSASE-Device`). The Connector enforces the same second-point authorization check against its own `ConnectorConfig.Apps` (`UDPPorts`) and SSRF address filter before resolving the target name and dialling a connected UDP socket (`5s` dial timeout).
- **Framing.** Both directions carry length-prefixed datagrams on the HTTP/2 stream: a 2-byte big-endian unsigned length followed by the raw UDP payload, flushed per datagram. Zero-length payloads are allowed; payloads larger than `8192` bytes (`api.BrokerMaxDatagram`) are rejected and close the stream.
- **Limits and idle timeouts.** The Connector enforces an idle read deadline of `60s` (`30s` when the destination port is `53`), refreshed on datagrams in either direction. Any error on the local UDP socket or HTTP/2 stream ends the flow cleanly and logs open/close with payload byte counts.
- **Head-of-line blocking.** Because all TCP and UDP streams share the Connector's TCP/HTTP/2 link to the Edge, packet loss on the Edge-to-Connector WAN link causes TCP retransmissions that can briefly stall datagrams on other streams until the lost segment arrives. UDP applications over the Connector are suited for internal DNS, NTP, RADIUS, Syslog, and moderate-rate enterprise UDP rather than latency-critical media over lossy WAN links (HTTP/3 / QUIC datagrams are deferred to a later phase).
