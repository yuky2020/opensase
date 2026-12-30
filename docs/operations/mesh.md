# Device mesh

This guide is for operators and tenant admins configuring and troubleshooting device-to-device
mesh routing and direct WireGuard links. Enrolled devices of a tenant can reach each other when
a mesh rule allows it (ADR-0034). Without rules, device-to-device traffic is blocked.

```json
"mesh": {
  "rules": [
    {"id": "it-ssh", "from": {"users": ["it-admin"]}, "to": {"all": true},
     "protocol": "tcp", "ports": [{"from": 22}]},
    {"id": "nas", "from": {"all": true}, "to": {"devices": ["<nas device id>"]},
     "protocol": "tcp", "ports": [{"from": 445}]}
  ]
}
```

- Each rule allows flows from the `from` devices to the `to` devices. A selector picks
  `all` devices of the tenant, the devices of some `users`, or some `devices`.
- `protocol` is `tcp`, `udp`, `icmp` or `icmpv6`; empty means any (`icmp` matches both
  ICMPv4 and ICMPv6). `ports` empty means any port.
- Replies of an allowed flow always pass. A rule from A to B does not let B open flows to A.

## How traffic flows

- Every device keeps the same tunnel addresses (IPv4 and IPv6) on every Edge (issue #70).
- With an internal DNS zone, every device has a name `<device>.<user>.<zone>` (see
  [DNS security](dns-security.md#internal-dns)) with both `A` and `AAAA` records when IPv6
  is enabled on the Edge.
- In 1.0 mesh traffic goes through the Edge, which checks the target device's rules and
  records the flow.
  - Both devices must be connected to the same Edge.
  - Supports IPv4 (`100.64.0.0/10`) and, when IPv6 forwarding is enabled on the Edge, IPv6
    (`fd7a:5a5e::/64`).

## Direct links

Direct links let two devices with a mesh rule between them (in either direction) talk over a
direct WireGuard tunnel instead of through the Edge (issue #61, ADR-0034).

### Enable direct links

Set `mesh.directLinks` to `true` in the tenant policy (default `false`):

```json
"mesh": {
  "directLinks": true,
  "rules": [
    {"id": "it-ssh", "from": {"users": ["it-admin"]}, "to": {"all": true},
     "protocol": "tcp", "ports": [{"from": 22}]}
  ]
}
```

Traffic stays on the Edge path until the direct link is up, and falls back to the Edge path
when the direct link is down.

!!! warning "Edge inspection does not apply to direct links"
    The Edge does not see direct-link traffic. Edge-only controls (TLS inspection, DLP,
    malware scanning, and Edge flow logs) do not apply to it. Only the mesh rules, enforced
    by the devices, apply. Leave `directLinks` off where Edge inspection matters.

### Discovery and path choice

Both devices publish their mesh candidates and fetch eligible peers from the Control Plane, after which the device with the smaller device ID initiates a post-quantum mutual TLS handshake (`ALPN opensase-mesh/1`) on the peer's mesh port + 1 to derive the WireGuard PSK. If the direct WireGuard handshake does not complete within 5 seconds, traffic falls back to the Edge path.

```mermaid
sequenceDiagram
    participant A as Device A (smaller ID)
    participant CP as Control Plane
    participant E as Edge
    participant B as Device B

    A->>CP: POST /v1/mesh/candidates (WG key, mesh UDP port, LAN IPs)
    B->>CP: POST /v1/mesh/candidates (WG key, mesh UDP port, LAN IPs)
    A->>CP: GET /v1/mesh/peers
    CP-->>A: Peer B (LAN & public candidates, cert serial, WG key)
    B->>CP: GET /v1/mesh/peers
    CP-->>B: Peer A (LAN & public candidates, cert serial, WG key)

    A->>B: Dial TCP mesh port + 1
    A->>B: PQ mTLS (X25519MLKEM768, ALPN opensase-mesh/1) + hello
    Note over A,B: Both derive WireGuard PSK from TLS exporter

    A->>B: WireGuard handshake on mesh UDP port
    alt Handshake succeeds within 5 s
        A->>B: Direct WireGuard traffic (receiver enforces mesh rules)
    else No handshake within 5 s
        A->>E: Fallback: traffic keeps the Edge path
        E->>B: Forwarded through Edge
    end
```

- Each device reports its mesh WireGuard key, its mesh UDP port, and its LAN addresses to
  `POST /v1/mesh/candidates`. Entries are kept for 5 minutes and re-reported every 2 minutes.
- Every 60 seconds, each device calls `GET /v1/mesh/peers` for the peers it may link with:
  same tenant, direct links enabled for both, a mesh rule between them, and neither device
  posture-restricted.
- The Edge adds the public address it sees for each device, combined with that device's mesh
  port.
- The device tries LAN candidates first, then the public candidate, allowing 5 seconds per
  candidate for a WireGuard handshake.
- If no candidate works, traffic stays on the Edge path and the device retries after
  2 minutes.
- Public addresses only work behind NATs that keep the port. Behind other NATs, the Edge path
  is used.

### Handshake, enforcement, and ports

- Default ports are UDP `51821` (mesh WireGuard) and TCP `51822` (mesh TLS handshake, mesh
  port + 1). If those ports are taken, the client uses another free pair (UDP P and TCP P+1):
  first a port chosen by the system, then a random one between 20000 and 29999.
- The handshake uses TLS 1.3 restricted to X25519MLKEM768 with ALPN `opensase-mesh/1` and
  mutual device certificates checked against the provider root, same tenant, expected device,
  and the certificate serial and WireGuard key from discovery.
- The WireGuard PSK is derived from the TLS exporter with its own label, so it never equals an
  Edge PSK. The device with the smaller device ID initiates and rotates the PSK every
  30 minutes.
- The mesh WireGuard device accepts from each peer only that peer's tunnel `/32` and `/128`.
- The receiving device checks every new flow over a direct link against its signed snapshot's
  mesh rules (`MeshInbound`). It answers a refused TCP connection with a reset and UDP or ICMP
  with ICMP unreachable, drops anything not addressed to its own tunnel address, and re-checks
  live flows when the policy or peer list changes. The sending device's own firewall still
  applies.

### Platform notes

- **Linux:** mesh sockets are marked `0x6f73`. The nftables kill switch accepts that mark
  (only a process with `CAP_NET_ADMIN` can set it). Policy routing keeps LAN routes and sends
  the rest out the physical interface.
- **Windows:** LAN candidates only. A public candidate would need a host-wide route to the
  peer's public address, which would also take every other application's traffic to that
  address out of the tunnel, so peers that are not on the same LAN use the Edge path.
- **Android:** mesh sockets are protected from the VPN, and the app passes its LAN addresses.

### Check direct links

- In the client Status JSON, `meshDirectPeers` shows the number of active direct-link peers.
- Flow records for direct-link traffic have `where: "device-mesh"`, reported by both devices.

### Revocation

A peer that leaves the discovery list (revoked device, removed rule, or posture-restricted) or
whose certificate changes is torn down at the next poll, within about 60 seconds.

**See also:** [Device mesh admin guide](../admin/mesh.md), [DNS security](dns-security.md#internal-dns), and [Device posture](posture.md).
