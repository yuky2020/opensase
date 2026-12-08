# ADR-0052: Two uplinks on the Branch Connector

Status: Accepted (2026-12-08).

## Context

ADR-0041 protects a branch office from the failure of one connector box (VRRP pair). It does
not protect from the failure of the Internet line: when the only uplink goes down, the site
is cut off. Small offices often have a second line (fibre and LTE, or two providers).

## Decision

- The connector (gateway mode of the Linux client, ADR-0015, and the `opensase-branch` image)
  accepts up to 2 uplinks in priority order:
  `-wan eth0=192.0.2.1,wwan0=198.51.100.1` (interface and next hop; next hop optional for
  point-to-point links), image variable `OPENSASE_WAN`.
- Steering: the connector's own traffic (WireGuard outer UDP, the HTTPS session and Control
  Plane connections) already leaves on marked sockets (`clientnet.MeshMark`) and on host
  routes for the Edge addresses (`clientnet` bypass routes). With `-wan`, it installs one
  routing table per uplink and points that traffic at the table of the active uplink (an
  `ip rule` for the mark, and the bypass routes through the active uplink's next hop). LAN traffic is not routed by these tables: it only enters the tunnel.
- Health check per uplink, every 2 seconds, bound to the interface (`SO_BINDTODEVICE`): a TCP
  connect to the Edge session port, with a 1 second timeout.
  - An uplink is down after 3 failed checks in a row, up again after 5 good checks in a row
    (hysteresis, no flapping).
  - The active uplink is the first healthy one in priority order. When the primary comes back,
    the connector returns to it after the 5 good checks.
- Switch: the connector changes the `ip rule` target and sends a WireGuard keepalive at once.
  WireGuard roams on authenticated packets, so the Edge learns the new outer address without
  a new session; flows inside the tunnel continue. Expected cut: under 10 seconds.
- Edge choice stays as today (priority, then latency); it runs on the active uplink.
- Probes: each uplink has its own routing table (default route through that uplink) and its
  own socket mark, so the check of the standby uplink really leaves on it while the
  connector's traffic uses the active one.
- Visibility: `/healthz` is unchanged (the VRRP check uses it); a new `GET /uplinks` on the
  health server answers JSON with the uplinks, their state and the active one; a log line on
  every switch. Showing the active
  uplink in the portal site status is a later step (it needs a report from the connector).
- Not in this ADR: load balancing over both uplinks, choosing the uplink per application,
  more than 2 uplinks. Each needs more than one tunnel and is a later decision.

## Consequences

- A site survives the loss of one line with a short cut, without a second box.
- With the VRRP pair, each box can have its own two uplinks.
- The connector needs `CAP_NET_ADMIN` (it already has it) and the uplink interfaces in its
  network namespace (host network for the image, as today).
- Work order: route tables and rules in `internal/clientnet` ; health checker and switch logic
  with unit tests (fake clock and fake prober) ; flags and image variable ; `/healthz` and site
  status ; e2e with two Docker networks as uplinks, one cut with `ip link set down`.
