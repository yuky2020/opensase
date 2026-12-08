# How to publish a UDP app

Publish internal UDP services—such as internal DNS, RADIUS, VoIP, or industrial protocols—through a ZTNA Connector by adding UDP ports to a private app definition.

**Who:** Tenant admin (role: `admin` or `policy-editor`) and Operator (to verify Edge host support)
**Before you start:**

- Deploy an online Connector in the target private network (see [How to publish a private app through a Connector](publish-a-private-app.md)).
- Confirm that each Edge serving your tenant supports UDP ZTNA:
  - Started with `-ztna-udp-listen` enabled (default `0.0.0.0:15002`; empty or `off` disables it).
  - Linux host with `CAP_NET_ADMIN`, kernel `TPROXY` support in the `iptables` (and `ip6tables` for IPv6) `mangle` table, and local policy routing.

## Steps

=== "Portal"

    1. Open **Private apps** in the navigation menu.
    2. Click **New private app**, or click **Edit** on an existing app.
    3. Fill in **ID**, **Name**, **Domains**, and **Connector group**.
    4. Enter the allowed UDP port numbers or ranges in **UDP ports** (for example `53, 1812-1813`). Leave **TCP ports** empty if the app uses UDP only.
    5. Optionally restrict **Users (IDs or emails; empty = every user)**.
    6. Click **Save** in the dialog, then click **Save** in the top action bar.

=== "CLI"

    1. Export the existing apps so you do not overwrite them:

        ```sh
        opensasectl app list -tenant <tenant> -json > apps.json
        ```

    2. Add or edit an app entry in `apps.json` with `udpPorts`:

        ```json
        [
          {
            "id": "internal-radius",
            "name": "Internal RADIUS",
            "domains": ["radius.corp.internal"],
            "ports": [],
            "udpPorts": [{"from": 1812, "to": 1813}],
            "connectorGroup": "default"
          }
        ]
        ```

    3. Apply the updated list:

        ```sh
        opensasectl app set -tenant <tenant> -file apps.json
        ```

## Limits and behaviour

- **Datagram size:** Maximum `8192` bytes per UDP datagram.
- **Idle timeout:** `60` seconds per UDP flow (`30` seconds for destination port `53`).
- **Concurrency:** Up to `256` concurrent UDP flows per device per Edge.
- **Transport:** Each UDP flow is carried over an HTTP/2 TCP stream (`POST /v1/dial-udp`) on the Connector broker channel. Under packet loss, head-of-line blocking can add latency.

## Check that it works

1. On a connected device of an entitled user, send a UDP request to the app domain and port (for example `dig @dns.corp.internal example.com` for a UDP port 53 app).
2. Open **Activity** in the portal and look for a `udp` flow in layer `ztna` with rule `ztna:<app-id>` and non-zero **Bytes out/in**.

## If something goes wrong

- **UDP packets time out while TCP apps work:** Check Edge logs for `TPROXY` or policy-routing errors. The Edge host requires `CAP_NET_ADMIN` and kernel `xt_TPROXY` support, and `-ztna-udp-listen` must not be `off`.
- **Connector refuses the flow (HTTP `403`):** The Connector verifies both the target domain and that the destination port is listed in `udpPorts`. Confirm the port is in **UDP ports**, not **TCP ports**.
- **Large UDP packets are dropped:** Datagrams larger than `8192` bytes exceed the broker framing limit. Lower the application payload size or MTU.
- **New UDP flows stop working on a busy device:** The device reached the limit of `256` concurrent UDP flows on that Edge. Wait for idle flows to expire (30–60 seconds).

## Related

- [How to publish a private app through a Connector](publish-a-private-app.md)
- [Private apps and Connectors (ZTNA)](../admin/private-apps.md)
- [ADR-0049: UDP applications through the Connector](../adr/0049-connector-udp.md)
