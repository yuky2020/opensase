# How to add an Edge

Generate certificates for a new Edge, register it on the Control Plane, configure its region and priority in `edges.json`, and enable automatic client failover.

**Who:** Operator (super-admin)
**Before you start:**

- Have a running Control Plane and access to the PKI directory (`pki/root.crt` and `pki/root.key`).
- Prepare a Linux host or container with `/dev/net/tun`, `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE`, and `net.ipv4.ip_forward=1`.
- Open inbound ports on the Edge host:
  - `8443/tcp`: client session setup (`-listen`)
  - `8444/tcp`: ZTNA Connector broker (`-broker-listen`)
  - `51820/udp`: WireGuard tunnel (`-wg-port`)

## Steps

1. Generate the new Edge certificate and WireGuard key using the existing root CA:

    ```sh
    mkdir -p pki/<edge-id>-init
    cp pki/root.crt pki/root.key pki/<edge-id>-init/
    opensasectl pki init -dir pki/<edge-id>-init \
      -edge-id <edge-id> \
      -region <region> \
      -session-url https://<edge-host>:8443 \
      -wg-endpoint <edge-host>:51820 \
      -broker-addr <edge-host>:8444 \
      -edge-san <edge-host>
    ```

    Copy only `pki/<edge-id>-init/edge/` (`root.crt`, `edge.crt`, `edge.key`, `edge-wg.key`) to the new Edge host. Never copy `root.key` to an Edge.

2. Add the new Edge entry from `pki/<edge-id>-init/edges.json` into the Control Plane's `pki/edges.json` array. Set `"priority"` (lower runs first; default `0`) if you want primary/secondary ordering, and optionally `"backboneEndpoint"` (`host:port` where other Edges reach this Edge's backbone, UDP WireGuard and TCP PSK exchange; never sent to devices or Connectors):

    ```json
    {
      "id": "edge-2",
      "region": "eu-central",
      "sessionUrl": "https://edge2.example.com:8443",
      "wgEndpoint": "edge2.example.com:51820",
      "wgPublicKey": "<base64-public-key>",
      "brokerAddr": "edge2.example.com:8444",
      "backboneEndpoint": "edge2.example.com:51821",
      "priority": 1
    }
    ```

    Among Edges with the same priority, clients pick the one with the lowest measured latency (the nearest region) and fail over automatically if an Edge stops answering.

3. Restart the Control Plane so it loads the updated `edges.json`. Enrolled clients refresh the Edge list automatically from `GET /v1/edges`.

4. Register the Edge ID on the Control Plane (an unregistered Edge receives HTTP `403`):

=== "Portal"

    1. Sign in as super-admin and open **Edges**.
    2. Click **Register Edge**.
    3. Enter the **ID** matching `-edge-id` (`spiffe://opensase/edge/<edge-id>`). Leave **Tenant (Private Edge)** empty for a public multi-tenant Edge.
    4. Click **Create**.

=== "CLI"

    ```sh
    opensasectl edge add -id <edge-id>
    ```

5. Start the Edge process pointing at the Control Plane and its PKI directory:

    ```sh
    edge -control-url https://<control-host>:9443 \
      -pki /pki \
      -listen :8443 \
      -wg-port 51820 \
      -wg-endpoint <edge-host>:51820 \
      -broker-listen :8444
    ```

## Check that it works

1. Test the post-quantum TLS handshake and SPIFFE identity of the new Edge:

    ```sh
    opensasectl -url https://<edge-host>:8443 -ca pki/root.crt pq-check -edge-id <edge-id>
    ```

2. Confirm the Edge is listed and reporting:
   - CLI: `opensasectl edge list`
   - Portal: open **Status** and verify `<edge-id>` shows **Reporting: Yes** and its configured **Region**.

## If something goes wrong

- **Edge gets `HTTP 403 Forbidden` on sync:** The Edge ID is not registered or was revoked. Run `opensasectl edge list` to check.
- **Clients do not see the new Edge:** Verify the entry is in `pki/edges.json` and restart the Control Plane.
- **Clients connect to TCP `8443` but no traffic passes:** Check that UDP `51820` is open on the firewall and `net.ipv4.ip_forward=1` is set on the Edge host.

## Related

- [How to run a Private Edge for one tenant](run-a-private-edge.md)
- [How to monitor OpenSASE with Prometheus and Grafana](monitor-with-prometheus.md)
- [Edge component reference](../components/edge.md)
- [Sizing and scaling out](../operations/sizing.md)
