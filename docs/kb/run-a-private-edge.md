# How to run a Private Edge for one tenant

Bind an Edge to a single tenant for on-premises deployment with local internet breakout, offline policy enforcement, and a local flow log.

**Who:** Operator (super-admin)
**Before you start:**

- Create the tenant ([How to create a tenant and its first admin](create-a-tenant.md)).
- Generate the Edge PKI files (`pki/edge/`) and add the Edge entry to `pki/edges.json` ([How to add an Edge](add-an-edge.md)).
- Create a writable state directory (mode `0700`) on the Edge host for the offline cache and flow log.

## Steps

1. Register the Edge bound to the tenant. Tenant binding is permanent: to move an Edge to another tenant, register a new Edge ID.

=== "Portal"

    1. Sign in as super-admin and open **Edges**.
    2. Click **Register Edge**.
    3. Enter the Edge **ID** (for example `site-milan`).
    4. Enter the tenant ID in **Tenant (Private Edge)**.
    5. Click **Create**.

=== "CLI"

    ```sh
    opensasectl edge add -id <edge-id> -tenant <tenant-id>
    ```

2. Restart the Control Plane if you added the Edge to `pki/edges.json`. Only devices and Connectors belonging to `<tenant-id>` receive this Edge in their Edge list.

3. Start the Edge with `-tenant`, `-state-dir`, and `-flow-log` (add `-allow-private` if tunnel clients need access to RFC 1918 site LANs):

    ```sh
    edge \
      -control-url https://<control-host>:9443 \
      -pki /pki \
      -tenant <tenant-id> \
      -state-dir /var/lib/opensase-edge \
      -flow-log /var/lib/opensase-edge/flows.jsonl \
      -allow-private \
      -listen :8443 \
      -wg-port 51820 \
      -wg-endpoint <edge-host>:51820 \
      -broker-listen :8444
    ```

!!! note "How offline operation works"
    After every Control Plane sync that changes state, the Edge writes signed caches into `-state-dir`: `state.json` (PKI bundle and peer feed), `categories.cache` (web categories), and `inspect-<tenant>.cache` (7-day TLS inspection intermediate). If the Control Plane is unreachable at startup, the Edge verifies these caches and serves already-enrolled devices and Connectors.

    Limits while offline: device certificates expire after 24 hours, `"ask"` verdicts fail closed, and new enrollments, policy changes, and revocations wait for the Control Plane to return.

## Check that it works

1. Run `opensasectl edge list` and confirm the Edge shows the bound tenant ID.
2. Confirm `/var/lib/opensase-edge/state.json` exists with mode `0600` after the first sync.
3. Send traffic through a connected device of that tenant and confirm JSONL records appear in `/var/lib/opensase-edge/flows.jsonl` (rotated to `flows.jsonl.1` at 64 MiB).

## If something goes wrong

- **Edge drops peers on sync:** Verify `-tenant` on the `edge` command matches the tenant ID used in `opensasectl edge add -tenant`.
- **Edge refuses to start offline:** Ensure the Edge completed at least one successful sync with the Control Plane while `-state-dir` was set, and that the Edge process owns `-state-dir`.
- **Other tenants' devices cannot connect:** This is expected. Both the Control Plane and the Edge reject devices from other tenants on a Private Edge.
- **Clients cannot reach the site LAN:** Add `-allow-private` (or `EDGE_ALLOW_PRIVATE=1` in Docker). Link-local, loopback, multicast, and the Edge's own addresses remain blocked.

## Related

- [How to add an Edge](add-an-edge.md)
- [ADR-0014: Private Edge](../adr/0014-private-edge.md)
- [Edge component reference](../components/edge.md#private-edge-adr-0014)
