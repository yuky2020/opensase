# How to turn on intrusion prevention

Inspect forwarded tunnel traffic with Suricata on an OpenSASE Edge to detect or block exploits and command-and-control traffic, then review alerts in **Activity**.

**Who:** Operator (Edge sidecars and flags) and Tenant admin (role: `admin` to change the tenant IPS mode; any tenant role to view alerts)
**Before you start:**

- Budget extra CPU and memory on each Edge host (at least 512 MiB to 2 GiB RAM per Suricata sidecar).
- Ensure the Edge host has `NET_ADMIN` and iptables/nftables support for `mangle/FORWARD` (`NFQUEUE`).
- Decide whether inline prevention should **fail open** (default, passes traffic if Suricata stops) or **fail closed** (`-ips-fail-closed`, drops queued packets if Suricata stops).

!!! note "What IPS inspects"
    Suricata inspects forwarded tunnel traffic traversing `mangle/FORWARD` only. It does not inspect ZTNA brokered private-app streams or the decrypted TLS inspection path.

## Steps

### 1. Deploy the Suricata sidecars on the Edge (Operator)

The Edge listens on `-ips-eve-socket` (default `/run/opensase-ips/eve.sock`) and steers traffic to `-ips-queue` (default `0`, `NFQUEUE`) for `prevent` mode and `-ips-detect-queue` (default `1`, `NFQUEUE`, always fail-open) for `detect` mode. Pass `-ips-eve-socket ""` to disable IPS completely.

=== "Docker Compose"

    Start the `suricata-ips` and `suricata-ids` sidecars (`jasonish/suricata:8.0.8`) with the `ips` profile in `deploy/dev/docker-compose.yml`:

    ```sh
    docker compose -f deploy/dev/docker-compose.yml --profile ips up -d
    ```

    For production Compose files, copy the `suricata-ips` and `suricata-ids` services and `deploy/suricata/` next to your Edge, share the `/run/opensase-ips` volume, and use `network_mode: host` if your Edge runs on the host network.

=== "Helm (Kubernetes)"

    Enable the sidecars in `deploy/helm/opensase-edge/values.yaml`:

    ```yaml
    ips:
      enabled: true
      queue: 0
      detectQueue: 1
      failClosed: false
      eveSocket: /run/opensase-ips/eve.sock
      localRulesConfigMap: ""
    ```

    Apply the Helm release. The chart mounts a shared `emptyDir` at `/run/opensase-ips` and passes the matching `-ips-*` flags to the Edge.

Both sidecars run `suricata-update` at startup and daily to refresh ET Open rules and reload Suricata with `SIGUSR2`. `suricata-ips` converts high-confidence exploit and malware classes to `drop` using `deploy/suricata/drop.conf`. To add custom rules, mount a file read-only at `/etc/suricata/local.rules` (or set `ips.localRulesConfigMap` in Helm).

To drop queued packets instead of failing open when `suricata-ips` is unavailable, pass `-ips-fail-closed` to `edge` (or set `ips.failClosed: true` in Helm).

### 2. Choose the tenant IPS mode (Tenant admin)

Requires the tenant `admin` role (or super-admin). **Detect** is the default for tenants that never set a mode; to disable IPS, set **Off** (`"mode": "off"`).

=== "Portal"

    1. Open **Policy** in the navigation menu and stay on the **Form** tab.
    2. In the **Intrusion prevention** card, choose a mode:
        - **Off:** tunnel traffic is not sent to Suricata. Set this explicitly to disable IPS.
        - **Detect (default):** inspects forwarded packets with `suricata-ids` and logs alerts without blocking. Traffic passes when `suricata-ids` is down.
        - **Prevent:** queues forwarded packets inline to `suricata-ips` and drops traffic matching `drop` rules.
    3. Click **Save** at the top of the **Policy** page.

=== "CLI"

    1. Download the current tenant policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Set `"ips": { "mode": "prevent" }` (or `"detect"`, the default for tenants that never set a mode; set `"mode": "off"` to disable IPS) in `policy.json`.
    3. Upload the updated policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

### 3. Review IPS alerts

=== "Portal"

    1. Open **Activity** in the navigation menu.
    2. Click the **IPS alerts** filter chip (or set **Layer** to `ips`).
    3. Check the **Verdict** (`Blocked` in prevent mode, `Allowed` in detect mode), severity badge (**High**, **Medium**, **Low**), signature, and hover the rule to see the rule ID (`ips:<sid>`).

=== "CLI"

    ```sh
    opensasectl flows -tenant <tenant> -limit 100 -json
    ```

    Look for records with `"layer": "ips"`, `"ruleId": "ips:<sid>"`, and the `"alert"` object. Alerts are deduplicated per `(device, sid, destination)` within 60 seconds and flow to any configured [SIEM or webhook export](export-logs-to-a-siem.md).

## Check that it works

1. Query the Edge `/metrics` endpoint (configured with `-ops-listen`):
    - Expect `opensase_edge_ips_up` to be `1` (at least one Suricata writer is connected to the EVE socket and sent a `stats` event within the last 60 seconds).
    - Expect `opensase_edge_ips_alerts_total{mode="detect"}` or `{mode="prevent"}` to increase when a signature triggers.
2. The portal **Status** page shows the IPS state of each Edge in the **IPS** column (Up, Down, or - when the Edge runs without IPS).
3. In **Activity**, confirm alerts appear under **IPS alerts** with rule ID `ips:<sid>`.

## If something goes wrong

- **`opensase_edge_ips_up` is `0`:** Verify `suricata-ips` and `suricata-ids` are running, share the `/run/opensase-ips` volume with the Edge, and use the same network namespace (`service:edge`, `network_mode: host`, or the same Kubernetes pod).
- **Prevent mode blocks all forwarded traffic when Suricata restarts:** You enabled `-ips-fail-closed` (`ips.failClosed: true`). Restore `suricata-ips` or remove `-ips-fail-closed` to fail open with `--queue-bypass`.
- **Cannot change the IPS mode in the portal:** Only tenant `admin` (and super-admin) can change **Intrusion prevention**; `policy-editor` and `viewer` see it read-only.
- **No alerts for private apps or HTTPS bodies:** IPS inspects `mangle/FORWARD` only; use [TLS inspection](turn-on-tls-inspection.md) and [malware scanning](scan-files-for-malware.md) for decrypted web payloads.

## Related

- [How to review activity, security events and the audit log](review-activity-and-audit.md)
- [How to export flows and audit logs to a SIEM or webhook](export-logs-to-a-siem.md)
- [How to monitor OpenSASE with Prometheus and Grafana](monitor-with-prometheus.md)
- [Edge](../components/edge.md#intrusion-prevention-suricata)
- [ADR-0046: Intrusion prevention on the Edge](../adr/0046-edge-ips.md)
