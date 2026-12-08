# How to monitor OpenSASE with Prometheus and Grafana

Enable the operational HTTP endpoints on the Control Plane and Edges, scrape Prometheus metrics, and load the OpenSASE alert rules.

**Who:** Operator (super-admin)
**Before you start:**

- Have a running Prometheus server (and optionally Grafana to build dashboards from the scraped metrics).
- Decide an internal address for `-ops-listen` on each Control Plane and Edge host (for example `127.0.0.1:9090` and `127.0.0.1:9091`).

!!! warning "Keep `-ops-listen` internal"
    The operational endpoints serve plain HTTP with no authentication. Bind `-ops-listen` only to localhost or a private monitoring network.

## Steps

1. Start the Control Plane and each Edge with `-ops-listen`:

    ```sh
    controlplane ... -ops-listen 127.0.0.1:9090
    edge ... -ops-listen 127.0.0.1:9091
    ```

    In Kubernetes, both Helm charts expose `/metrics`, `/healthz`, and `/readyz` on the ClusterIP Service `<release>-...-ops`.

    | Endpoint | Purpose |
    |---|---|
    | `/healthz` | Liveness check (`200 ok` while the process runs). |
    | `/readyz` | Readiness check (`200 ready` when dependencies are ready; `503` otherwise). |
    | `/metrics` | Prometheus text exposition format. |

2. Add scrape jobs named `opensase-controlplane` and `opensase-edge` to your Prometheus configuration (the example alert rules match these exact job names):

    ```yaml
    scrape_configs:
      - job_name: opensase-controlplane
        static_configs:
          - targets: ["<cp-ops-host>:9090"]
      - job_name: opensase-edge
        static_configs:
          - targets: ["<edge-ops-host>:9091"]
    ```

3. Load the example alert rules from `deploy/observability/alerts.yml` into Prometheus. They cover:
   - `OpenSASEControlPlaneDown` and `OpenSASEEdgeDown`
   - `OpenSASEEdgeNotReporting` (`opensase_edge_peer_sync_age_seconds > 300` or `< 0`)
   - `OpenSASECertificateExpiring` (under 14 days remaining)
   - `OpenSASECategoryListStale` (older than 3 days)
   - `OpenSASESnapshotFailures`, `OpenSASEAuditChainBroken`, `OpenSASEEnrolmentFailures`, `OpenSASEFlowBacklog`, and `OpenSASENoLeader`

4. In Grafana, add your Prometheus instance as a data source and chart the key metrics:
   - Control Plane: `opensase_cp_devices`, `opensase_cp_edge_sessions{edge}`, `opensase_cp_leader`, `opensase_cp_audit_chain_ok`, `opensase_cp_certificate_expiry_seconds{cert}`, `opensase_cp_http_requests_total{class}`, `opensase_cp_enroll_failures_total`, `opensase_cp_snapshot_failures_total`, `opensase_cp_geo_data_age_seconds`, `opensase_cp_export_lag`.
   - Edge: `opensase_edge_sessions`, `opensase_edge_devices`, `opensase_edge_peer_sync_age_seconds`, `opensase_edge_peer_sync_failures_total`, `opensase_edge_flow_backlog`, `opensase_edge_dns_queries_total`, `opensase_edge_blocks_total{layer}`, `opensase_edge_certificate_expiry_seconds`.

## Check that it works

1. Query the endpoints directly from the monitoring host:

    ```sh
    curl -f http://<cp-ops-host>:9090/healthz
    curl -f http://<cp-ops-host>:9090/readyz
    curl -s http://<cp-ops-host>:9090/metrics | head -n 20
    ```

2. In Prometheus, open **Status > Targets** and confirm both `opensase-controlplane` and `opensase-edge` show state `UP`.
3. Without Prometheus, super-admins can view the same health summary on the admin portal **Status** page (`GET /v1/admin/status`).

## If something goes wrong

- **`/readyz` returns `503 database unreachable`:** Check Control Plane database connectivity or SQLite file permissions.
- **`/readyz` returns `503 web category list not loaded yet`:** The Control Plane has `-categories-url` set and has not finished downloading the UT1 list yet.
- **`/readyz` on Edge returns `503 no peer feed or cached state yet`:** The Edge cannot reach the Control Plane and has no cached state in `-state-dir`.
- **Alerts do not fire:** Confirm your Prometheus `job_name` values are `opensase-controlplane` and `opensase-edge`.

## Related

- [How to renew and rotate certificates](renew-certificates.md)
- [Monitoring guide](../operations/monitoring.md)
- [Metrics reference](../reference/metrics.md)
- [Deployment status](../admin/status.md)
