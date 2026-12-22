# Sizing

This page is for admins running OpenSASE self-hosted for a small company. It lists the 1.0 performance targets, what uses CPU, memory, and disk, and how to scale out.

## Targets for 1.0

One Edge with 2 vCPU and 4 GB RAM targets ([ADR-0037](../adr/0037-performance-targets.md)):

- 250 connected devices.
- 1 Gbit/s aggregate throughput without TLS inspection.
- 300 Mbit/s aggregate throughput with TLS inspection enabled.
- Under 5 ms added latency at the 95th percentile (p95) at half of those loads.

These are release targets, not guarantees on every host. They are checked before each release, and the measured results table below is the evidence.

## Measured results

| Release | Edge host | Devices | Mode | Throughput | p95 latency | Notes |
|---|---|---|---|---|---|---|
| 1.0.0-rc.5 | 2 vCPU, 4 GB (container limit) | 250 | latency | 20 Mbit/s | 6.67 ms | all connected, 0 failed requests |
| 1.0.0-rc.5 | 2 vCPU, 4 GB (container limit) | 20 | download | 4874 Mbit/s | | without TLS inspection |
| 1.0.0-rc.5 | 2 vCPU, 4 GB (container limit) | 20 | download | 4222 Mbit/s | | with TLS inspection |
| 1.0.0-rc.5 | 2 vCPU, 4 GB (container limit) | 125 | latency | 10 Mbit/s | 8.92 ms | with TLS inspection, about 26,000 requests/s |
| 1.0.0-rc.5 | 2 vCPU, 4 GB (container limit) | 125 + 10 | half load, fixed rate | 503 Mbit/s | 0.86 ms | without TLS inspection; idle p95 0.93 ms |
| 1.0.0-rc.5 | 2 vCPU, 4 GB (container limit) | 125 + 10 | half load, fixed rate | 151 Mbit/s | 0.49 ms | with TLS inspection; idle p95 0.85 ms |

Full results and method: [manual checklist, load test](../testing/manual-checklist.md#load-test-adr-0037). Latency is measured end to end on one host; the origin is on the local network, so real deployments add Internet latency.

## What uses resources

- **TLS inspection and DLP:** CPU is the main cost. Decrypting HTTPS, re-signing leaf certificates, and scanning request or download bodies add work to every inspected connection. Bypass domains that do not need inspection (`web.bypass`).
- **Malware scanning (ClamAV) and OCR:** Both use extra memory and CPU. They run in separate containers next to the Edge, so size their hosts or containers separately from the Edge itself.
- **Connected devices:** Memory per WireGuard peer is small. Traffic volume and inspection matter more than idle device count.
- **Flow logging and retention:** Flow records and digital experience samples grow the Control Plane database over time. By default, the Control Plane keeps flow records for 7 days (`-flow-retention`). Tenants can override this from 1 to 365 days ([ADR-0039](../adr/0039-per-tenant-retention.md)) in the admin portal (**Settings > Data retention**) or with `opensasectl retention set` ([CLI reference](../reference/cli.md#retention-get)). Enabling `dns.logQueries` also increases flow volume. Size database storage for your retention window.

## Scaling out

- **Add more Edges:** When one Edge is not enough, or when you want failover, run a second Edge and list both in `edges.json` (with an optional `"priority"`). Clients pick the Edge with the lowest connect time and fail over automatically if an Edge stops answering. See [Control Plane — Failure modes & HA](../components/control-plane.md#database-replicas-and-failures).
- **Control Plane:** The Control Plane does not forward user traffic. It handles enrolment, policy snapshots, and flow ingestion, so a small VM is enough for most installs.
- **PostgreSQL for larger installs:** SQLite is the default for a single Control Plane node. For higher availability or larger installs with several Control Plane replicas, use PostgreSQL ([ADR-0033](../adr/0033-postgresql-and-replicas.md)). You can migrate an existing SQLite database with `opensasectl store migrate` (see [Backup and restore](backup.md#migrating-sqlite-to-postgresql-opensasectl-store-migrate)).

## How to measure your own setup

Use the load generator in [`test/tools/loadgen/README.md`](https://github.com/yuky2020/opensase/blob/main/test/tools/loadgen/README.md) to test your own hardware and network path. It simulates enrolled clients against a stack and reports throughput and latency.

**See also:** [Monitoring](monitoring.md), [Manual test checklist](../testing/manual-checklist.md#load-test-adr-0037), [ADR-0037](../adr/0037-performance-targets.md), and [ADR-0033](../adr/0033-postgresql-and-replicas.md).
