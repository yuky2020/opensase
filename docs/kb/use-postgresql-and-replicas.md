# How to run the Control Plane on PostgreSQL with several replicas

Move the Control Plane from single-node SQLite to PostgreSQL so you can run multiple active replicas with automatic leader election.

**Who:** Operator (super-admin)
**Before you start:**

- Provision a PostgreSQL database and user reachable from every Control Plane replica.
- Back up your existing SQLite database and PKI directory ([How to back up and restore the Control Plane](back-up-and-restore.md)).
- Ensure every replica can mount the exact same PKI directory, including `root.crt`, `root.key`, `controlplane.crt`, `controlplane.key`, `snapshot.key`, `ca-kek.key`, and `edges.json`.

## Steps

1. If you have an existing SQLite installation, stop the Control Plane so the database does not change during migration.

2. Copy the SQLite data into the empty PostgreSQL database with `opensasectl store migrate` (use `OPENSASE_DB` so the password stays off the command line):

    ```sh
    OPENSASE_DB="postgres://<user>:<password>@<pg-host>:5432/opensase?sslmode=verify-full" \
      opensasectl store migrate -from /data/controlplane.db
    ```

    The command runs schema migrations (`migrations/postgres/*.sql`), copies all tables in one transaction, updates sequences, checks row counts, and verifies the audit hash chain.

3. Configure every Control Plane replica to use the PostgreSQL URL and the shared PKI directory:

    - **Standalone / Compose:** Set `OPENSASE_DB="postgres://..."` (or `-db`) and mount the same `/pki` directory (including `ca-kek.key`) on every replica.
    - **Kubernetes (Helm):** Store the `postgres://` URL in a Secret and install or upgrade `opensase-controlplane` with:

        ```sh
        helm upgrade --install cp oci://ghcr.io/yuky2020/charts/opensase-controlplane \
          --version <version> -n opensase \
          --set controlURL=https://<control-host>:9443 \
          --set database.type=postgres \
          --set database.postgres.existingSecret=<pg-secret-name> \
          --set replicas=2
        ```

4. Start the Control Plane replicas behind your load balancer.

!!! note "How leader jobs work"
    One replica holds a PostgreSQL session-level advisory lock and runs singleton jobs: flow and audit retention, snapshot re-signing, audit head logging, and blocklist updates. Other replicas retry every 15 seconds and take over within about 15 seconds if the leader stops. Cross-replica policy wake-ups use PostgreSQL `LISTEN`/`NOTIFY`, and new tenant CAs reach other replicas within 30 seconds.

## Check that it works

1. Check readiness on each replica's `-ops-listen` address:

    ```sh
    curl -i http://127.0.0.1:9090/readyz
    ```

2. Check the `opensase_cp_leader` metric on `/metrics` across all replicas. Exactly one replica must report `1`, and the others `0`.
3. In the admin portal, open **Status** and verify the **Leader** card shows `Yes` (or `No` when connected to a follower) and **Audit chain** shows `OK`.

## If something goes wrong

- **`wrong key encryption key or tampered row`:** A replica mounted a different `ca-kek.key`. Mount the identical 32-byte `ca-kek.key` file on every replica.
- **`opensasectl store migrate` fails on non-empty database:** The target PostgreSQL database must have zero rows in `tenants`. Create a fresh database and retry.
- **`opensase_cp_leader` is `0` on all replicas:** Check PostgreSQL connectivity (`/readyz` returns `503 database unreachable`) and inspect `pg_locks` where `locktype = 'advisory'`.
- **Scheduled backups via `-backup-dir` do not run:** `-backup-dir` is for SQLite only. Use `pg_dump` for PostgreSQL backups.

## Related

- [How to back up and restore the Control Plane](back-up-and-restore.md)
- [How to deploy OpenSASE on Kubernetes](deploy-on-kubernetes.md)
- [ADR-0033: PostgreSQL and replicas](../adr/0033-postgresql-and-replicas.md)
- [Troubleshooting — Leader not elected](../operations/troubleshooting.md#6-leader-not-elected)
