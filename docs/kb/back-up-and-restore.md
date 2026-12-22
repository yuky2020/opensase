# How to back up and restore the Control Plane

Back up and restore the Control Plane database, PKI directory, and `ca-kek.key` sealing key for SQLite or PostgreSQL deployments.

**Who:** Operator (super-admin)
**Before you start:**

- Identify your database backend: SQLite (`controlplane.db`) or PostgreSQL (`$OPENSASE_DB`).
- Locate your PKI directory (`-pki`, default `pki`), which contains `root.crt`, `root.key`, `controlplane.crt`, `controlplane.key`, `snapshot.key`, `ca-kek.key`, and `edges.json`.

!!! warning "Always back up `ca-kek.key` with the database"
    Tenant intermediate CAs, web inspection CAs, local users' TOTP seeds, OIDC and SAML secrets, and log export credentials in the database are sealed with `ca-kek.key` (AES-256-GCM). A restore needs the `ca-kek.key` that was in use when the backup was taken; after rotating the key ([How to rotate the installation key](rotate-the-installation-key.md)), keep the old key with older backups. Without the matching key, the Control Plane cannot open sealed secrets and fails with `wrong key encryption key or tampered row` or `wrong key or tampered value`.

## Steps

### Back up SQLite

1. Create a consistent live backup while the Control Plane is running (`VACUUM INTO`, mode `0600`):

    ```sh
    opensasectl store backup -db /data/controlplane.db -o /backups/controlplane-backup.db
    ```

2. Archive the PKI directory at the same time:

    ```sh
    tar -czf /backups/pki-backup.tar.gz -C /path/to/pki .
    ```

!!! tip "Scheduled SQLite backups"
    To automate SQLite and PKI backups on the Control Plane, pass `-backup-dir /backups` (with optional `-backup-every 24h` and `-backup-keep 7`). The leader writes `controlplane-<UTC-timestamp>.db` and `pki-<UTC-timestamp>.tar.gz` (both mode `0600`).

### Restore SQLite

1. Stop the Control Plane.
2. Move the existing database file aside:

    ```sh
    mv /data/controlplane.db /data/controlplane.db.old
    ```

3. Restore and verify the backup (this checks pending migrations and the audit hash chain):

    ```sh
    opensasectl store restore -from /backups/controlplane-backup.db -to /data/controlplane.db
    ```

4. Restore the matching PKI directory:

    ```sh
    tar -xzf /backups/pki-backup.tar.gz -C /path/to/pki
    ```

5. Start the Control Plane.

### Back up and restore PostgreSQL

1. Create a custom-format dump and archive the PKI directory:

    ```sh
    pg_dump -Fc -d "$OPENSASE_DB" -f opensase-postgres.dump
    tar -czf pki-postgres-backup.tar.gz -C /path/to/pki .
    ```

2. To restore, stop all Control Plane replicas, restore the dump, verify the identical `pki/` directory (including `ca-kek.key`) is mounted on all replicas, and start the replicas:

    ```sh
    pg_restore --clean --if-exists -d "$OPENSASE_DB" opensase-postgres.dump
    ```

## Check that it works

1. Verify the Control Plane is ready: `curl -f http://127.0.0.1:9090/readyz`.
2. Verify the admin audit hash chain:

    ```sh
    opensasectl audit verify
    ```

3. Confirm tenants and devices appear with `opensasectl devices -tenant <tenant>`.

## If something goes wrong

- **`audit chain broken at entry N` during `store restore`:** The backup database was modified or corrupted. Restore an earlier clean backup.
- **`wrong key encryption key or tampered row` at startup:** The restored `pki/ca-kek.key` does not match the database. Restore the PKI archive taken with that database backup.
- **Erased users still appear in older backups:** User data erased through the admin API or SCIM remains in older backups until those backups expire.

## Related

- [How to rotate the installation key](rotate-the-installation-key.md)
- [How to run the Control Plane on PostgreSQL with several replicas](use-postgresql-and-replicas.md)
- [How to upgrade OpenSASE](upgrade-opensase.md)
- [Backup and restore guide](../operations/backup.md)
