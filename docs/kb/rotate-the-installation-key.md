# How to rotate the installation key

Replace the Control Plane installation key (`ca-kek.key`) and re-seal every secret stored in the
database.

**Who:** Operator (super-admin)
**Before you start:**

- Plan a short maintenance window. Every Control Plane replica must be stopped during rotation.
- Know the database path (SQLite file or PostgreSQL URL) and the PKI directory (`-pki`, default
  `pki`).
- Have `opensasectl` available (either on the host or inside the Control Plane container image).

## What the key protects

`ca-kek.key` is a 32-byte key in the PKI directory shared by every Control Plane replica. The
Control Plane uses it with AES-256-GCM to seal secrets in the database:

- tenant intermediate CA and web inspection CA private keys;
- local users' TOTP authenticator seeds;
- tenant OIDC client secrets;
- tenant SAML service provider private keys;
- log export `Authorization` headers and webhook signing secrets;
- kept tenant policy versions (policy history).

Plain-text copies of CA keys in the PKI directory are not covered by `ca-kek.key`.

## When to rotate

Rotate `ca-kek.key` when:

- you suspect the key file was leaked;
- a database backup and `ca-kek.key` may have been exposed together;
- an operator with access to the PKI directory leaves the team.

## Steps

### Plain install

1. Stop every Control Plane replica.

2. Back up the database and the current PKI directory ([How to back up and restore the Control Plane](back-up-and-restore.md)).

3. Re-seal every stored secret with a new key file. If the `-new-kek` file does not exist,
   `opensasectl` creates a fresh 32-byte key with mode `0600`:

    ```sh
    opensasectl store rotate-kek \
      -db /data/controlplane.db \
      -kek /pki/ca-kek.key \
      -new-kek /pki/ca-kek.key.new
    ```

    For PostgreSQL, pass `-db "$OPENSASE_DB"` instead of the SQLite file path.

    On success the command prints how many values were re-sealed. Everything runs in one database
    transaction.

4. Keep a copy of the old `ca-kek.key` with backups taken before this rotation, and nowhere else.

5. Move the new key over `ca-kek.key` with mode `0600`:

    ```sh
    chmod 600 /pki/ca-kek.key.new
    mv /pki/ca-kek.key.new /pki/ca-kek.key
    ```

6. If you run multiple Control Plane replicas, copy the new `ca-kek.key` (mode `0600`) to every
   replica.

7. Start all Control Plane replicas.

### Docker Compose

1. Stop the Control Plane service:

    ```sh
    docker compose stop controlplane
    ```

2. Back up `./data` (or PostgreSQL) and `./pki` ([How to back up and restore the Control Plane](back-up-and-restore.md)).

3. Run `opensasectl store rotate-kek` against the mounted data and PKI directories:

    ```sh
    docker run --rm --user "$(id -u):$(id -g)" --entrypoint /opensasectl \
      -v "$PWD/data:/data" \
      -v "$PWD/pki:/pki" \
      ghcr.io/yuky2020/opensase-controlplane:<version> \
      store rotate-kek \
      -db /data/controlplane.db \
      -kek /pki/ca-kek.key \
      -new-kek /pki/ca-kek.key.new
    ```

    For PostgreSQL, pass `-db "$OPENSASE_DB"` (with `--network` if PostgreSQL runs in Compose)
    instead of mounting `/data`.

4. Keep the old `./pki/ca-kek.key` only with backups taken before now, then move the new key into
   place with mode `0600`:

    ```sh
    chmod 600 ./pki/ca-kek.key.new
    mv ./pki/ca-kek.key.new ./pki/ca-kek.key
    ```

5. Copy `./pki/ca-kek.key` to any other Control Plane replica hosts.

6. Start the Control Plane:

    ```sh
    docker compose start controlplane
    ```

## Check that it works

1. Check the Control Plane logs for startup errors (no `wrong key encryption key` or
   `open sealed secret` messages).
2. Confirm the Control Plane is ready: `opensasectl info`, or `curl -f http://127.0.0.1:9090/readyz`
   if the Control Plane runs with `-ops-listen 127.0.0.1:9090`.
3. Sign in to the admin portal with SSO (OIDC or SAML) or a local account to confirm stored
   secrets open cleanly.
4. If you use log export destinations, run `opensasectl export test -tenant <tenant> -id <id>`.

## If something goes wrong

- **Wrong `-kek` file:** `opensasectl store rotate-kek` stops with an error (`wrong key encryption key or tampered row` or `wrong key or tampered value`) and rolls back the transaction. Nothing in the database is changed. Check the path to the active `ca-kek.key` and run the command again.
- **`the new key is the same as the current key`:** `-kek` and `-new-kek` contain the same bytes. Pass a fresh path for `-new-kek`.
- **Control Plane started with the old `ca-kek.key`:** The Control Plane cannot open the re-sealed CA keys or secrets and fails with a key error. Stop the Control Plane, replace `ca-kek.key` with the new key file (mode `0600`), and start it again.
- **Restoring an older backup after rotation:** Older backups were sealed with the previous key. Restore the old `ca-kek.key` alongside that backup.

## Related

- [How to back up and restore the Control Plane](back-up-and-restore.md)
- [How to renew and rotate certificates](renew-certificates.md)
- [Backup and restore guide](../operations/backup.md)
- [CLI reference](../reference/cli.md)
