# How to upgrade OpenSASE

Upgrade the Control Plane, Edges, Connectors, and clients in place to a new OpenSASE release without re-enrolling devices.

**Who:** Operator (super-admin)
**Before you start:**

- Back up the Control Plane database and PKI directory ([How to back up and restore the Control Plane](back-up-and-restore.md)).
- Read the [changelog](../changelog.md) for release-specific upgrade notes.
- Verify the new downloads or container images ([How to verify a release download](verify-a-download.md)).

!!! note "Upgrade order and compatibility"
    Run the same OpenSASE release across all central components (Control Plane, Edges, Connectors) in steady state. Upgrade the **Control Plane first**, then **Edges**, then **Connectors** and **clients**. Schema migrations run automatically on Control Plane startup and are forward-only. Enrolled devices keep their keys, certificates, and cached snapshots across upgrades.

## Steps

### Docker Compose

1. Pull the new container images after updating the version tags in your Compose file or `.env`:

    ```sh
    docker compose pull
    ```

2. Restart the services so the Control Plane runs database migrations first, then the Edge starts:

    ```sh
    docker compose down
    docker compose up -d
    ```

### Kubernetes (Helm)

1. Upgrade the Control Plane release first:

    ```sh
    helm upgrade cp oci://ghcr.io/yuky2020/charts/opensase-controlplane \
      --version <new-version> -n opensase \
      --set image.tag=<new-version> \
      --reuse-values
    ```

    With SQLite (`database.type=sqlite`), the deployment uses `Recreate`. With PostgreSQL (`database.type=postgres`), the first new pod acquires `pg_advisory_xact_lock`, runs pending migrations, and other pods wait for it.

2. Upgrade each Edge release:

    ```sh
    helm upgrade edge1 oci://ghcr.io/yuky2020/charts/opensase-edge \
      --version <new-version> -n opensase-edge \
      --set image.tag=<new-version> \
      --reuse-values
    ```

3. Wait for the rollouts to finish:

    ```sh
    kubectl rollout status deployment/cp-opensase-controlplane -n opensase
    kubectl rollout status deployment/edge1-opensase-edge -n opensase-edge
    ```

### Clients

- **Windows:** Run the new MSI installer as an administrator (or use [How to update the Windows client](update-the-windows-client.md)). If a release candidate is installed (for example `1.1.0-rc.3`), uninstall it first.
- **Linux:** Install the new package (`sudo apt install ./opensase_<version>_amd64.deb`, `dnf`, or `pacman`) and run `sudo systemctl restart opensased`.
- **Android:** Install the release APK over the existing app (`adb install -r opensase-<version>-android.apk`). If switching from a debug-signed APK to a release APK, uninstall the debug app first and re-enroll.

## Check that it works

1. Check the active Control Plane version:

    ```sh
    opensasectl info
    ```

2. Check readiness on the Control Plane and Edge ops listeners:

    ```sh
    curl -i http://127.0.0.1:9090/readyz
    curl -i http://127.0.0.1:9091/readyz
    ```

3. Confirm `opensase_cp_audit_chain_ok` is `1` and `opensase_edge_peer_sync_failures_total` is not increasing.
4. Run `opensase status` on an enrolled client and confirm `State: connected` and `PQ: X25519MLKEM768`.

## If something goes wrong

- **Control Plane fails to start after upgrade:** Check container logs for migration errors. Because migrations are forward-only, restore the pre-upgrade database backup before rolling back to the previous image.
- **Windows MSI refuses to upgrade from a release candidate:** Uninstall the release candidate first; it has the same Windows Installer version as the final release.
- **Android refuses APK install over existing app:** You are switching between debug-signed and release-signed builds. Uninstall the old build and enroll again.

## Related

- [How to back up and restore the Control Plane](back-up-and-restore.md)
- [How to verify a release download](verify-a-download.md)
- [Upgrading guide](../operations/upgrade.md)
