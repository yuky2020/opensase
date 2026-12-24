# How to manage client updates

Choose the OpenSASE client release recommended to your tenant's devices and configure an automatic update maintenance window for Windows devices.

**Who:** Tenant admin (role: `admin`) or Operator (super-admin)
**Before you start:**

- Check that your Control Plane runs a release build (development builds do not advertise a default version unless you set one).
- If you host client packages on an internal mirror, ask your operator to set `-client-release-url` on `controlplane`.
- To block outdated clients rather than only notifying users, also set **Minimum client version** under [device posture](check-device-posture.md).

## Steps

=== "Portal"

    1. Open **Settings** in the navigation menu and scroll to the **Client updates** card.
    2. Review the current status line (`Devices are told to run OpenSASE <version>`).
    3. Enter **Recommended version** as a semantic version without `v` (for example `1.2.0`), or leave it empty to use the Control Plane's own version.
    4. Under **Automatic updates (Windows)**, choose:
        - **Off:** Windows devices show the update banner and install only when a user clicks **Update now**.
        - **Maintenance window:** Enter **Start (HH:MM)** and **End (HH:MM)** in 24-hour device local time (for example `02:00` to `04:00`; windows may wrap across midnight).
    5. Click **Save**.

=== "CLI"

    View current settings:

    ```sh
    opensasectl client-updates get -tenant <tenant>
    ```

    Set a recommended version and a Windows maintenance window:

    ```sh
    opensasectl client-updates set -tenant <tenant> \
      -version 1.2.0 \
      -auto-update 02:00-04:00
    ```

    To follow the Control Plane version and disable automatic Windows updates:

    ```sh
    opensasectl client-updates set -tenant <tenant> -version "" -auto-update off
    ```

### What users see

- Devices receive the recommended version and schedule when they refresh `GET /v1/edges`.
- **Android and Linux:** When a newer version is recommended, the app shows a dismissible banner **OpenSASE \<version\> is available** with **Download** and **Dismiss** buttons. Linux devices update through their system package manager; Android users download the APK.
- **Windows:** The desktop app shows **OpenSASE \<version\> is available** with **Update now** and **Dismiss**. The `OpenSASE` Windows service verifies the keyless Sigstore signature (`SHA256SUMS.sigstore.json`) and SHA-256 checksum of `opensase-<version>-x64.msi` before running `msiexec.exe /i <msi> /qn /norestart`. During a maintenance window, the service checks every 10 minutes and retries failed attempts after 6 hours. The tunnel reconnects after the restart. The kill switch stays on while the service restarts, for 2 minutes at most.

## Check that it works

1. Run `opensasectl client-updates get -tenant <tenant>` and verify `Effective version`, `Release URL`, and `Auto-update`.
2. On a device running an older release, confirm the update banner appears on the **Home** screen.

## If something goes wrong

- **Fields are read-only in Settings:** Only the tenant `admin` role or super-admin can change client update settings (`policy-editor` and `viewer` have read-only access).
- **"Devices are not currently told to update (development build)":** Enter an explicit **Recommended version** or upgrade the Control Plane to a tagged release build.
- **Windows self-update fails or does nothing:** Self-update refuses downgrades, same-version reinstalls, development builds, and releases signed with the legacy cosign bundle format (versions up to `1.0.3`). Check that the device can reach the release URL over HTTPS.

## Related

- [How to check device posture](check-device-posture.md)
- [Windows client guide](../user/windows.md)
- [ADR-0043: Client update notice and Windows self-update](../adr/0043-client-updates.md)
