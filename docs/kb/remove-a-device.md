# How to remove a device and revoke it

Remove the OpenSASE client from a computer or phone, and revoke the device in the Control Plane so its certificate and sessions stop working.

**Who:** Tenant admin (role: `admin`) or Operator (super-admin) to revoke; the device's user or an administrator to remove the client.

**Before you start:**

- Identify the device name or **ID** under **Devices**, or with `opensasectl devices -tenant <tenant>`.
- If the device is lost or stolen, revoke it first. Uninstalling the app does not invalidate the certificate stored in the Control Plane.
- Keep the device's local credentials until you have decided whether to revoke it: unenrolling wipes the private key, but the server-side device record remains.

!!! warning "Revocation cannot be undone"
    A revoked device cannot reconnect. If it is recovered, enroll it again with a new [provisioning key](create-a-provisioning-key.md) or [SSO](enroll-devices-with-sso.md).

## Steps

### Revoke the device

Do this from the admin portal or the CLI. For the full behaviour and audit details, see [How to revoke a lost or stolen device](revoke-a-device.md).

=== "Portal"

    1. Open **Devices** in the navigation menu.
    2. Find the device row and click **Revoke**.
    3. Confirm the revocation dialog.

=== "CLI"

    1. Find the device ID:

        ```sh
        opensasectl devices -tenant <tenant>
        ```

    2. Revoke it:

        ```sh
        opensasectl revoke -tenant <tenant> -device <device-id>
        ```

Revoking rejects the device certificate on every mTLS route, removes the device from the Edge peer list, and tears down its active WireGuard sessions. Edges and direct mesh peers drop the device within about a minute.

### Remove the client from the device

The commands below remove the app and its service. Each guide has the full install layout and the paths it leaves behind.

- **Windows:** uninstall **OpenSASE** from **Settings > Apps > Installed apps**, or run from an elevated prompt:

    ```powershell
    msiexec /x opensase-<version>-x64.msi
    ```

    The MSI keeps `C:\ProgramData\OpenSASE`, which holds the enrollment. To leave nothing behind, run `opensase-cli.exe unenroll -yes` before uninstalling, or delete the folder afterwards:

    ```powershell
    Remove-Item -Recurse -Force "C:\ProgramData\OpenSASE"
    ```

    See [How to install the Windows client](install-the-windows-client.md) and the [Windows client guide](../user/windows.md#unenroll-and-uninstall).

- **Debian / Ubuntu (`.deb`):**

    ```sh
    sudo apt remove opensase
    ```

    `apt remove` keeps `/var/lib/opensase` (the device enrollment). Run `sudo opensase unenroll -yes` first, or use `sudo apt purge opensase` to delete the state and the `opensase` group as well. See [How to install the Linux client](install-the-linux-client.md).

- **Fedora, openSUSE (`.rpm`):**

    ```sh
    sudo dnf remove opensase       # Fedora
    sudo zypper remove opensase    # openSUSE
    ```

    The package keeps `/var/lib/opensase`. Run `sudo opensase unenroll -yes` before removing it, or delete the folder afterwards. See [How to install the Linux client](install-the-linux-client.md).

- **Arch Linux:**

    ```sh
    sudo pacman -R opensase
    ```

    The package keeps `/var/lib/opensase`. Run `sudo opensase unenroll -yes` before removing it, or delete the folder afterwards. See [How to install the Linux client](install-the-linux-client.md).

- **Android:** open the **Settings** tab in OpenSASE and tap **Unenroll device** to wipe the local keys and policy, then uninstall the app from **App info** (or drag it to the Uninstall trash can). See [How to install and set up the Android app](install-the-android-app.md) and the [Android client guide](../user/android.md#unenroll-and-uninstall).

## Check that it works

1. Open **Devices** in the portal and confirm the device's **Status** shows **Revoked**.
2. Or run `opensasectl devices -tenant <tenant>` and verify the `REVOKED` column is `true`.
3. Check **Audit** for the `POST /v1/admin/tenants/<tenant>/devices/<device-id>/revoke` action.
4. On the device, confirm the app is gone and that the Windows service or Linux `opensased` service no longer runs.

## If something goes wrong

- **The device still connects after the app was removed:** removing the client does not revoke it. Revoke the device in the portal or with `opensasectl`.
- **Windows keeps `C:\ProgramData\OpenSASE`:** the MSI preserves it on purpose. Unenroll before uninstalling, or delete the folder afterwards.
- **A Linux package leaves `/var/lib/opensase`:** `apt remove`, `dnf remove` and `pacman -R` keep it to preserve enrollment. Purge or delete it if the device must leave nothing behind.
- **HTTP 403 Forbidden:** revoking devices requires the tenant `admin` role or super-admin.
- **HTTP 404 Not Found:** check that the device ID belongs to the selected tenant.

## Related

- [How to revoke a lost or stolen device](revoke-a-device.md)
- [How to install the Windows client](install-the-windows-client.md)
- [How to install the Linux client](install-the-linux-client.md)
- [How to install and set up the Android app](install-the-android-app.md)
- [CLI reference](../reference/cli.md)
