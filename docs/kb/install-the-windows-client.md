# How to install the Windows client

Install the OpenSASE MSI package on 64-bit Windows, verify the `OpenSASE` Windows service, and understand how the kill switch works.

**Who:** End user (or workstation administrator)
**Before you start:**

- Use 64-bit Windows 10, Windows 11, or Windows Server 2022+.
- Have administrator privileges on the computer to run the installer and enroll the device.
- Download `opensase-<version>-x64.msi` from the release page and verify its signature and checksum ([How to verify a release download](verify-a-download.md)).

!!! warning "Upgrading from a release candidate"
    Uninstall a release candidate (for example `1.1.0-rc.3`) before you install the final release.

## Steps

1. Run `opensase-<version>-x64.msi` as an administrator.
   - Because the MSI is not code-signed yet, Windows SmartScreen displays a warning. Proceed only after verifying the download with `cosign` and `sha256sum`.
   - The installer installs the `OpenSASE` Windows service (`opensased.exe`), the Wintun driver (`wintun.dll`), the desktop app, and `opensase-cli.exe` into `C:\Program Files\OpenSASE\`.
   - The service starts automatically on boot and stores credentials in `C:\ProgramData\OpenSASE` (accessible only to `SYSTEM` and `Administrators`).

2. Open the **OpenSASE** desktop app (or run `opensase-cli.exe enroll` from an elevated PowerShell prompt) and enroll your device:
   - [How to enroll with your company account](enroll-with-your-company-account.md)
   - [How to enroll with a QR code or a provisioning key](enroll-with-a-qr-code-or-key.md)

3. Connect the tunnel from the **Home** tab of the desktop app, the system tray icon (**Connect**), or any non-elevated PowerShell prompt:

    ```powershell
    opensase-cli.exe connect
    ```

!!! note "Windows kill switch"
    While connected, OpenSASE activates a dynamic Windows Filtering Platform (WFP) kill switch by default. It blocks IPv4, IPv6, and external plain DNS (port 53) outside the tunnel, while allowing loopback, DHCP, IPv6 neighbour discovery, and direct bypass routes to the Edge and Control Plane. Your administrator can disable it with `disableKillSwitch: true` in the tenant policy.

## Check that it works

1. Open the **OpenSASE** app and confirm **Home** shows **Connected** and **Quantum-safe: X25519MLKEM768**, or run:

    ```powershell
    opensase-cli.exe status
    ```

    Expected output: `State: connected  Enrolled: yes  Edge: <edge-id>  PQ: X25519MLKEM768  Policy: v<N>`.

## If something goes wrong

- **`The OpenSASE service is not running`:** Start the service from an elevated prompt with `net start OpenSASE`.
- **Network traffic is blocked when recovering from an incident:** Disconnect with `opensase-cli.exe disconnect`, or stop the service from an elevated prompt (`sc stop OpenSASE`) to flush the dynamic WFP kill switch filters immediately.
- **Enrollment fails with access denied:** Enrollment modifies credentials in `C:\ProgramData\OpenSASE` and requires an elevated administrator prompt if using the CLI.

## Related

- [How to update the Windows client](update-the-windows-client.md)
- [How to enroll with your company account](enroll-with-your-company-account.md)
- [The client does not connect](troubleshoot-cannot-connect.md)
- [Windows client guide](../user/windows.md)
