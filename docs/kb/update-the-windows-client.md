# How to update the Windows client

Update OpenSASE on Windows from the **Update now** banner, understand automatic updates during your organization's maintenance window, and know how updates are verified.

**Who:** End user
**Before you start:**

- Run the installed Windows OpenSASE client (`OpenSASE` Windows service and desktop app).
- Your device stays connected to the Control Plane so it receives the recommended client version.

## Steps

### Option 1: Install manually with "Update now"

1. When your organization recommends a newer release, open the **OpenSASE** desktop app.
2. On the **Home** tab, look for the update banner: **`OpenSASE <version> is available`**.
3. Click **Update now** (any local interactive user can start the update; you do not need to run the MSI by hand).
   - You can also click **Download** to open the release download page in your browser, or **Dismiss** to hide the notice for this version.
4. Follow the progress shown in the banner:
   - **`Downloading…`** — The `OpenSASE` service downloads `opensase-<version>-x64.msi`, `SHA256SUMS`, and `SHA256SUMS.sigstore.json` over HTTPS into `C:\ProgramData\OpenSASE\updates\<version>`.
   - **`Verifying…`** — The service verifies the keyless Sigstore signature and the MSI's SHA-256 checksum. If any check fails, the files are deleted and nothing is installed.
   - **`Installing… OpenSASE will restart`** — The service runs `msiexec.exe /i <msi> /qn /norestart` without rebooting Windows.
5. Wait a few seconds for the `OpenSASE` service to restart and reconnect the tunnel automatically.

### Option 2: Automatic updates in a maintenance window

If your administrator configured a local-time maintenance window (`HH:MM-HH:MM`), the `OpenSASE` service checks every 10 minutes during that window and installs the recommended release automatically (at most once per day per version, retrying no sooner than 6 hours after a failure). Your device credentials and policy remain intact.

### Option 3: Your administrator asks for the update

The app shows that your administrator requested an update and when it installs. Click **Update now** when it suits you, or **Later** to hide the message for 4 hours. After 24 hours the update installs by itself, also with the app closed.

!!! note "Development builds"
    Development builds (builds without a release semantic version) never download or install updates. Self-update also refuses downgrades and reinstalls of the same version.

## Check that it works

1. Open the **Settings** tab in the OpenSASE desktop app and check **About > Version**, or run:

    ```powershell
    opensase-cli.exe version
    ```

2. Confirm the tunnel reconnected on the **Home** tab (**Connected**).

## If something goes wrong

- **`Update failed: ...` appears in the banner:** Check your internet connection or ask your administrator whether the release mirror (`-client-release-url`) is reachable over HTTPS. You can also click **Download** and run the MSI manually as an administrator.
- **No update banner appears:** Either you are already on the recommended version, you dismissed the notice for this version, or the Control Plane is a development build with no recommended version.
- **Automatic update did not run yet:** Automatic updates are `off` by default unless your administrator sets a maintenance window.

## Related

- [How to install the Windows client](install-the-windows-client.md)
- [How to verify a release download](verify-a-download.md)
- [Windows client — Automatic updates](../user/windows.md#automatic-updates)
- [ADR-0043: Client updates](../adr/0043-client-updates.md)
