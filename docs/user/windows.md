# Windows client

This guide is for users and workstation administrators installing, enrolling, and operating the
OpenSASE client on 64-bit Windows 10, Windows 11, or Windows Server 2022+. The Windows client
operates as a background Windows Service (`opensased.exe`) managed through a local command-line
interface (`opensase-cli.exe`) or the desktop app ([ADR-0032](../adr/0032-windows-client.md)).
The desktop app has the same screens as the Android app (see the [Android client guide](android.md) for screenshots).

## Install

1. Download `opensase-<version>-x64.msi` ([Download](../download.md)) and
   [check it](../kb/verify-a-download.md).
2. Run it as an administrator. It installs the service, the network driver (Wintun), the desktop app
   and the command `opensase-cli.exe`. The installer is not code-signed yet, so SmartScreen shows a
   warning.
3. Open **OpenSASE**, enrol the device ([below](#enrol)) and select **Connect**.

Step by step: [Install the Windows client](../kb/install-the-windows-client.md).

??? info "Install without the MSI"

    Take `opensased.exe` and `opensase.exe` from the standalone Windows archive and the signed
    `wintun.dll` from the official Wintun distribution, and put the three files in one folder. Then,
    in an administrator PowerShell in that folder:

    ```powershell
    .\opensased.exe install
    net start OpenSASE
    ```

    With this installation the command is `opensase.exe`; the MSI names it `opensase-cli.exe`.

## About the service

The service registers as `OpenSASE` (Display Name: "OpenSASE client") configured to start automatically
on boot (`StartAutomatic`). State, keys, and certificates are stored in `%ProgramData%\OpenSASE`,
protected with Windows ACLs granting access exclusively to `SYSTEM` and `Administrators`.

The service listens on the local named pipe `\\.\pipe\opensase` with a security descriptor permitting
local interactive users to view status and control tunnels.

## Enrol

Device enrollment creates local cryptographic keys, generates a CSR, and registers the device with
the Control Plane.

!!! note "Administrator privileges required"
    Enrollment modifies device identity and requires an elevated administrator prompt.

```mermaid
flowchart TD
    Prompt[Elevated Administrator Prompt] --> Choice{Enrollment Method}
    Choice -->|Provisioning Key| KeyCmd[opensase.exe enroll -control URL -key-file F]
    Choice -->|SSO / IdP| SSOCmd[opensase.exe enroll -control URL -sso TENANT]
    SSOCmd --> Browser[Open printed URL in browser and sign in]
    Browser --> Loopback[IdP returns code to 127.0.0.1 callback]
    KeyCmd --> Done[Device enrolled: credentials saved in ProgramData]
    Loopback --> Done
```

### Option 1: Enrol with a provisioning key

Obtain a provisioning key from your administrator or the admin portal:

```powershell
# Using a key file
.\opensase.exe enroll -control "https://controlplane.example.com:9443#sha256=<root-pin>" -key-file "C:\path\to\key.txt"

# Or enter key via interactive hidden prompt
.\opensase.exe enroll -control "https://controlplane.example.com:9443#sha256=<root-pin>"
```

### Option 2: Enrol with Single Sign-On (SSO)

If your organisation has configured an identity provider ([Users and provisioning](../operations/identity.md)):

```powershell
.\opensase.exe enroll -control "https://controlplane.example.com:9443#sha256=<root-pin>" -sso <tenant-id>
```

1. The CLI starts a local loopback server and outputs a sign-in link:

    ```text
    Open this URL in a browser on this computer and sign in:

      https://controlplane.example.com:9443/v1/enroll/oidc/<tenant>/start?return_to=http://127.0.0.1:54321/callback&state=...

    Waiting for the sign-in (5 minutes)...
    ```

2. Open the URL in your browser and complete authentication.
3. The identity provider redirects back to the local loopback server with a single-use provisioning key.
4. The CLI completes enrollment automatically and prints:

    ```text
    Device enrolled successfully.
    ```

## Connect and disconnect

Once enrolled, any standard (non-elevated) interactive user can connect or disconnect the tunnel:

```powershell
# Connect the VPN tunnel
opensase connect

# Disconnect the VPN tunnel
opensase disconnect
```

When connecting:
1. The daemon creates the Wintun adapter `OpenSASE`.
2. It assigns tunnel IPv4 (/32) and IPv6 (/128) addresses and sets adapter DNS to `100.64.0.1`.
3. It installs split default routes (`0.0.0.0/1` and `128.0.0.0/1`) to route internet traffic through
   the tunnel without deleting the physical gateway.
4. It installs `/32` bypass host routes on the physical network interface so WireGuard and Control Plane
   traffic reach their destinations directly.

## Theme

In the app, open **Settings** (gear icon) and choose **Theme**: System (follows the
operating system setting), Light or Dark. The dark theme uses the Dracula colors. The choice is
saved for your user.

## Insights

In the desktop app, click the **Insights** icon in the top bar to view on-device charts for the
**Last 24 hours** or **Last 7 days**: summary totals, traffic and connections over time, top
sites, most blocked sites, top apps, and why connections were blocked by Policy layer. The
sortable per-app breakdown is available on the **Apps** tab.

All insights stay on your computer and are never sent anywhere. The app stores hourly totals for
7 days, the time of the last **Clear data**, and up to 2000 numeric fingerprints of recent
connections, so that none is counted twice. The fingerprints are computed from times, byte counts,
protocol, port and verdict, never from site names, addresses or apps. **Clear data** deletes the
totals and keeps the fingerprints; unenrolling the device deletes everything.

## Status and telemetry

Check the current tunnel and engine state:

```powershell
# Text status line
opensase status
```

Example output:
```text
State: connected  Enrolled: yes  Edge: edge-fra  PQ: X25519MLKEM768  Policy: v4
```

To output raw JSON for monitoring or automation:

```powershell
opensase -json status
```

Inspect recent traffic flows evaluated by the policy engine:

```powershell
opensase flows -n 20
```

Follow the real-time event stream from the engine:

```powershell
opensase events -f
```

## Local network

While connected, printers, NAS devices, file shares, and other hosts on your own local network
remain reachable directly outside the tunnel by default (RFC 1918 private ranges and IPv6
link-local `fe80::/10`), unless your organisation enforces a full tunnel (`enforceFullTunnel`).
Company sites remain in the tunnel. Names under your organisation's local suffixes (by default
`.lan`, `.home`, `.home.arpa`, and `.localdomain`, for example `nas.lan`) resolve through your own
router. `.local` names work only if your organisation turned on mDNS. If a name does not resolve,
use the device's IP address, for example `\\192.168.1.20\scans`.

## When UDP is blocked

The tunnel normally uses UDP. Some hotel, guest and corporate networks block it. When UDP does
not get through, the client switches to TCP on the session port (443 in most deployments) after
about 5 seconds, and the Home screen shows **Transport: TCP 443**. TCP is slower than UDP, so the
client uses it only when it has to.

On a network you know blocks UDP, turn on **Settings > Always use TCP 443** to skip the 5-second
wait. See [ADR-0056](../adr/0056-wireguard-over-tls-443.md).

## Kill switch

The Windows client features an integrated kill switch built on the Windows Filtering Platform (WFP), adapted as a dynamic session (decided in [issue #49](https://github.com/yuky2020/opensase/issues/49)):

- **What it blocks**: While the tunnel is connected, dynamic WFP filters block all IPv4 and IPv6 traffic leaving outside the tunnel, as well as plain DNS queries (port 53) to external public resolvers and local networks. Permitted exceptions are loopback, DHCPv4/v6, IPv6 neighbour discovery (NDP), designated bypass IP addresses for reaching the Edge and Control Plane endpoints directly, and the tenant's excluded local networks (unless the organisation enforces a full tunnel).
- **On by default**: The kill switch is active by default on Windows clients whenever a tunnel is established.
- **Tenant policy control**: Tenants can enforce a full tunnel (blocking local networks too) with `enforceFullTunnel: true`, or disable the kill switch entirely by setting `disableKillSwitch: true` in the tenant policy.

!!! tip "Emergency recovery"
    If network recovery is needed during an incident, stopping the service from an elevated command prompt immediately closes the dynamic session and flushes all filtering rules:

    ```cmd
    sc stop OpenSASE
    ```

    Because the kill switch uses a dynamic WFP session tied to the process, unexpected termination of `opensased.exe` automatically cleans up all filters, failing open while the service restarts. During an update a copy of the service, run from
    `%ProgramData%\OpenSASE\updates\hold`, keeps the filters until the new version is connected, for
    2 minutes at most.

## Automatic updates

The Windows `OpenSASE` service (`opensased.exe`) can download, verify, and install newer MSI releases recommended by the Control Plane ([ADR-0043](../adr/0043-client-updates.md)).

### Verification before install

Every update is checked cryptographically before `msiexec.exe` is started:

1. The service downloads `SHA256SUMS`, `SHA256SUMS.sigstore.json`, and `opensase-<version>-x64.msi` over HTTPS only (redirects to non-HTTPS URLs are refused) into `%ProgramData%\OpenSASE\updates\<version>`, protected with a DACL granting access exclusively to `SYSTEM` and `Administrators`.
2. It verifies the keyless Sigstore signature in `SHA256SUMS.sigstore.json` against the Sigstore public-good trusted root, pinning both the GitHub Actions OIDC issuer (`https://token.actions.githubusercontent.com`) and the exact release workflow identity for the target tag (`https://github.com/yuky2020/opensase/.github/workflows/release.yml@refs/tags/v<version>`).
3. It checks the SHA-256 digest of the downloaded MSI against the signed `SHA256SUMS` file.

If any check fails, the downloaded files are deleted and nothing is installed. Downgrades and reinstalls of the same version are always refused.

### Manual and scheduled installation

- **Manual ("Update now")**: When a newer version is recommended, the Windows desktop app shows an **Update now** button in the update banner on the Home screen. Any local interactive user can start the update and follow its progress (`Downloading…`, `Verifying…`, `Installing…`).
- **Request from your administrator**: The app shows that an update was requested and when it installs. **Later** hides the message for 4 hours. After 24 hours the service installs the update by itself, also with the app closed ([ADR-0065](../adr/0065-client-updates-from-the-console.md)).
- **Maintenance window**: Your administrator can configure an automatic local-time maintenance window (`HH:MM-HH:MM`, which may wrap across midnight; `off` by default) in the tenant's client update settings. During that window, the service checks every 10 minutes and attempts each new version at most once per day (retrying after a failure no sooner than 6 hours later).
- **Service restart**: The service launches `msiexec.exe /i <msi> /qn /norestart` detached so the upgrade can stop and restart the `OpenSASE` service cleanly without rebooting Windows. Once the updated service starts, the tunnel reconnects automatically.
- **Development builds**: Builds without a release semantic version (development builds) never download or install updates.

## Unenroll and uninstall

### Unenroll the device

To remove the device certificate, its private key and the cached policy, run from an elevated
PowerShell or Command Prompt:

```powershell
& "C:\Program Files\OpenSASE\opensase-cli.exe" unenroll -yes
```

### Uninstall

Uninstall **OpenSASE** from **Settings > Apps > Installed apps**, or with the installer:

```powershell
msiexec /x opensase-<version>-x64.msi
```

This stops and removes the `OpenSASE` service, the tunnel adapter, the kill switch filters and
the program files. It keeps `C:\ProgramData\OpenSASE` (readable only by SYSTEM and
Administrators), so that an upgrade keeps the enrolment. To leave nothing behind, unenroll
first, or delete that folder after uninstalling:

```powershell
Remove-Item -Recurse -Force "C:\ProgramData\OpenSASE"
```

**See also:** [FAQ](../faq.md), [Download](../download.md), and [Upgrading client packages](../operations/upgrade.md#windows-msi).
