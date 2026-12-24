# Linux client

This guide is for users and workstation administrators installing, enrolling, and operating the
OpenSASE desktop client on Linux. The client consists of a background system daemon (`opensased`)
and a CLI control tool (`opensase`) ([ADR-0032](../adr/0032-windows-client.md)). It communicates
over a secure local Unix domain socket (`/run/opensase/opensased.sock`).
The desktop app has the same screens as the Android app (see the [Android client guide](android.md) for screenshots).

## Prerequisites

- Linux kernel with `/dev/net/tun` support.
- `systemd-resolved` (recommended for automatic DNS integration via `resolvectl`).
- `nftables` (`nft` binary, required for the fail-closed desktop kill switch).
- Root privileges to install the daemon service and perform initial device enrollment.

## Install

1. Download the package for your distribution ([Download](../download.md)) and
   [check it](../kb/verify-a-download.md).
2. Install it:

    ```bash
    sudo apt install ./opensase_<version>_amd64.deb           # Debian, Ubuntu
    sudo dnf install ./opensase-<version>-1.x86_64.rpm        # Fedora
    sudo zypper install --allow-unsigned-rpm ./opensase-<version>-1.x86_64.rpm  # openSUSE Tumbleweed
    sudo pacman -U ./opensase-<version>-1-x86_64.pkg.tar.zst  # Arch Linux
    ```

3. Allow your user to control the tunnel, then log out and in again:

    ```bash
    sudo usermod -aG opensase "$USER"
    ```

The package installs the service `opensased`, the command `opensase` and the desktop app. Step by
step, also for Alpine Linux: [Install the Linux client](../kb/install-the-linux-client.md).

??? info "Install without a package"

    **1. Install binaries**

    Place `opensased` and `opensase` into your system path (for example `/usr/local/bin/`):

    ```bash
    sudo install -m 0755 opensased /usr/local/bin/opensased
    sudo install -m 0755 opensase /usr/local/bin/opensase
    ```

    **2. Configure user group**

    `opensased` grants non-root access to users belonging to the `opensase` system group:

    ```bash
    # Create the opensase group if it does not exist
    sudo groupadd -f opensase

    # Add your current desktop user to the group
    sudo usermod -aG opensase $USER
    ```

    !!! tip
        Log out and back in for the `opensase` group membership to take effect.

    **3. Create the systemd service**

    Create the service unit file at `/etc/systemd/system/opensased.service`:

    ```ini
    [Unit]
    Description=OpenSASE desktop daemon
    After=network.target

    [Service]
    Type=simple
    ExecStart=/usr/local/bin/opensased -state /var/lib/opensase -socket /run/opensase/opensased.sock -group opensase
    Restart=always
    RestartSec=5s
    KillMode=process

    # Sandboxing and capabilities
    CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SETUID CAP_SETGID
    AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW

    [Install]
    WantedBy=multi-user.target
    ```

    Enable and start the service:

    ```bash
    sudo systemctl daemon-reload
    sudo systemctl enable --now opensased
    ```

    Verify that the daemon socket was created:

    ```bash
    ls -l /run/opensase/opensased.sock
    # srw-rw---- 1 root opensase 0 ... /run/opensase/opensased.sock
    ```

## Enrol

Enrolling registers the device and saves cryptographic certificates in `/var/lib/opensase`.

!!! note "Root privileges required"
    Because enrollment writes machine credentials, it requires root elevation (`sudo`).

```mermaid
flowchart TD
    Start[Run sudo opensase enroll] --> Choice{Enrollment method}
    Choice -->|Provisioning key| KeyCmd[sudo opensase enroll -control URL -key-file F]
    Choice -->|SSO / IdP| SSOCmd[sudo opensase enroll -control URL -sso TENANT]
    SSOCmd --> Browser[Open printed URL in browser on this PC and sign in]
    Browser --> Callback[IdP redirects single-use key to 127.0.0.1 callback]
    KeyCmd --> Success[Device enrolled: keys saved to /var/lib/opensase]
    Callback --> Success
```

### Option 1: Enrol with a provisioning key

Obtain a device provisioning key from your administrator or the admin portal:

```bash
# Pass key from a file (mode 0600)
sudo opensase enroll -control "https://controlplane.example.com:9443#sha256=<root-pin>" -key-file /path/to/key.txt

# Or enter key via interactive terminal prompt
sudo opensase enroll -control "https://controlplane.example.com:9443#sha256=<root-pin>"
```

### Option 2: Enrol with Single Sign-On (SSO)

If your organisation uses an external identity provider ([Users and provisioning](../operations/identity.md)):

```bash
sudo opensase enroll -control "https://controlplane.example.com:9443#sha256=<root-pin>" -sso <tenant-id>
```

1. The CLI starts a local loopback HTTP listener and prints a sign-in URL:

    ```text
    Open this URL in a browser on this computer and sign in:

      https://controlplane.example.com:9443/v1/enroll/oidc/<tenant>/start?return_to=http://127.0.0.1:41235/callback&state=...

    Waiting for the sign-in (5 minutes)...
    ```

2. Open the URL in your browser and complete the authentication flow.
3. The identity provider redirects back to the loopback server with a single-use key valid for 5 minutes.
4. The CLI completes enrollment automatically and prints:

    ```text
    Device enrolled successfully.
    ```

## Connect and disconnect

Once enrolled, any user in the `opensase` group can connect or disconnect the tunnel without `sudo`:

```bash
# Connect the VPN tunnel
opensase connect

# Disconnect the VPN tunnel
opensase disconnect
```

During connection:
1. `opensased` creates the TUN device `osase0`.
2. It assigns tunnel IPv4 (/32) and IPv6 (/128) addresses and configures MTU 1280.
3. It installs split default routes (`0.0.0.0/1` and `128.0.0.0/1`, `::/1` and `8000::/1`) via `osase0`.
4. It installs `/32` bypass host routes via your physical default gateway so WireGuard UDP traffic
   and Control Plane HTTPS connections reach their targets directly.
5. If `resolvectl` is present, it configures systemd-resolved:
   `resolvectl dns osase0 100.64.0.1` and `resolvectl domain osase0 ~.`, routing all DNS to the Edge resolver.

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

Check current tunnel status:

```bash
opensase status
```

Example output:
```text
State: connected  Enrolled: yes  Edge: edge-fra  PQ: X25519MLKEM768  Policy: v3
```

To output structured JSON:

```bash
opensase -json status
```

View recent traffic flows and policy decisions:

```bash
opensase flows -n 25
```

Stream live engine events:

```bash
opensase events -f
```

## Local network

While connected, printers, NAS devices, file shares, and other hosts on your own local network
remain reachable directly outside the tunnel by default (RFC 1918 private ranges and IPv6
link-local `fe80::/10`), unless your organisation enforces a full tunnel (`enforceFullTunnel`).
Company sites remain in the tunnel. Names under your organisation's local suffixes (by default
`.lan`, `.home`, `.home.arpa`, and `.localdomain`, for example `nas.lan`) resolve through your own
router; this needs `systemd-resolved`. `.local` names work only if your organisation turned on
mDNS. If a name does not resolve, use the device's IP address, for example
`smb://192.168.1.20/scans`.

## When UDP is blocked

The tunnel normally uses UDP. Some hotel, guest and corporate networks block it. When UDP does
not get through, the client switches to TCP on the session port (443 in most deployments) after
about 5 seconds, and the Home screen shows **Transport: TCP 443**. TCP is slower than UDP, so the
client uses it only when it has to.

On a network you know blocks UDP, turn on **Settings > Always use TCP 443** to skip the 5-second
wait. The standalone `opensase-client` takes `-transport tcp` instead. See [ADR-0056](../adr/0056-wireguard-over-tls-443.md).

## Kill switch

Linux clients enforce a **fail-closed kill switch** using `nftables` (issue #79):

- While the tunnel is connected, `opensased` installs an atomic nftables table (`table inet opensase_killswitch`):
    - Drops all outbound traffic leaving outside the tunnel interface (`osase0`).
    - Permits loopback (`lo`).
    - Permits outbound traffic to the resolved Control Plane and Edge bypass host addresses.
    - Permits non-DNS traffic to the tenant's excluded local networks (RFC 1918 and `fe80::/10` by default), unless the organisation sets `enforceFullTunnel: true`. Plain DNS (port 53) to excluded networks stays blocked.
    - Permits DHCP client requests (`udp sport 68 udp dport 67` and `udp sport 546 udp dport 547`).
    - Permits IPv6 neighbour discovery (`nd-router-solicit`, `nd-neighbor-solicit`, `nd-neighbor-advert`).
- While an update installs a new version, a second table (`opensase_killswitch_update`) keeps blocking until the new version is connected. The kernel ends it after 2 minutes, so a failed update cannot leave the computer offline. During that time only the system's resolver and root may send DNS queries outside the tunnel, because the new version must find the Control Plane.
- On disconnect (`opensase disconnect`), the nftables table is removed, restoring standard network routing.
- To enforce a full tunnel (blocking local networks too), set `enforceFullTunnel: true` in the tenant policy. To disable the kill switch across your fleet, configure `disableKillSwitch: true` in the tenant policy.

!!! warning "Crash recovery"
    If the daemon crashes unexpectedly, the `nftables` table remains active to prevent data leakage
    outside the tunnel. Normal traffic can be restored by restarting the service or manually
    deleting the table:

    ```bash
    sudo nft delete table inet opensase_killswitch
    ```

## Updates

If you installed OpenSASE from the `.deb`, `.rpm`, Arch or Alpine package, the Home screen shows a
newer recommended version with **Update now**.

- A separate system service, `opensase-update`, downloads the package, checks that it comes from the
  OpenSASE release process, and installs it with your package manager. You do not need `sudo`.
- When your administrator asks for an update, the app shows when it installs. **Later** hides the
  message for 4 hours. After 24 hours the update installs by itself, also with the app closed.
- Your administrator can also set a time window in which updates install by themselves.
- The service restarts during the update and the tunnel reconnects.

If you installed the loose binaries, or removed the package, the app shows a download link instead.

If an update fails, the version you have keeps running. To see why, read the log of the update service:

```bash
sudo journalctl -u opensase-update          # systemd
sudo cat /var/log/opensase-update.log       # Alpine
```

## Unenroll and uninstall

### Unenroll

To wipe local credentials and certificates (requires `sudo`):

```bash
sudo opensase unenroll -yes
```

### Uninstall

Unenrol first, then remove the package:

```bash
sudo apt remove opensase       # Debian, Ubuntu
sudo dnf remove opensase       # Fedora
sudo zypper remove opensase    # openSUSE
sudo pacman -R opensase        # Arch Linux
```

If you installed without a package:

```bash
# 1. Stop and disable the systemd service
sudo systemctl disable --now opensased

# 2. Remove the service file and reload systemd
sudo rm -f /etc/systemd/system/opensased.service
sudo systemctl daemon-reload

# 3. Remove application binaries and state directories
sudo rm -f /usr/local/bin/opensased /usr/local/bin/opensase
sudo rm -rf /var/lib/opensase /run/opensase
```

**See also:** [FAQ](../faq.md), [Download](../download.md), and [Upgrading client packages](../operations/upgrade.md#linux-deb).
