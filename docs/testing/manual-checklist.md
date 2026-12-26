# OpenSASE Manual Release Verification Checklist

This checklist defines the manual platform testing procedure required prior to publishing any OpenSASE release. As specified in the release quality bar ([docs/release-quality-bar.md](../release-quality-bar.md)), every release must pass automated continuous integration as well as this manual checklist on a single maintainer host machine.

---

## Environment Matrix

The manual release test environment covers five target platforms:

| Target Platform | Package Format | Execution Environment | Network Route to Host |
|-----------------|----------------|-----------------------|-----------------------|
| Debian          | `.deb`         | QEMU / KVM VM         | `10.0.2.2` (user net) |
| Fedora          | `.rpm`         | QEMU / KVM VM         | `10.0.2.2` (user net) |
| Arch Linux      | `.pkg.tar.zst` | QEMU VM or native host | `10.0.2.2` in the VM, `127.0.0.1` native |
| Windows         | `.msi`         | QEMU / KVM VM         | `10.0.2.2` (user net) |
| Android         | `.apk`         | Android emulator AVD  | `10.0.2.2` (emulator) |

---

## Prerequisites: Starting the Central Stack on the Host

All client test environments connect to an all-in-one quick start image running on the Linux host. The quick start container hosts both the Control Plane (HTTPS on port 9443) and an Edge (terminating post-quantum WireGuard tunnels on UDP port 51820).

Because QEMU user-mode networking and the Android emulator route host loopback traffic through the virtual gateway `10.0.2.2`, set `OPENSASE_PUBLIC_HOST=10.0.2.2`.

### 1. Launch Quick Start Container

Run the quick start container on your host machine (see [deploy/release/README.md](../containers.md)):

```bash
${CONTAINER_TOOL:-container-engine} run -d --name opensase --restart unless-stopped \
  --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID \
  --device /dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 \
  -p 9443:9443 -p 8443:8443 -p 8444:8444 -p 51820:51820/udp \
  -e OPENSASE_PUBLIC_HOST=10.0.2.2 \
  -v opensase-data:/data \
  opensase-quickstart:<version>
```

### 2. Extract Secrets and Connection Parameters

Extract the connection details and enrollment provisioning key:

```bash
# Display connection variables
${CONTAINER_TOOL:-container-engine} exec opensase cat /data/quickstart.env

# Save CONTROL_URL for transfer to VMs
${CONTAINER_TOOL:-container-engine} exec opensase grep '^CONTROL_URL=' /data/quickstart.env > control.env

# Save the provisioning key to a private file for transfer to VMs
(umask 077; ${CONTAINER_TOOL:-container-engine} exec opensase sed -n 's/^PROVISIONING_KEY=//p' /data/quickstart.env > provisioning.key)
```

Note the values:
- `CONTROL_URL`: Pinned Control Plane URL (e.g. `https://10.0.2.2:9443#sha256=<ca-hash>`), saved in `control.env`. For Arch Linux native testing on the host itself, substitute `10.0.2.2` with `127.0.0.1`.
- `ENROLL_URI`: Full enrollment URI (`opensase://enroll?...`) used for the Android client.
- `PROVISIONING_KEY`: One-time key used by `opensase enroll`, saved in `provisioning.key`.

---

## Platform Checklist Procedures

Execute the following verification steps on each platform.

> **Note (Linux):** Non-root `opensase` commands fail unless your user is in the `opensase` group, so the Linux steps below use `sudo`. Running `sudo usermod -aG opensase "$USER"` followed by a new login removes the need for `sudo`.

---

### Platform 1: Debian VM (`.deb`)

#### Step 1: Boot VM
Start the Debian test VM:
```bash
scripts/vm/up.sh debian
```

#### Step 2: Copy Package and Install
Copy the release package, control URL file, and provisioning key into the VM:
```bash
scripts/vm/copy.sh debian opensase_<version>_amd64.deb control.env provisioning.key
```

SSH into the VM:
```bash
scripts/vm/ssh.sh debian
```

Install the Debian package:
```bash
sudo apt update
sudo apt install -y /tmp/opensase_<version>_amd64.deb
```
Verify that the `opensased` daemon started automatically:
```bash
systemctl is-active opensased
```

#### Step 3: Enrol
Enrol the device against the Control Plane (at `10.0.2.2:9443`):
```bash
. /tmp/control.env
sudo opensase enroll -control "$CONTROL_URL" -key-file /tmp/provisioning.key
```

Connect the tunnel:
```bash
sudo opensase connect
```

#### Step 4: Verify Status and Post-Quantum Handshake
Check client daemon status:
```bash
sudo opensase status
```
Expected output format:
```text
State: connected  Enrolled: yes  Edge: edge-1  PQ: X25519MLKEM768  Policy: v1
```
Verify the output line shows:
- `State: connected`
- `PQ: X25519MLKEM768` (confirms post-quantum hybrid key exchange)

#### Step 5: Traffic Flow Verification
Verify traffic passes through the tunnel to an external destination:
```bash
curl -I https://www.debian.org
```
Confirm an HTTP 200 response.

#### Step 6: Policy Block Verification
The default quick start policy (`deploy/dev/policy.example.json`) blocks `*.doubleclick.net` (DNS) and TCP port 25. Test both rules:
```bash
# Blocked by DNS rule (*.doubleclick.net); expect failure
curl -sS --max-time 8 https://ad.doubleclick.net

# Blocked by TCP port 25 rule; expect connection refused
timeout 6 bash -c '</dev/tcp/1.1.1.1/25'
```
Check recent flow records to verify enforcement:
```bash
sudo opensase flows -n 5
```
Confirm the table (`TIME ACTION PROTOCOL DESTINATION APP`) contains `block` rows for `ad.doubleclick.net` and `1.1.1.1:25`.

#### Step 7: Disconnect
Disconnect the tunnel:
```bash
sudo opensase disconnect
sudo opensase status
```
Confirm the status line shows `State: stopped` (e.g. `State: stopped  Enrolled: yes  Policy: v1`).

#### Step 8: Uninstall
Purge the Debian package:
```bash
sudo apt purge -y opensase
```

#### Step 9: Verify Service and Files are Removed
Verify the systemd service is removed and not running:
```bash
systemctl status opensased || true
```
(Expected: `Unit opensased.service could not be found` or inactive).

Verify binaries and state directories are removed:
```bash
! test -f /usr/bin/opensased
! test -f /usr/bin/opensase
! test -d /var/lib/opensase
```

Exit the VM and clean up:
```bash
exit
scripts/vm/reset.sh debian
```

---

### Platform 2: Fedora VM (`.rpm`)

#### Step 1: Boot VM
Start the Fedora test VM:
```bash
scripts/vm/up.sh fedora
```

#### Step 2: Copy Package and Install
Copy the release package, control URL file, and provisioning key into the VM:
```bash
scripts/vm/copy.sh fedora opensase-<version>-1.x86_64.rpm control.env provisioning.key
```

SSH into the VM:
```bash
scripts/vm/ssh.sh fedora
```

Install the RPM package:
```bash
sudo dnf install -y /tmp/opensase-<version>-1.x86_64.rpm
```
Verify the daemon is active:
```bash
systemctl is-active opensased
```

#### Step 3: Enrol
Enrol the device:
```bash
. /tmp/control.env
sudo opensase enroll -control "$CONTROL_URL" -key-file /tmp/provisioning.key
```

Connect the tunnel:
```bash
sudo opensase connect
```

#### Step 4: Verify Status and Post-Quantum Handshake
Check status:
```bash
sudo opensase status
```
Expected output format:
```text
State: connected  Enrolled: yes  Edge: edge-1  PQ: X25519MLKEM768  Policy: v1
```
Verify the output line shows:
- `State: connected`
- `PQ: X25519MLKEM768`

#### Step 5: Traffic Flow Verification
Verify external network connectivity:
```bash
curl -I https://www.debian.org
```
Confirm an HTTP 200 response.

#### Step 6: Policy Block Verification
The default quick start policy (`deploy/dev/policy.example.json`) blocks `*.doubleclick.net` (DNS) and TCP port 25. Test both rules:
```bash
# Blocked by DNS rule (*.doubleclick.net); expect failure
curl -sS --max-time 8 https://ad.doubleclick.net

# Blocked by TCP port 25 rule; expect connection refused
timeout 6 bash -c '</dev/tcp/1.1.1.1/25'
```
Check recent flows:
```bash
sudo opensase flows -n 5
```
Confirm the table (`TIME ACTION PROTOCOL DESTINATION APP`) contains `block` rows for `ad.doubleclick.net` and `1.1.1.1:25`.

#### Step 7: Disconnect
Disconnect the tunnel:
```bash
sudo opensase disconnect
sudo opensase status
```
Confirm the status line shows `State: stopped` (e.g. `State: stopped  Enrolled: yes  Policy: v1`).

#### Step 8: Uninstall
Remove the RPM package:
```bash
sudo dnf remove -y opensase
```

#### Step 9: Verify Service and Files are Removed
Verify the systemd service is inactive and removed:
```bash
systemctl status opensased || true
```
Verify binaries and state directories are removed:
```bash
! test -f /usr/bin/opensased
! test -f /usr/bin/opensase
! test -d /var/lib/opensase
```

Exit the VM and clean up:
```bash
exit
scripts/vm/reset.sh fedora
```

---

### Platform 3: Arch Linux (package)

Run it in the Arch VM (`scripts/vm/up.sh arch`), or natively on the maintainer Linux host. In the
VM, update the system and reboot first: `sudo pacman -Syu && sudo reboot`.

#### Step 1: Install Package
Install the package archive using `pacman`:
```bash
sudo pacman -U --noconfirm opensase-<version>-1-x86_64.pkg.tar.zst
```
Verify the daemon is active:
```bash
sudo systemctl is-active opensased
```

#### Step 2: Enrol
Enrol the host (for native host testing, substitute `10.0.2.2` with `127.0.0.1`):
```bash
. ./control.env
sudo opensase enroll -control "${CONTROL_URL/10.0.2.2/127.0.0.1}" -key-file provisioning.key
```

Connect the tunnel:
```bash
sudo opensase connect
```

#### Step 3: Verify Status and Post-Quantum Handshake
Check status:
```bash
sudo opensase status
```
Expected output format:
```text
State: connected  Enrolled: yes  Edge: edge-1  PQ: X25519MLKEM768  Policy: v1
```
Verify the output line shows:
- `State: connected`
- `PQ: X25519MLKEM768`

#### Step 4: Traffic Flow Verification
Verify external network connectivity through the tunnel:
```bash
curl -I https://www.debian.org
```
Confirm an HTTP 200 response.

#### Step 5: Policy Block Verification
The default quick start policy (`deploy/dev/policy.example.json`) blocks `*.doubleclick.net` (DNS) and TCP port 25. Test both rules:
```bash
# Blocked by DNS rule (*.doubleclick.net); expect failure
curl -sS --max-time 8 https://ad.doubleclick.net

# Blocked by TCP port 25 rule; expect connection refused
timeout 6 bash -c '</dev/tcp/1.1.1.1/25'
```
Check recent flows:
```bash
sudo opensase flows -n 5
```
Confirm the table (`TIME ACTION PROTOCOL DESTINATION APP`) contains `block` rows for `ad.doubleclick.net` and `1.1.1.1:25`.

#### Step 6: Disconnect
Disconnect the tunnel:
```bash
sudo opensase disconnect
sudo opensase status
```
Confirm the status line shows `State: stopped` (e.g. `State: stopped  Enrolled: yes  Policy: v1`).

#### Step 7: Uninstall
Uninstall the package:
```bash
sudo pacman -R --noconfirm opensase
```

#### Step 8: Verify Service and Files are Removed
Verify that the systemd service is stopped:
```bash
systemctl status opensased || true
```
Verify binaries are deleted:
```bash
! test -f /usr/bin/opensased
! test -f /usr/bin/opensase
```

---

### Platform 4: Windows VM (MSI)

#### Step 1: Boot Windows VM
Start the Windows VM with graphical display:
```bash
scripts/vm/windows.sh
```

#### Step 2: Install Package
Inside the Windows guest:
1. Open Command Prompt as Administrator.
2. Run the installer:
   ```cmd
   msiexec /i opensase-<version>-x64.msi
   ```
3. Complete the installation wizard.
4. Verify the Windows service is running:
   ```cmd
   sc query OpenSASE
   ```
   (State should indicate `RUNNING`).

#### Step 3: Enrol
From an elevated Command Prompt (using the `CONTROL_URL` value from `control.env`) or using the desktop application:
```cmd
"C:\Program Files\OpenSASE\opensase-cli.exe" enroll -control https://10.0.2.2:9443#sha256=<ca-hash> -key-file C:\path\to\provisioning.key
```
Connect the tunnel:
```cmd
"C:\Program Files\OpenSASE\opensase-cli.exe" connect
```

#### Step 4: Verify Status and Post-Quantum Handshake
Check client status:
```cmd
"C:\Program Files\OpenSASE\opensase-cli.exe" status
```
Expected output format:
```text
State: connected  Enrolled: yes  Edge: edge-1  PQ: X25519MLKEM768  Policy: v1
```
Verify the output line shows:
- `State: connected`
- `PQ: X25519MLKEM768`

#### Step 5: Traffic Flow Verification
Open a browser inside the Windows VM and navigate to:
```
https://www.debian.org
```
Confirm the page loads successfully through the post-quantum tunnel.

#### Step 6: Policy Block Verification
The default quick start policy (`deploy/dev/policy.example.json`) blocks `*.doubleclick.net` (DNS) and TCP port 25. Test both rules:
```cmd
curl.exe -sS --max-time 8 https://ad.doubleclick.net
powershell -Command "Test-NetConnection 1.1.1.1 -Port 25"
```
Confirm the HTTPS request to `ad.doubleclick.net` fails and the TCP port 25 connection to `1.1.1.1` is refused/fails.
Check flows from the command line:
```cmd
"C:\Program Files\OpenSASE\opensase-cli.exe" flows -n 5
```
Confirm the table (`TIME ACTION PROTOCOL DESTINATION APP`) contains `block` rows for `ad.doubleclick.net` and `1.1.1.1:25`.

#### Step 7: Kill Switch Verification
Verify that the dynamic Windows Filtering Platform (WFP) kill switch enforces traffic isolation:

1. **Connected browsing**:
   Confirm that when connected, normal web browsing functions through the post-quantum tunnel.
2. **External DNS restriction**:
   While connected, verify that a DNS query to a public resolver on port 53 outside the tunnel is blocked:
   ```cmd
   nslookup www.debian.org 9.9.9.9
   ```
   Confirm the request times out or is refused, whereas name resolution via the configured tunnel resolver succeeds.
3. **Graceful disconnect**:
   Stop the tunnel:
   ```cmd
   "C:\Program Files\OpenSASE\opensase-cli.exe" disconnect
   ```
   Confirm that standard web browsing works again outside the tunnel.
4. **Crash recovery (fail-open window)**:
   Reconnect the tunnel:
   ```cmd
   "C:\Program Files\OpenSASE\opensase-cli.exe" connect
   ```
   Kill `opensased.exe` in Task Manager (or run `taskkill /F /IM opensased.exe`). Verify that traffic fails open while the service restarts (expected, ADR decision #49: the operating system destroys dynamic WFP sessions when the process terminates). Then verify that the Service Control Manager restarts the service and that it reconnects by itself (connect-on-start): within about 15 seconds `opensase-cli.exe status` shows `State: connected` again. A route left behind by the killed process must not stop the reconnection (issue #78).
5. **Emergency recovery**:
   Verify that stopping the service via the Service Control Manager clears the kill switch:
   ```cmd
   sc stop OpenSASE
   ```
   `sc stop OpenSASE` is the emergency path to remove all filters and restore connectivity.

#### Step 8: Disconnect
Disconnect the client:
```cmd
"C:\Program Files\OpenSASE\opensase-cli.exe" disconnect
"C:\Program Files\OpenSASE\opensase-cli.exe" status
```
Confirm the status line shows `State: stopped` (e.g. `State: stopped  Enrolled: yes  Policy: v1`).

#### Step 9: Uninstall
Uninstall the MSI package:
```cmd
msiexec /x opensase-<version>-x64.msi
```

#### Step 10: Verify Service and Files are Removed
Verify that the Windows service is removed:
```cmd
sc query OpenSASE
```
(Expected: `[SC] EnumQueryServicesStatus:OpenService FAILED 1060: The specified service does not exist as an installed service.`).

Verify the application directory is cleanly removed:
```cmd
dir "C:\Program Files\OpenSASE"
```
(Expected: `The system cannot find the path specified`).

`C:\ProgramData\OpenSASE` stays, so that upgrades keep the enrolment; it is empty only if the
device was unenrolled first (`opensase-cli.exe unenroll -yes`). Verify that no OpenSASE adapter,
`0.0.0.0/1` route or WFP filter is left and that browsing works.

Shut down the VM and reset overlay:
```bash
scripts/vm/reset.sh windows
```

---

### Platform 5: Android Emulator (APK)

#### Step 1: Start Emulator
Launch the Android AVD `opensase` (API 35, x86_64) using KVM acceleration (as documented in `CLAUDE.md`):
```bash
emulator -avd opensase -no-window -no-audio -no-snapshot &
adb wait-for-device
```

#### Step 2: Install Package
Install the signed release APK:
```bash
adb install -r opensase-<version>.apk
```

#### Step 3: Enrol
1. Launch the OpenSASE Android app:
   ```bash
   adb shell monkey -p eu.opensase.android -c android.intent.category.LAUNCHER 1
   ```
2. In the app onboarding screen, paste the `ENROLL_URI` (`opensase://enroll?...`) or configure:
   - Control URL: `https://10.0.2.2:9443#sha256=<ca-hash>`
   - Provisioning Key: content from `provisioning.key`
3. Tap **Enrol Device**.
4. When prompted by Android for VPN permission, accept the VPN dialog.
5. Tap **Connect**.

#### Step 4: Verify Status and Post-Quantum Handshake
In the application status screen:
- Connection state shows **Connected**.
- Key exchange displays **X25519MLKEM768**.

#### Step 5: Traffic Flow Verification
Open a web browser inside the Android emulator:
```bash
adb shell am start -a android.intent.action.VIEW -d "https://www.debian.org"
```
Verify the site loads cleanly over the tunnel.

#### Step 6: Policy Block Verification
Attempt navigation to a domain blocked by the default quick start policy (`deploy/dev/policy.example.json`):
```bash
adb shell am start -a android.intent.action.VIEW -d "https://ad.doubleclick.net"
```
Verify the blocked alert is displayed and the connection is dropped. Open the app flow view and confirm the blocked event.

#### Step 7: Disconnect
In the app UI, toggle the connect switch to **Disconnected**. Verify status shows disconnected.

#### Step 8: Uninstall
Uninstall the application:
```bash
adb uninstall eu.opensase.android
```

#### Step 9: Verify Service and Files are Removed
Verify the application package is completely removed:
```bash
adb shell pm list packages | grep opensase || true
```
(Expected: empty output).
Verify no lingering VPN service profiles remain.

---

## Additional checks for 1.1

Run these once for each 1.1 release candidate, besides the platform steps above.

1. **Kill switch while settings change (Windows and Linux).** Connect the client and pause the Edge.
   In a loop, try to open a TCP connection to a public address. While it runs, change
   **Local networks** in the portal so that the client applies new network settings. Every attempt
   must fail until the Edge is back. Then resume the Edge and confirm that the client reconnects.
2. **Local users.** Create a local user, finish the setup from the one-time link, sign in to the
   portal with password and code, and enrol a device if the account allows it. After 5 wrong
   passwords the account must be locked.
3. **Company DNS zone through a Connector.** Forward a zone to a private DNS server through a
   Connector group. A name of the zone must resolve on a client. Stop the Connector: the name must
   stop resolving and must not be asked to a public resolver.
4. **Upgrade.** Upgrade a 1.0.4 installation and sign in again with OIDC or SAML, to confirm that the
   secrets encrypted at the first start still work.
5. **Change of network (Windows and Linux).** Connect the client, then move the computer to another
   network: from Wi-Fi to cable, or to another Wi-Fi with a different gateway. Traffic must work
   again within about 15 seconds, without a manual reconnect, and nothing may leave outside the
   tunnel meanwhile. Move back and repeat. Do the same with sleep and wake-up on a laptop.

---

## Additional checks for 1.4

Automated tests cover all of this with simulated phones, providers and packages. These points were
**not** tested on real devices. Do them in this order; stop at the first failure.

A device installs only a really signed release, so steps 2, 3 and 5 need two published versions:
`1.4.0-rc.1` and `1.4.0-rc.2`.

1. **Server.** Upgrade an installation from 1.3.0 to `rc.1`: Control Plane, then Edge. A device enrolled
   before connects again. In the portal, **Devices** opens and shows **Update by hand** for a 1.3.0 client.
2. **Android phone.** Do not use instrumented tests: they erase the app's data.
    1. Install `rc.1` over 1.3.0. After a renewal (at most 12 hours) the device key must be `hardware`
       and the VPN must reconnect after a restart of the phone.
    2. Turn on `-android-apps` and enrol the phone again: **Devices** must show a verified key.
    3. Request `rc.2` from the console. Refuse the permission, then grant it; leave the system
       confirmation and open it again with **Update now**. The VPN must reconnect.
3. **Linux PC.** With the tunnel connected, request `rc.2` and press **Update now**. In a loop, open a TCP
   connection outside the tunnel: none may succeed until the new version is connected.
4. **Identity provider.** With the test tenant and `-sign-in-on session-revoked`, revoke a session at the
   provider. The device must lose access, ask for a sign-in and work again after it.
5. **Windows PC.** From 1.3.0, press **Update now** to install `rc.1`; then sleep and wake the PC, and
   block UDP to test the TCP 443 fallback. `rc.1`, `rc.2` and `1.4.0` have the same Windows Installer
   version, so an update between them cannot be tested: requests from the console on Windows stay a
   known limit until 1.4.1. Uninstall the candidate before you install `1.4.0`.
6. **AI agent.** With a real MCP client and a remote server: one tool blocked, one allowed, in log mode
   and then with blocking on.

The Windows kill switch during an update ([#216](https://github.com/yuky2020/opensase/pull/216)) and the
fallback ports of direct links ([#235](https://github.com/yuky2020/opensase/pull/235)) are not part of 1.4.
The maintainer tested both on a real Windows PC with a good result; they are merged after 1.4.0.

The platform steps above and the load test can run unattended, in virtual machines.

---

## Release Sign-Off Results Table Template

Copy and fill this template for each release candidate:

| Platform | Package Version | Result (Pass / Fail) | Tested By | Date (YYYY-MM-DD) | Notes |
|---|---|---|---|---|---|
| Server upgrade from `1.3.0` (Compose, public server) | `1.4.0-rc.1` | Pass | Maintainer (scripted) | 2026-12-26 | Control Plane, then Edge, 26 s of downtime. Backup restored in isolation with both versions. A Linux client (container on the same server, built from the tags) went from 1.3.0 to `rc.1` without a new enrolment; DNS and port 25 blocks, recovery after an Edge restart, no traffic with the Edge stopped, access lost 10 s after revocation. A device enrolled before the upgrade was not tested: the phone was offline |
| Identity provider events (Keycloak 26.8.4, experimental transmitter, poll) | `1.4.0-rc.1` | Pass | Maintainer (scripted) | 2026-12-26 | Desktop service on Linux enrolled with a real sign-in. A revoked session is only recorded by default; with `-sign-in-on session-revoked` access was lost after 23 s and 29 s, an open download was cut, and a new sign-in gave access back within 9 s. The sign-in ran outside the tunnel, so the sign-in page through the restricted tunnel was not tested |
| AI agent tools (Python MCP SDK, public server) | `1.4.0-rc.1` | Pass | Maintainer (scripted) | 2026-12-26 | Log mode records and lets through, blocking gives 403 for the blocked tool only, no arguments recorded. The Edge needs `-inspect-listen` |
| Windows PC (physical) | Changes of [#216](https://github.com/yuky2020/opensase/pull/216) and [#235](https://github.com/yuky2020/opensase/pull/235) | Pass | Maintainer | 2026-12-26 | Kill switch during an update, and direct links with the default ports taken. Date of the report; Windows version and single cases not recorded |
| Debian VM (`.deb`) | `1.1.0-rc.3` | Pass | Maintainer (scripted) | 2026-12-22 | Debian 13; X25519MLKEM768, policy blocks and flows, purge verified. Edge paused for 47 s while the excluded networks changed 8 times: every probe failed and no packet left outside the tunnel |
| Fedora VM (`.rpm`) | `1.1.0-rc.3` | Pass | Maintainer (scripted) | 2026-12-22 | Fedora 45; same checks as Debian, remove verified |
| Windows VM (`.msi`) | `1.1.0-rc.3` | Pass | Maintainer (scripted) | 2026-12-22 | Windows 11 container VM; same checks, uninstall leaves no service, files or WFP filters. Service killed twice: running and connected again after 8.7 s and 5.3 s, with the policy enforced |
| Android emulator (`.apk`) | `1.1.0-rc.3` | Pass | Maintainer (scripted) | 2026-12-22 | AVD opensase (API 35); deep-link enrolment, X25519MLKEM768, DNS and port 25 blocks in the counters, no leak with the Edge paused, uninstall verified |
| Android 10 and 11 emulators (`.apk`) | `1.1.0-rc.3` | Pass | Maintainer (scripted) | 2026-12-22 | Network change only (#128): Wi-Fi to cellular and back, twice; the app shows the new network, a rule for cellular only applies at each change, and other traffic keeps working |
| Arch Linux VM (`.pkg.tar.zst`) | `1.1.0-rc.3` | Pass | Maintainer (scripted) | 2026-12-22 | Arch cloud image, kernel 7.3.9; same checks as Debian, 6 setting changes with the Edge paused, remove verified; `/var/lib/opensase` kept by `pacman -R` |
| Local users (quick start image) | `1.1.0-rc.3` | Pass | Maintainer (scripted) | 2026-12-22 | Setup link works once, sign-in, a used code is refused, lockout after 5 failures. Through the API; device enrolment not run |
| Upgrade from `1.0.4` (quick start image) | `1.1.0-rc.3` | Pass | Maintainer (scripted) | 2026-12-22 | Token, CA, policy and OIDC settings kept, client secret sealed. OIDC sign-in with Keycloak 26.8 on a private address works after the upgrade with `-oidc-allow-private` and is refused without it. Keycloak needed a `groups` client scope; fixed after rc.3 |
| Debian VM (`.deb`) | `1.0.0-rc.5` | Pass | Maintainer | 2026-12-04 | Debian 13; X25519MLKEM768, policy blocks and flows, kill switch held with the Edge paused, recovery in 5 s, purge verified |
| Fedora VM (`.rpm`) | `1.0.0-rc.5` | Pass | Maintainer | 2026-12-04 | Fedora 45; same checks as Debian, remove verified |
| Windows VM (`.msi`) | `1.0.0-rc.5` | Pass | Maintainer | 2026-12-04 | Windows 11 container VM; version `v1.0.0-rc.5`, same checks, 10/10 connections timed out with the Edge paused, uninstall leaves no service, files or WFP filters |
| Android emulator (`.apk`) | `1.0.0-rc.5` | Pass | Maintainer | 2026-12-04 | AVD opensase (API 35); release-signed APK, deep-link enrolment, X25519MLKEM768, DNS and port 25 blocks in the counters, no leak with the Edge paused, uninstall verified |
| Arch Linux (`.pkg.tar.zst`) | `1.0.0-rc.5` | Pass | Maintainer | 2026-12-06 | Arch in a privileged systemd container (not native); install, service, enrol, X25519MLKEM768, DNS and port 25 blocks and flows, kill switch held with the Edge paused, recovery in 5 s, disconnect, remove; `/var/lib/opensase` kept by `pacman -R` |
| Debian VM (`.deb`) | `1.0.0-rc.3` | Pass | Maintainer | 2026-12-01 | Debian 13; X25519MLKEM768, policy blocks and flows, kill switch held with the Edge paused, purge verified |
| Fedora VM (`.rpm`) | `1.0.0-rc.3` | Pass | Maintainer | 2026-12-01 | Fedora 45; same checks as Debian, remove verified |
| Windows VM (`.msi`) | `1.0.0-rc.3` | Pass | Maintainer | 2026-12-01 | Windows 11 container VM; same checks, uninstall leaves no service, files or WFP filters. Binaries reported `+dirty` (release build fix after rc.3) |
| Android emulator (`.apk`) | `1.0.0-rc.3` | Pass | Maintainer | 2026-12-01 | AVD opensase (API 35); deep-link enrolment, policy blocks in Activity, no leak with the Edge paused, uninstall verified |
| Arch Linux native (`.pkg.tar.zst`) | `1.0.0-rc.3` | Pending | | | Needs sudo on the maintainer host |
| Debian VM (`.deb`) | `1.0.0` | Pass | Maintainer | 2026-11-25 | Clean install, X25519MLKEM768 verified, purge verified |
| Fedora VM (`.rpm`) | `1.0.0` | Pass | Maintainer | 2026-11-25 | Clean install, X25519MLKEM768 verified, remove verified |
| Arch Linux native (`.pkg.tar.zst`) | `1.0.0` | Pass | Maintainer | 2026-11-25 | Native install, X25519MLKEM768 verified, pacman -R verified |
| Windows VM (`.msi`) | `1.0.0` | Pass | Maintainer | 2026-11-25 | IDE+e1000 emulation, X25519MLKEM768 verified, clean uninstall |
| Android emulator (`.apk`) | `1.0.0` | Pass | Maintainer | 2026-11-25 | AVD opensase, X25519MLKEM768 verified, uninstall verified |
| Debian 13, Fedora 45, Arch VMs | CI build of `1727d33` for `1.2.0` | Pass | Maintainer (scripted) | 2026-12-23 | install, enrol, X25519MLKEM768, HTTPS through the tunnel, DNS and port 25 rules, network off and on twice (tunnel back in 2 to 3 s), disconnect, uninstall; no kill switch table left. Server: quick start 1.1.0 |
| Windows 11 VM (`.msi`) | CI build of `1727d33` for `1.2.0` | Pass | Maintainer (scripted) | 2026-12-23 | install, enrol, X25519MLKEM768, HTTPS through the tunnel, DNS and port 25 rules, network off and on twice (tunnel back in 1 s), disconnect, uninstall; a resolver on the PC answers, LAN DNS blocked, no filter left. Not tested: a physical PC, sleep. Server: quick start 1.1.0 |
| Android 15 emulator (`.apk`) | CI build of `1727d33` for `1.2.0` | Pass | Maintainer (scripted) | 2026-12-23 | Enrol, connect, DNS and port 25 rules, Wi-Fi to cellular and back; after a reboot the client reconnects with "Reconnect after restart" on and stays off with it off. Server: quick start 1.1.0 |
| Debian 13, Fedora 45, Arch VMs | CI build of `4583c39` for `1.3.0` | Pass | Maintainer (scripted) | 2026-12-24 | install, enrol, X25519MLKEM768, HTTPS through the tunnel, DNS and port 25 rules (seen in the flow records), network off and on twice (tunnel back in 2 to 3 s), disconnect, uninstall; no kill switch table left. Server: quick start 1.2.0 with the Control Plane and Edge of 1.3.0 |
| Windows 11 VM (`.msi`) | CI build of `4583c39` for `1.3.0` | Pass | Maintainer (scripted) | 2026-12-24 | same checks (tunnel back in 1 s); a resolver on the PC answers, LAN DNS blocked, no filter left. Not tested: a physical PC, sleep, the desktop app's new pages. Server: quick start 1.2.0 with the Control Plane and Edge of 1.3.0 |
| Android 15 emulator (`.apk`) | CI build of `4583c39` for `1.3.0` | Pass | Maintainer (scripted) | 2026-12-24 | enrol by link, connect, DNS and port 25 rules, Wi-Fi to cellular and back, reconnection after a reboot; the Private DNS notice appears with a server name and goes away with Automatic. Not tested: the QR scanner with a real camera. Server: quick start 1.2.0 with the Control Plane and Edge of 1.3.0 |

---

## Load test (ADR-0037)

Run the load test before each release against the dev stack using `test/tools/loadgen` ([ADR-0037](../adr/0037-performance-targets.md)). See [`test/tools/loadgen/README.md`](https://github.com/yuky2020/opensase/blob/main/test/tools/loadgen/README.md) for setup and flags.

### Steps

1. Start the dev stack and note the Edge host CPU and memory (1.0 target: 2 vCPU and 4 GB RAM).
2. Run `loadgen` in **latency** mode with 250 devices:
   - Without TLS inspection.
   - With TLS inspection enabled.
3. Run `loadgen` in **download** mode with 20 devices:
   - Without TLS inspection.
   - With TLS inspection enabled.
4. Run `loadgen` in **upload** mode with 20 devices:
   - Without TLS inspection.
   - With TLS inspection enabled.
5. Measure the added latency at half load with fixed-rate runs (see "Fixed-rate runs" in the loadgen README):
   - Idle baseline: 1 latency device, `-rate 10`.
   - Half load: 125 latency devices at `-rate 10`, while a second loadgen process (`-first` set to unused devices) downloads at 500 Mbit/s without TLS inspection or 150 Mbit/s with it.
   - Added latency is the loaded p95 minus the idle p95.
6. Record the results in the table below and copy them to [Sizing](../operations/sizing.md#measured-results).

### Pass criteria (ADR-0037)

On one Edge with 2 vCPU and 4 GB RAM:

- 250 connected devices stay connected with no dropped sessions.
- Aggregate throughput is at least 1 Gbit/s without TLS inspection.
- Aggregate throughput is at least 300 Mbit/s with TLS inspection enabled.
- Added latency at the Edge is under 5 ms at p95 at half of those loads.

### Load Test Results

| Release | Edge host | Devices | Mode | Throughput | p95 latency | Notes |
|---|---|---|---|---|---|---|
| 1.0.0-rc.5 | dev stack Edge container limited to 2 vCPU, 4 GB | 250 | latency | 20 Mbit/s | 6.67 ms | 250/250 connected, 3.25M requests, 0 failed |
| 1.0.0-rc.5 | same | 125 | latency | 23 Mbit/s | 3.20 ms | half load, 0 failed |
| 1.0.0-rc.5 | same | 20 | download | 4874 Mbit/s | 107 ms per 1 MiB | 0 failed |
| 1.0.0-rc.5 | same | 20 | upload | 2308 Mbit/s | 372 ms per 1 MiB | 0 failed |
| 1.0.0-rc.5 | same, TLS inspection on | 250 | latency | 8 Mbit/s | 20.2 ms | 250/250 connected, 1.24M requests, 0 failed |
| 1.0.0-rc.5 | same, TLS inspection on | 125 | latency | 10 Mbit/s | 8.92 ms | about 26,000 requests/s with no think time |
| 1.0.0-rc.5 | same, TLS inspection on | 25 | latency | | 1.31 ms | about 30,000 requests/s |
| 1.0.0-rc.5 | same, TLS inspection on | 20 | download | 4222 Mbit/s | 134 ms per 1 MiB | 0 failed |
| 1.0.0-rc.5 | same, TLS inspection on | 20 | upload | 2389 Mbit/s | 256 ms per 1 MiB | 0 failed |
| 1.0.0-rc.5 | same | 1 | latency, 10 req/s | | 0.93 ms | idle baseline |
| 1.0.0-rc.5 | same | 125 + 10 | latency 10 req/s + download | 503 Mbit/s | 0.86 ms | half load; added latency under 0.1 ms, pass |
| 1.0.0-rc.5 | same, TLS inspection on | 1 | latency, 10 req/s | | 0.85 ms | idle baseline |
| 1.0.0-rc.5 | same, TLS inspection on | 125 + 10 | latency 10 req/s + download | 151 Mbit/s | 0.49 ms | half load; no measurable added latency, pass |

Latency is end to end (loadgen user-space stack, tunnel, Edge, origin), so it is an upper bound for the latency the Edge adds. Each latency device sends its next request as soon as the previous one ends, so these runs load the Edge far more than normal browsing. The fixed-rate half-load rows are the ones that check the ADR-0037 latency target; requests reuse kept-alive connections, as browsers do. loadgen and the origin ran on the same 24-core host as the Edge.

---

## Gate Checklist Summary

Before tagging the final release commit:
- [ ] Automated CI and security tests passed.
- [ ] Debian VM test passed.
- [ ] Fedora VM test passed.
- [ ] Arch Linux native test passed.
- [ ] Windows VM test passed.
- [ ] Android emulator test passed.
- [ ] Load test passed and recorded (ADR-0037).
- [ ] Results table recorded in release tracking issue.
