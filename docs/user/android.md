# Android client

This guide is for users installing, enrolling, and running the OpenSASE client on Android 10 or
later (API level ≥ 29). The application combines a Flutter interface with an embedded Go engine
(`mobile` package, [ADR-0012](../adr/0012-android-client-first.md), [Client architecture](../mobile-client.md)).

## Install

To install the client:

1. Download the APK package (`app-debug.apk` or release build) from your organization's distribution portal
   or repository release page ([Download](../download.md)).
2. If installing via Android Debug Bridge (`adb`):

    ```bash
    adb install app-debug.apk
    ```

3. Launch the **OpenSASE** app from your application drawer.

## Enrol

When launched for the first time, the application displays the **Welcome** enrollment screen.

```mermaid
flowchart TD
    Start[Open OpenSASE app] --> Method{Enrollment method}
    Method -->|QR code| QR[Scan QR code]
    Method -->|Deep link| Link[Tap opensase://enroll link]
    Method -->|Manual| Manual[Enter Control URL and Key]
    Method -->|SSO / IdP| SSO[Sign in via browser redirect]
    QR --> Form[Confirm device name & submit]
    Link --> Form
    Manual --> Form
    SSO --> Form
    Form --> Done[Enrolled: certificate & policy stored]
```

### Option 1: Scan an enrollment QR code

1. Obtain an enrollment QR code from the admin portal (**Users** or **Get started** wizard).
2. Tap the **QR scanner** icon in the **Enrollment code** field.
3. Point your camera at the QR code. The app automatically extracts the Control Plane URL,
   root certificate pin (`#sha256=...`), and the single-use provisioning key.
4. Verify the **Device name** and tap **Enroll device**.

### Option 2: Tap an enrollment deep link

If you received an enrollment invitation email or message containing an `opensase://enroll` link:

1. Tap the link on your Android device.
2. The OpenSASE app opens with the Control Plane URL and provisioning key pre-filled.
3. Tap **Enroll device**.

### Option 3: Single Sign-On (SSO) with your Identity Provider

If your organisation uses an external identity provider ([ADR-0031](../adr/0031-portal-oidc-sign-in.md), [Users and provisioning](../operations/identity.md)):

1. Open the enrollment URL provided by your administrator in your mobile browser:
   `https://<controlplane>:9443/v1/enroll/oidc/<tenant>/start?return_to=opensase://enroll`
2. Authenticate with your corporate credentials.
3. Upon successful sign-in, the browser redirects to the OpenSASE app with a single-use provisioning key
   valid for 5 minutes.
4. Confirm your device name and tap **Enroll device**.

### Option 4: Manual configuration

1. Enter the **Control URL**, including the certificate hash fragment:
   `https://controlplane.example.com:9443#sha256=<hex-fingerprint>`
2. Enter the **Provisioning key**.
3. Enter a friendly **Device name**.
4. Tap **Enroll device**.

Upon enrollment, the client generates a local private key, issues a CSR, receives a device certificate,
and downloads the tenant's Policy Snapshot.

<div class="grid" markdown>

<figure markdown="span">
  ![Welcome onboarding screen](../assets/screenshots/android/onboarding.png#only-dark){ width="280" loading=lazy }![Welcome onboarding screen](../assets/screenshots/android/onboarding_dark.png#only-light){ width="280" loading=lazy }
  <figcaption>Welcome screen on first launch</figcaption>
</figure>

<figure markdown="span">
  ![Release build enrolment screen](../assets/screenshots/android/enroll_v0.9.0.png){ width="280" loading=lazy }
  <figcaption>Enrolment screen (release build) with QR, URL, and provisioning key fields</figcaption>
</figure>

</div>

## Connect and disconnect

1. On the **Home** tab, toggle the main connection switch.
2. If connecting for the first time, Android displays the standard system connection request dialog:
   *"OpenSASE wants to set up a VPN connection that allows it to monitor network traffic."*
   Tap **OK**.
3. The engine negotiates a WireGuard session with the nearest Edge using post-quantum hybrid key exchange
   (`X25519MLKEM768`, [ADR-0002](../adr/0002-client-tunnel-wireguard-pq-psk.md)).
4. When connected, the status displays **Connected** with a green shield, and a key icon appears in the
   Android status bar.
5. To disconnect, toggle the connection switch off.

<div class="grid" markdown>

<figure markdown="span">
  ![Home screen disconnected](../assets/screenshots/android/home_disconnected.png#only-dark){ width="280" loading=lazy }![Home screen disconnected](../assets/screenshots/android/home_disconnected_dark.png#only-light){ width="280" loading=lazy }
  <figcaption>Home screen before connecting</figcaption>
</figure>

<figure markdown="span">
  ![Home screen connected](../assets/screenshots/android/home.png#only-dark){ width="280" loading=lazy }![Home screen connected](../assets/screenshots/android/home_dark.png#only-light){ width="280" loading=lazy }
  <figcaption>Home screen connected with post-quantum WireGuard</figcaption>
</figure>

</div>

## Local network

While connected, printers, NAS devices, file shares, and other hosts on your own local network
remain reachable directly outside the tunnel by default (RFC 1918 private ranges and IPv6
link-local `fe80::/10`), unless your organisation enforces a full tunnel (`enforceFullTunnel`).
Company sites and subnets behind OpenSASE remain in the tunnel even when they use private IP
addresses, and DNS queries still resolve through the tunnel.

If your organisation updates the local network policy while you are connected, Android briefly
reconnects the tunnel to apply the updated routes. Names that only the local router knows (such as
`nas.lan`) and `.local` names do not resolve on Android while connected, so use the IP address.

## When UDP is blocked

The tunnel normally uses UDP. Some hotel, guest and corporate networks block it. When UDP does
not get through, the client switches to TCP on the session port (443 in most deployments) after
about 5 seconds, and the Home screen shows **Transport: TCP 443**. TCP is slower than UDP, so the
client uses it only when it has to.

On a network you know blocks UDP, turn on **Settings > Always use TCP 443** to skip the 5-second
wait. See [ADR-0056](../adr/0056-wireguard-over-tls-443.md).

## Status and monitoring

The application provides real-time status and activity details across several tabs:

- **Home screen:**
    - Connection state (`Connected`, `Connecting`, `Stopped`, or `Error`).
    - Assigned tunnel IP address (e.g. `100.64.0.15`).
    - Connected Edge ID and geographic region.
    - Post-quantum security indicator (`PQ: X25519MLKEM768`).
    - Active Policy Snapshot version and status (shows `(stale)` if the snapshot has expired).
    - **Device needs attention card:** Displayed when one or more posture compliance checks fail.
- **Rules tab:** View active tenant and user firewall rules and add or edit user rules (when permitted by the tenant policy).

<div class="grid" markdown>

<figure markdown="span">
  ![Firewall rules list](../assets/screenshots/android/rules.png#only-dark){ width="280" loading=lazy }![Firewall rules list](../assets/screenshots/android/rules_dark.png#only-light){ width="280" loading=lazy }
  <figcaption>Active tenant and user firewall rules</figcaption>
</figure>

<figure markdown="span">
  ![Rule editor](../assets/screenshots/android/rule_editor.png#only-dark){ width="280" loading=lazy }![Rule editor](../assets/screenshots/android/rule_editor_dark.png#only-light){ width="280" loading=lazy }
  <figcaption>Creating or editing a user firewall rule</figcaption>
</figure>

</div>

- **Apps tab:** Configure per-app network policies (`allow`, `block`, or `ask`) separately for Wi-Fi, cellular, and roaming.

<div class="grid" markdown>

<figure markdown="span">
  ![Per-app policy list](../assets/screenshots/android/apps.png#only-dark){ width="280" loading=lazy }![Per-app policy list](../assets/screenshots/android/apps_dark.png#only-light){ width="280" loading=lazy }
  <figcaption>Installed apps and their network access state</figcaption>
</figure>

<figure markdown="span">
  ![Per-app policy detail](../assets/screenshots/android/app_detail.png#only-dark){ width="280" loading=lazy }![Per-app policy detail](../assets/screenshots/android/app_detail_dark.png#only-light){ width="280" loading=lazy }
  <figcaption>Per-network rules for an individual app</figcaption>
</figure>

</div>

- **Activity, DNS, and statistics tabs:**
    - **Activity tab:** Live stream of network flows showing timestamps, destinations, protocols, and verdicts
      (`allow`, `block`, or `ask`).
    - **DNS tab:** DNS policy status, active blocklists, and blocked domain queries.
    - **Insights button (top bar):** Traffic and connection charts on the **Overview** tab, plus the sortable per-app breakdown on the **Apps** tab.

<div class="grid" markdown>

<figure markdown="span">
  ![Activity tab](../assets/screenshots/android/activity.png#only-dark){ width="280" loading=lazy }![Activity tab](../assets/screenshots/android/activity_dark.png#only-light){ width="280" loading=lazy }
  <figcaption>Live flow activity and verdicts</figcaption>
</figure>

<figure markdown="span">
  ![DNS tab](../assets/screenshots/android/dns.png#only-dark){ width="280" loading=lazy }![DNS tab](../assets/screenshots/android/dns_dark.png#only-light){ width="280" loading=lazy }
  <figcaption>DNS filtering status and blocked queries</figcaption>
</figure>

<figure markdown="span">
  ![Statistics tab](../assets/screenshots/android/stats.png#only-dark){ width="280" loading=lazy }![Statistics tab](../assets/screenshots/android/stats_dark.png#only-light){ width="280" loading=lazy }
  <figcaption>Per-app traffic and flow statistics</figcaption>
</figure>

</div>

- **Settings tab:**
    - Certificate expiration timestamp and device ID.
    - Policy fallback action and lockdown status.
    - **Export flow logs:** Saves recent flow records to a JSON file.
    - **Always-on VPN:** Tap **Open VPN Settings** to configure Android's native *Always-on VPN* and
      *Block connections without VPN* settings.
    - **Connect on boot:** Automatically connect when the device powers on.
    - **Theme:** System (follows the device setting), Light or Dark. The dark theme uses
      the Dracula colors.

<div class="grid" markdown>

<figure markdown="span">
  ![Settings tab](../assets/screenshots/android/settings.png#only-dark){ width="280" loading=lazy }![Settings tab](../assets/screenshots/android/settings_dark.png#only-light){ width="280" loading=lazy }
  <figcaption>Device settings, certificate expiry, and VPN options</figcaption>
</figure>

<figure markdown="span">
  ![Home screen in Italian with dark theme](../assets/screenshots/android/home_it_dark.png){ width="280" loading=lazy }
  <figcaption>Home screen with Italian localisation and dark theme</figcaption>
</figure>

</div>

### Insights

Tap the **Insights** icon in the top app bar to inspect on-device traffic and Policy enforcement across the **Last 24 hours** or **Last 7 days**:

- **Overview tab:** Summary totals (data received, data sent, connections, and blocked percentage), traffic and allowed/blocked connections over time, top sites by traffic, most blocked sites, top apps by traffic, and a breakdown of why connections were blocked (firewall rules, DNS, web, app, or other).
- **Apps tab:** The sortable per-app traffic and verdict list.

All insights stay on the device and are never sent to the Control Plane or any other server. Site rankings and block reasons are computed in memory from recent flows. The app saves only:

- hourly totals (bytes, allowed and blocked connections), kept for 7 days;
- up to 2000 numeric fingerprints of recent connections, so that none is counted twice. They are computed from times, byte counts, protocol, port and verdict, never from site names, addresses or apps;
- the time of the last **Clear data**.

**Clear data** deletes the hourly totals and keeps the fingerprints, so that old connections do not come back. Unenrolling the device deletes everything.

### Device needs attention

If your device does not satisfy the security posture requirements set by your organization, a **Device needs attention** warning card appears on the Home screen.

The card lists each failing requirement alongside actionable remediation guidance:

| Failing check | Action |
|---|---|
| `osVersion` | Update Android to the minimum version required by your organization. |
| `clientVersion` | Update the OpenSASE app ([how](#updates)). |
| `diskEncryption` | Turn on device encryption in your Android security settings. |
| `screenLock` | Set a screen lock (PIN, pattern, password, or biometric). |
| `managed` | Use your work profile or a company-managed device. |

!!! note "Restricted access when non-compliant"
    If the tenant policy is configured to restrict non-compliant endpoints, device traffic is
    restricted to remediation resources until all issues are resolved.

## Updates

When a newer version is recommended, the Home screen shows it with **Update now**. The app downloads
the new version, checks that it comes from the OpenSASE release process, and hands it to Android.

- The first time, Android asks you to allow OpenSASE to install apps, because the update does not
  come from an app store. The app explains it first. If you prefer not to, choose **Download
  instead** and install the file yourself.
- Android can ask you to confirm the installation. If you leave that screen, tap **Update now** to
  open it again.
- When your administrator asks for an update, you also get a notification. On Android an update never
  installs by itself: you always start it.
- The app closes during the installation. If the VPN was on, it reconnects.

If your organisation's policy blocks GitHub or Sigstore, the update fails with a message: tell your
administrator.

## Unenroll and uninstall

### Unenroll

To remove device credentials and policy from the device:

1. Open the **Settings** tab.
2. Tap **Unenroll device** (highlighted in red).
3. Confirm the unenrollment dialog.
4. The client disconnects the tunnel, wipes local cryptographic keys, certificates, and stored snapshots,
   and returns to the initial Welcome screen.

### Uninstall

To completely remove the app, long-press the OpenSASE icon on your home screen or app drawer, tap
**App info**, and select **Uninstall** (or drag to the Uninstall trash can).

**See also:** [FAQ](../faq.md), [Download](../download.md), and [Upgrading client packages](../operations/upgrade.md#android-apk).
