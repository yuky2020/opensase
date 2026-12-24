# Client

The client is the app on a device. It sends the device's traffic to an Edge through an encrypted
tunnel, and applies the tenant's rules already on the device. For installation and use, see the
guides for [Android](../user/android.md), [Windows](../user/windows.md) and
[Linux](../user/linux.md).

## What it does

- **Tunnel.** WireGuard with a post-quantum key added to every session
  ([ADR-0002](../adr/0002-client-tunnel-wireguard-pq-psk.md)). When UDP is blocked, the tunnel goes
  over TLS ([ADR-0056](../adr/0056-wireguard-over-tls-443.md)).
- **Firewall on the device.** Rules by app, network type, destination, port and domain. Users can
  add their own rules if the tenant allows it.
- **DNS.** Names are checked against the tenant's lists, then answered by the Edge.
- **Local networks.** Printers and file shares stay reachable outside the tunnel by default
  ([ADR-0054](../adr/0054-local-networks-outside-the-tunnel.md)).
- **Kill switch** on Windows and Linux: while connected, traffic cannot leave outside the tunnel.
- **Posture.** It reports the OS and client version, disk encryption, screen lock, firewall
  (Windows) and whether the device is managed ([Device posture](../admin/posture.md)).
- **Direct links** to other devices, if the tenant allows them
  ([ADR-0034](../adr/0034-device-mesh.md)).
- **Insights.** Usage charts that stay on the device.

## The programs

| Program | Platform | Role |
|---|---|---|
| OpenSASE app | Android | App and tunnel in one |
| OpenSASE app, `opensase` | Windows, Linux | Desktop app and command line; they control the service |
| `opensased` | Windows, Linux | Background service that holds the tunnel, the keys and the kill switch |
| `opensase-client` | Linux | Client without a user interface, for servers and gateways ([options](../reference/cli.md#opensase-client)) |

## Connections

| To | Protocol | For |
|---|---|---|
| Control Plane | Post-quantum mutual TLS | Enrolment, certificate renewal, signed policy, posture, activity records |
| Edge, session port | Post-quantum mutual TLS | Exchange of the tunnel keys; the tunnel itself when UDP is blocked |
| Edge, UDP `51820` | WireGuard | The tunnel |
| Other devices | WireGuard | Direct links, if allowed |

## When something fails

- **The Edge does not answer:** the client moves to the next Edge within about 30 seconds. It
  returns to the first one after 5 minutes of stable service there.
- **The Control Plane does not answer:** the client keeps the last signed policy. Device
  certificates last 24 hours, so a longer outage stops new sessions.
- **The device changes network** on Windows or Linux: the client moves its routes to the new gateway
  and reconnects, usually within a few seconds. The kill switch blocks meanwhile. If the new network
  is not ready, the client tries again every 10 seconds.
- **New network settings fail** on Windows or Linux: the kill switch keeps blocking and the
  previous settings are put back.
- **The service crashes** on Linux: the kill switch stays on
  ([how to recover](../user/linux.md#kill-switch)).

## Update notice
Clients learn about newer releases from the Control Plane via `GET /v1/edges` (`DeviceEdges.Update`, ADR-0043). When a release version is available, the Control Plane includes the recommended version, the release download base URL, and the tenant's `autoUpdate` window (`off` or `HH:MM-HH:MM` in device local time). The Client core persists this notice with `edges.json` and exposes it in `Status()` under `"update"` for the apps to compare against their own version.

Each tenant's recommended version is configured via `/v1/admin/tenants/{t}/client-updates` or `opensasectl client-updates set`. When left empty, it defaults to the Control Plane's own release version (stamped at build time); development builds without a release version omit the update notice unless a tenant explicitly sets one. Operators in restricted networks can override the default GitHub Releases base URL with the Control Plane `-client-release-url` flag (where `{version}` is replaced by the effective version) to point devices at an internal mirror.

An administrator can also ask chosen devices to update ([ADR-0065](../adr/0065-client-updates-from-the-console.md)). The request arrives in the same `DeviceEdges.Update`, and the device reports the outcome to `POST /v1/update-status`. The client verifies every file against the signature of our release workflow before it installs it:

- **Windows:** the service installs the MSI ([how it works](../user/windows.md#automatic-updates)).
- **Linux packages:** the separate root service `opensase-update` calls the package manager ([how it works](../user/linux.md#updates)).
- **Android:** the core downloads the APK and the app installs it when the user taps **Update now** ([how it works](../user/android.md#updates)).
