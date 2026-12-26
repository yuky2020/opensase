# What's new

The changes that matter to people who use or run OpenSASE, newest first. The
[full changelog](changelog.md) has every detail, and the [project map](project-map.md) shows what
comes next.

| Version | Date | In one line |
|---|---|---|
| [**1.4.0**](#140) | TBD | Current stable release: updates from the console, device keys in hardware, control of AI agents |
| 1.4.0-rc.1 | 2026-12-25 | First candidate of 1.4, for testing |
| [1.3.0](#130) | 2026-12-24 | QR scanner, company rules on the desktop, safer sign-in settings |
| [1.2.0](#120) | 2026-12-23 | Clients follow a change of network, portal search, many fixes |
| [1.1.0](#110) | 2026-12-23 | Branch offices, isolated browser, local users |
| [1.1.0-rc.3](#110-rc3) | 2026-12-22 | Local users, encrypted secrets, safer sign-in |
| [1.1.0-rc.2](#110-rc2) | 2026-12-21 | Isolated browser, choice of the exit, TCP 443 fallback |
| [1.1.0-rc.1](#110-rc1) | 2026-12-12 | Branch offices, SAML, intrusion prevention, log export |
| [1.0.4](#10x) | 2026-12-20 | Connector certificates, Go security updates |
| [1.0.0](#100) | 2026-12-06 | First stable release |
| [0.9.0](#090) and earlier | 2026-11-24 to 11-29 | Pre-releases |

*rc* means release candidate: a test version published before the final one.

## 1.4.0 { #140 }

TBD · Update devices from the console, and three new protections that you turn on when you are ready.

**Check before you upgrade from 1.3.0**

- Upgrade the Control Plane first, then **every** Edge, then the clients.
- **Do you have a maintenance window?** From now on it also updates your Linux devices. To avoid it, set
  **Automatic updates** to **Off** first.
- **Android:** the device key moves to the phone's security hardware by itself. After that, going back to
  an older app version needs a new enrolment.
- **Open connections:** when a policy change forbids a connection that is already open, the Edge now cuts
  it. Before, only the client did.
- Clients up to 1.3.0 do not know update requests: update them once more in the usual way.

**Client updates**

- **Ask devices to update** in **Devices**, and see which version each one runs.
- **Windows and Linux** users can wait up to 24 hours; then the update installs by itself. The
  connection drops for a few seconds.
- **Android** shows a notification; the user installs the update from the app.
- **Linux** installs updates by itself too, and its kill switch stays on meanwhile. On Windows it is off
  for the few seconds in which the service restarts.

**Protection, off until you turn it on**

- **AI agents:** see which tools they call on remote MCP servers, then block the ones you do not want,
  server by server.
- **Revoked sessions:** when your identity provider revokes a session, the user's devices can require a
  new sign-in.
- **Hardware keys:** the Control Plane can check that an Android key cannot be copied. **Try it on a few
  phones first:** a phone that passed the check once and then fails it goes offline and must enrol again.

[How to manage client updates](kb/manage-client-updates.md) · [AI agent tools](admin/web-security.md#ai-agent-tools-mcp) ·
[Events from the identity provider](kb/receive-identity-provider-events.md)

## 1.3.0 { #130 }

2026-12-24 · Easier daily use and more reliable sign-in. Nothing to change before you upgrade from 1.2.0.
Update the Control Plane first, then the Edges and the clients.

**Clients**

- **Android: scan the QR code inside the app** to enrol a device.
- **Android: a notice when Private DNS stops websites from opening,** with a button to the setting.
- **Windows and Linux: the app shows the company's rules, apps and DNS settings.**

**Administration**

- **SAML keeps working when the identity provider changes its certificate.** The Control Plane reads
  the metadata address again every 6 hours, and **Test** checks it before you save.
- **Two admins no longer overwrite each other's sign-in settings.** The second one gets a message.
- **Sign out everywhere** ends all portal sessions of a local user.

**Protection and logs**

- With TLS inspection on, plain HTTP sites get SafeSearch and the page blocks even without a web rule.
- Web categories and country rules load on slow lines too.
- The traffic log keeps the last connections of a device that disconnects.

Not tested yet on a physical Windows PC: reconnection after sleep and the TCP 443 fallback.

## 1.2.0 { #120 }

2026-12-23 · Small improvements and many fixes. Nothing to change before you upgrade from 1.1.0. If you come from 1.0,
read [what to check for 1.1.0](#110) first.

**Clients**

- **Windows and Linux follow a change of network,** for example from Wi-Fi to cable. Before, you had
  to disconnect and connect again.
- They reconnect sooner after an Edge restart, and over TCP 443 after sleep.
- On Windows, a DNS resolver that runs on the PC itself works while connected.
- Android: "Reconnect after restart" shows the choice you saved.

**Administration**

- The portal has search and pages in long tables, and shows errors that it used to hide.
- A slow log export destination no longer delays the exports of other tenants.
- [Exporting a user's data](kb/export-or-erase-user-data.md) works whatever its size.
- On Kubernetes, the Helm charts can turn on TLS inspection and rules by country.

Not tested yet on a physical Windows PC: reconnection after sleep and the TCP 443 fallback.

## 1.1.0 { #110 }

2026-12-23 · The first feature release after 1.0

!!! warning "Before you upgrade: three things to check"

    - **Internal DNS zones.** If the Edge forwards a zone to a private DNS server, update your
      Connectors first, then choose the Connector group that reaches it. Until then that zone does
      not resolve. [Set up internal DNS](kb/set-up-internal-dns.md)
    - **Internal identity provider.** If OIDC sign-in uses a provider on a private address, start
      the Control Plane with `-oidc-allow-private`. Otherwise sign-in stops working.
      [Set up OpenID Connect](kb/set-up-oidc-sign-in.md)
    - **Old backups.** A backup made before the upgrade still holds the sign-in and log export
      secrets in plain text. Protect it or delete it.

Update the Connectors first, then the Control Plane, the Edges and the clients.
[How to upgrade](kb/upgrade-opensase.md)

**The main news since 1.0**

- **Branch offices.** Connect a whole office without installing anything on its computers.
  [Guide](kb/connect-a-branch-office.md)
- **Risky sites, safely.** Open them in an [isolated browser](kb/isolate-risky-sites.md) or
  [read-only](kb/browse-risky-sites-read-only.md).
- **More ways to sign in.** [SAML](kb/set-up-saml-sign-in.md), and
  [local users](kb/create-local-users.md) for companies without an identity provider.
- **Works where UDP is blocked,** over TCP 443.
- **Choose where traffic leaves:** through a [Connector](kb/send-traffic-out-through-a-connector.md),
  a [site](kb/send-traffic-out-through-a-site.md) or
  [your own addresses](kb/use-dedicated-egress-addresses.md).
- **More protection.** [Intrusion prevention](kb/turn-on-intrusion-prevention.md),
  [rules by country](kb/block-countries-and-networks.md) and
  [newly registered sites](kb/block-newly-registered-domains.md).
- **Logs in your own system.** [Export to a SIEM or webhook](kb/export-logs-to-a-siem.md)
- **Alpine Linux** package, signed by the project. [Guide](kb/install-the-linux-client.md)

**Since 1.1.0-rc.3**

- OIDC sign-in works with Keycloak's default settings.
- The upgrade also removes the old plain-text secrets from the database files.

## 1.1.0-rc.3 { #110-rc3 }

2026-12-22

See [1.1.0](#110) for what to check before you upgrade.

**New**

- **Local users.** Accounts with a password and an authenticator code, for companies without an
  identity provider. [Guide](kb/create-local-users.md)
- **Internal DNS through a Connector.** The Edge no longer needs to reach your DNS server.
  [Guide](kb/set-up-internal-dns.md)
- **Secrets are encrypted in the database**, and you can replace the installation key.
  [Guide](kb/rotate-the-installation-key.md)
- **Policy test shows the exit:** whether traffic leaves from the Edge, a Connector or a site.
  [Guide](kb/test-a-policy.md)

**Safer**

- Rules with the action `ask` now also apply to private apps.
- Intrusion prevention and dedicated egress addresses also cover the subnets behind gateways and
  sites.
- The kill switch keeps blocking while the client applies new network settings.
- Password guessing and floods of sign-in requests are limited for each address and each tenant.

**Fixed**

- The portal can no longer overwrite a policy with an old or empty one from the DNS page or the
  first setup.

## 1.1.0-rc.2 { #110-rc2 }

2026-12-21

- **Isolated browser.** Risky sites open in a disposable browser on your server; the user sees only
  a video of it. [Guide](kb/isolate-risky-sites.md)
- **Read-only browsing.** People can read a site but not send data to it.
  [Guide](kb/browse-risky-sites-read-only.md)
- **Choose where traffic leaves:** through a [Connector](kb/send-traffic-out-through-a-connector.md)
  or through a [site](kb/send-traffic-out-through-a-site.md).
- **Works where UDP is blocked.** The client then sends the tunnel over TLS on the Edge's session port,
  for example TCP 443, still post-quantum.
  [ADR-0056](adr/0056-wireguard-over-tls-443.md)
- **Newly registered and unknown sites** are categories you can block.
  [Guide](kb/block-newly-registered-domains.md)
- **Insights** in the client apps: usage charts that stay on the device.
- **Local names** such as `nas.lan` work while connected, on Windows and Linux.
  [Guide](kb/reach-printers-and-shares-while-connected.md)
- New tenants start with a safer default policy.

## 1.1.0-rc.1 { #110-rc1 }

2026-12-12

- **Branch offices:** sites with a [standby pair](kb/run-a-branch-ha-pair.md),
  [two Internet lines](kb/use-two-internet-lines-at-a-branch.md) and
  [overlapping subnets](kb/connect-sites-with-the-same-subnet.md).
- **SAML 2.0 sign-in.** [Guide](kb/set-up-saml-sign-in.md)
- **Ask for a recent sign-in** before a sensitive app opens.
  [Guide](kb/require-a-recent-sign-in.md)
- **Intrusion prevention** on the Edge. [Guide](kb/turn-on-intrusion-prevention.md)
- **Rules by country and network.** [Guide](kb/block-countries-and-networks.md)
- **UDP private apps.** [Guide](kb/publish-a-udp-app.md)
- **Dedicated egress addresses** for each tenant. [Guide](kb/use-dedicated-egress-addresses.md)
- **Log export** to a SIEM or webhook. [Guide](kb/export-logs-to-a-siem.md)
- **Edge backbone:** devices and sites on different Edges reach each other.
- **Printers and file shares** on the local network stay reachable while connected.
  [Guide](kb/reach-printers-and-shares-while-connected.md)
- **Update notices**, and updates from the app on Windows. [Guide](kb/manage-client-updates.md)
- Light and dark theme in the portal and the apps.

## 1.0.1 to 1.0.4 { #10x }

2026-12-06 to 2026-12-20

- **1.0.4:** Connectors keep working after their certificate renews; security updates of Go.
- **1.0.3:** Branch Connector image; desktop app with a layout for wide windows, start at login and
  working single sign-on.
- **1.0.2:** the Linux app displays correctly on NVIDIA graphics.
- **1.0.1:** the Linux app and command work without root for members of the `opensase` group.

## 1.0.0 { #100 }

2026-12-06 · First stable release, after five release candidates.

- Post-quantum tunnel with clients for Android, Windows and Linux.
- Firewall, DNS and web filtering, TLS inspection, data loss prevention and malware scanning.
- Private apps through a Connector, device-to-device access, device posture checks.
- Admin portal with roles, OIDC sign-in, SCIM user sync and an audit log.
- Docker images, Helm charts, PostgreSQL with several replicas, backups.
- Added during the candidates: export and erasure of a user's data, retention for each tenant, and
  a tray icon.

## 0.9.0 and earlier { #090 }

- **0.9.0** (2026-11-29): feature freeze for 1.0. Device mesh, posture, single sign-on enrolment,
  PostgreSQL, Helm charts, IPv6 and the kill switches.
- **0.2.0** (2026-11-24): all-in-one trial container, `opensase` command, Windows and Linux
  packages.
- **0.1.0** (2026-11-24): first public pre-release.
