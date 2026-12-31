# Changelog

All notable changes to OpenSASE are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and OpenSASE adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) starting at `1.0.0`.

## [Unreleased]

## [1.4.0-rc.2] - 2026-12-30

Second release candidate for 1.4. For testing only: do not use it in production. The upgrade notes of
[1.4.0-rc.1](#140-rc1---2026-12-25) apply.

**Upgrade every part:** Control Plane, every Edge, Connectors, isolation nodes and clients. The
changes under Security protect only the parts that run this version.

### Fixed

- **Edge:** an Edge started without web inspection no longer reports that it applies AI agent tool
  rules, so the portal and `opensasectl mcp` warn about it.
- **Linux and Windows command line:** `opensase enroll -sso` prints a working sign-in link when the
  control URL has a `#sha256=` pin.

### Security

- **Clients, Connectors, isolation nodes and Edges:** refuse a Control Plane or Edge certificate that
  was issued by a tenant CA. Server certificates made with `opensasectl pki init` are not affected.
- **Control Plane and Edge:** TLS session tickets are off, so every connection proves the private key
  of its certificate again.
- **Control Plane:** it no longer starts with a new `snapshot.key` or `ca-kek.key` when the file is
  missing on an installation that already uses it. Restore the file from the backup.
- **Edge:** a device cannot register a WireGuard key that another device is using, and an address
  update never creates a WireGuard peer without its post-quantum key.
- **Guide:** how to replace an Edge whose key was stolen. A replaced Edge certificate stays valid
  until it expires, so the Edge needs a new ID.
- **Edge:** a flow from one device to another, or to a site, must now also be allowed by the firewall
  policy of the device that opens it. **Upgrade every Edge.** A flow that only a rule for an app or a
  network type allows is now blocked, as for Internet traffic.

## [1.4.0-rc.1] - 2026-12-25

First release candidate for 1.4. For testing only: do not use it in production. It becomes 1.4.0 after
the [manual checks on real devices](docs/testing/manual-checklist.md#additional-checks-for-14).

**Before you upgrade:** upgrade the Control Plane first, then every Edge, then the clients. A new Edge
cannot report its sessions to an older Control Plane, and an older Edge ignores the new rules for AI
agent tools.

- **Linux devices start to update by themselves** if the tenant already has a maintenance window.
- **Android phones move their key to the security hardware** at the next certificate renewal, within
  about 12 hours. After that, an older app version needs a new enrolment.
- **Clients up to 1.3.0 do not know update requests.** They need one more update in the usual way.
- **A Control Plane on this version offers this candidate to its devices.** To avoid that, set a
  recommended client version first (`opensasectl client-updates set -tenant ID -version 1.3.0`).

### Added

- **Control Plane:** a device, Connector or isolation node that was off for more than a day can get a
  new certificate for the same identity, without a new enrolment (ADR-0074). It works for 30 days
  after the expiry (`PUT /v1/admin/tenants/{t}/device-return`, 0 to 90 days); after that the user
  signs in, or an administrator readmits it. Needs clients of the same release; **upgrade the
  Control Plane first**.
- **Web inspection:** control which tools AI agents call on remote MCP servers (`web.mcp`, ADR-0069),
  in the portal under **Web security**. A server starts in log mode, where records show what the rules
  would block; you turn on blocking per server. **Upgrade every Edge first:** an older Edge ignores
  these rules, and the portal names it. `opensasectl mcp -tenant ID` lists the servers and tools seen
  in recent flows. Tool arguments, results and resource addresses are never recorded.
- **Control Plane:** a tenant admin can ask chosen devices to update, with `opensasectl
  client-updates request`, and see the client version and the update state of every device.
- **Admin portal:** **Devices** shows the client version and the update state of every device. Select
  devices and click **Update selected** to ask them to update. The policy page warns when a minimum
  client version is set but restricted devices could not reach the download.
- **Windows client:** when an administrator asks for an update, the app shows the request and its
  deadline, with **Update now** and **Later**. At the deadline the service installs the update by
  itself and reports the result to the Control Plane.
- **Control Plane:** receive security events, such as a revoked session, from an identity provider
  that supports the OpenID Shared Signals Framework (`opensasectl signals`, ADR-0066). Events are
  only recorded, unless you choose with `-sign-in-on` that a revoked session or credential requires
  a new sign-in on the user's devices. The reactions pause if they would reach too many users.
- **Edge:** a policy change now also cuts open connections that the firewall rules no longer allow,
  or whose private app is gone. Before, only the client did this.
- **Linux client:** devices installed from the `.deb`, `.rpm`, Arch or Alpine package install updates
  too, with **Update now** in the app, on request or in the maintenance window. A separate system
  service checks the release signature and calls the package manager. **After this upgrade, a tenant
  that already has a maintenance window also updates its Linux devices in it.**
- **Android app:** the device key is created in the security hardware of the phone and stays there
  across renewals. Enrolled phones move to it at the next certificate renewal; a phone without usable
  hardware keeps its key in a file. **After that, going back to an older app version needs a new
  enrolment.**
- **Control Plane:** can check that an Android device's key is in the phone's security hardware, at
  enrolment and at every renewal (`-android-apps`, off by default). A device with a verified key
  cannot go back to a key that can be copied. The portal and `opensasectl devices` show the result.
  See [Hardware device keys](docs/operations/device-keys.md).
- **Android app:** **Update now** downloads the new version, checks the release signature and installs
  it. The first time, Android asks for the permission to install apps; you can also download the file
  instead. An update that an administrator asks for shows a notification and never starts by itself.
  The VPN reconnects after the update if it was on.

### Fixed

- **Debian and Ubuntu:** upgrading the package now restarts the `opensased` service. Before, the old
  version kept running until the next restart of the service or the computer. Installing with
  `dpkg -i` also works on systems without the `adduser` package.
- **Alpine:** upgrading the package now restarts a running `opensased`.
- **App:** the counters on the home screen no longer run past the edge of narrow screens.
- **Debian and Ubuntu:** a release candidate package now sorts before the final release, so the final
  release installs over it.

### Security

- **Linux client:** the kill switch stays on while an update restarts the service, until the new
  version is connected and for 2 minutes at most.

## [1.3.0] - 2026-12-24

Upgrade the Control Plane first, then the Edges and the clients. On Windows and Linux, the app and
its service come in one package and are updated together.

Known limits: reconnection after sleep and the TCP 443 fallback are not tested yet on a physical
Windows PC. The fix for isolated sites opened over IPv6 has automated tests only.

### Added

- **Android:** scan the enrolment QR code from inside the app. The app asks for the camera only when
  you open the scanner, and the code is read on the device.
- **Desktop app:** it now shows the company's rules, apps and DNS settings. They were empty before.
  Update the service together with the app.
- **Android:** the app tells you when Private DNS is set to a server name, the reason why websites do
  not open while connected, and opens the network settings.
- **Portal:** **Sign out everywhere** ends all portal sessions of a local user.
- **Portal:** **Test** on the SAML tab reads the provider's metadata and shows its certificates,
  without saving.
- **SAML:** the Control Plane reads the metadata URL of the identity provider again every 6 hours, so
  sign-in keeps working when the provider changes its signing certificate. Metadata that is not
  valid, or that names another entity ID, is not accepted: the current one stays and a warning is
  logged.

### Fixed

- **Edge:** on a slow line to the Control Plane, the web categories and the country data were cut off
  after 15 seconds and their rules did not match. The Edge now waits up to 10 minutes.
- **Edge:** the internal DNS name of a device connected to another Edge now resolves.
- **Control Plane:** the last connections of a device that disconnects are now in the traffic log.
  Records that the Edge sent more than two minutes after the device left were dropped.
- **Edge:** with TLS inspection on and no web rule, plain HTTP now gets the same checks as HTTPS:
  blocked category pages, SafeSearch and the host name of every request.
- **Edge:** a site opened over IPv6 in the remote browser no longer stays black.
- **Control Plane:** with several replicas, a new OIDC client secret and changes to isolation nodes
  take effect on all of them at once.
- **Local users:** a password of up to 128 characters always works at sign-in. One with many emoji or
  other 4-byte characters was accepted at setup and then refused.
- **CLI:** `opensasectl app set` no longer overwrites a policy that somebody else saved at the same
  moment. It stops and asks you to run it again.
- **Single sign-on:** when two admins change the OIDC or SAML settings at the same time, the portal
  no longer lets the second one overwrite the first without notice. The API has an `ETag` for these
  settings and accepts `If-Match` and `If-None-Match`.

## [1.2.0] - 2026-12-23

A small feature release: clients that follow a change of network, search in the portal, more options
in the Helm charts, and many fixes. Upgrade the Connectors first,
then the Control Plane, the Edges and the clients, all to this release. From 1.0, read the actions
listed under 1.1.0 first.

### Added

- Helm: `inspect` and `extraEnv` on the Edge chart turn on TLS inspection and what builds on it.
  `geo`, `exportAllowPrivate` and `extraArgs` on the Control Plane chart turn on country and ASN
  rules and log export to private addresses. Before, neither was possible with the charts.
- Portal: search and pages of 50 rows on Devices, Users, Local accounts and Audit. The Devices page
  asks for the posture of the visible devices only, not of every device at once.
- Portal: a question before a local account is disabled and before Reload discards unsaved changes in
  Policy and DNS.

### Changed

- Clients reconnect sooner after an Edge restart: for the first three minutes they try again at
  most 12 seconds after a failed attempt. Before, the wait could grow to two minutes.

### Fixed

- Windows and Linux clients follow a change of network, for example from Wi-Fi to cable or to another
  Wi-Fi. Before, the routes to the Edge stayed on the old gateway and the tunnel did not come back
  until the user disconnected. The kill switch blocks during the move.
- Linux client: the packets to the Edge carry the mark that the kill switch and the routes expect.
- Windows client: a DNS resolver on the PC itself, such as a developer tool's, works while connected.
- Log export: destinations are served in parallel, so a slow or unreachable one no longer delays
  the exports of other tenants.
- A revoked or erased gateway frees its routed subnets, and a user who is deprovisioned by SCIM or
  erased also leaves the branch site. Before, a replacement was refused with a conflict.
- Enrolment no longer blocks the Control Plane for 15 seconds, with SQLite, when a tenant has no CA
  yet (for example after a tenant creation that was interrupted).
- The audit check reads one snapshot of the database, so retention that runs at the same time no
  longer looks like tampering.
- The Experience page no longer loads up to 30 days of samples into memory. Percentiles are exact
  up to 4,096 samples per device and Edge, and an even sample of the series above that.
- Exporting a user's data no longer builds the whole export in memory. An export that fails halfway
  is reported as an error, `opensasectl` never leaves a partial file, and exports above 32 MB work.
- Large DLP dataset uploads and export tests get the longer time limit they were meant to have.
- Admin tokens, such as those of portal sessions, are deleted seven days after they expire.
- The TCP 443 tunnel recovers within about 45 seconds after sleep, or when a router silently dropped
  the connection. Before, it could stay dead for three minutes.
- Helm: installing from a checkout without `image.tag` used the 0.3.0 images, which do not start with
  these charts.
- Guides: correct Kubernetes deployment names, `opensasectl` path in the Control Plane container,
  Windows command line name and `geoDataAgeSeconds` field.
- Portal: typing in the device filter of Experience no longer reloads the page and loses the text.
- Portal: a failed deletion of the OIDC configuration is shown as an error, not as a success.
- Portal: an expired session leads to the sign-in page from every screen.
- Portal: DNS shows several records with the same name correctly, and the posture versions in Policy
  follow Reload and the JSON tab.
- Android app: "Reconnect after restart" shows the saved choice. It always showed on, even when it was
  off.
- Windows and Linux app: Rules, Apps and DNS no longer offer personal rules, which could not be saved
  there, and say so.
- Portal: the help for a new Connector names the right option, `-key-file`.

### Security

- Two devices that registered the same mesh key at the same moment could both keep it. The check
  and the write are now one transaction.

## [1.1.0] - 2026-12-23

The first feature release after 1.0. It adds branch offices, SAML and local users, intrusion prevention, an
isolated browser and read-only browsing, control of where traffic leaves, a tunnel that works where
UDP is blocked, UDP private apps, and log export. The three release candidates below list every
change; this section has only what changed after 1.1.0-rc.3.

Upgrade the Connectors first, then the Control Plane, the Edges and the clients, all to this release.
On Windows, uninstall a 1.1.0 release candidate before you install this version.

### Action needed when you upgrade from 1.0

- **Forwarded DNS zones with a private server:** choose the Connector group that reaches the server,
  or the zone does not resolve (ADR-0063, details in 1.1.0-rc.3).
- **OIDC with an identity provider on a private address:** start the Control Plane with
  `-oidc-allow-private`, or sign-in stops working (ADR-0031, details in 1.1.0-rc.3).
- **Backups made before the upgrade** still hold the OIDC, SAML and log export secrets in plain text.
  Protect them or delete them.

### Added

- Alpine Linux: the package is signed with the project key
  (`deploy/desktop/alpine/opensase-release.rsa.pub`), so `apk` checks who built it.

### Known gap

- The TCP 443 fallback (ADR-0056) is tested on Linux and Android, but not yet on a real Windows PC.

### Security

- Upgrade with SQLite: when the Control Plane encrypts the stored secrets at the first start, it now
  also clears the old plain-text values from the database pages and from the write-ahead log.
  Before, they stayed in `controlplane.db-wal` until it was overwritten (ADR-0062).

### Fixed

- OIDC sign-in works with providers that have no `groups` scope, such as Keycloak with its default
  settings: the Control Plane asks for that scope only if the provider lists it, or lists no scopes
  at all. When the provider refuses a sign-in, the error page now shows its error code.

## [1.1.0-rc.3] - 2026-12-22

Third release candidate for 1.1: local users, encrypted secrets, company DNS zones through a Connector, and the fixes of a full review of the project. Two changes need action before the upgrade: see **Changed**. Upgrade the Connectors first, then the Control Plane, the Edges and the clients, all to this release. 1.1.0 is published once this candidate passes the [manual checklist](docs/testing/manual-checklist.md).

### Added

- Policy test exit preview: **Policy test** (`POST /v1/admin/tenants/{t}/policy-test`) now also
  shows where an allowed flow would leave the network (**Exit**: Edge, a Connector group, or a
  site) and the forwarding rule that chose it (`exit` in the API response, with `ruleId`, `via`,
  `fallback`, and `available` from Edge reports up to 2 minutes old; absent when the flow is
  blocked or goes to a private app). The destination IP is optional when a domain is given, so
  rules by address, country, or ASN are not considered because the Control Plane does not resolve
  the name. The **Forwarding** tab has a **Test a destination** button that opens **Policy test**.
- Local users: tenant accounts with password and authenticator code (TOTP) for the portal and,
  if allowed, for enrolling devices; portal access can be limited by network and country
  (ADR-0061). Admins create them under **Users > Local accounts** or with
  `opensasectl local-user`; the user finishes setup from a one-time link valid 72 hours.
- Sealed secrets and key rotation: OIDC and SAML secrets and log export credentials are now
  stored encrypted with the installation key, existing ones are encrypted at the first start;
  `opensasectl store rotate-kek` replaces the key (ADR-0062).

### Changed

- **Action needed for forwarded DNS zones with a private server.** The Edge no longer asks private
  DNS servers itself: choose the Connector group that reaches them (**DNS > Forwarders > Through**,
  `connectorGroup`). Until then the zone does not resolve. Update Connectors first. Before, the
  admin of one tenant could make a shared Edge query its operator's network (ADR-0063).
- **Action needed for OIDC with an internal identity provider.** The Control Plane connects only to
  identity providers on public addresses. If yours is on a private address, start the Control Plane
  with `-oidc-allow-private` or `OPENSASE_OIDC_ALLOW_PRIVATE=1` (Helm: `oidcAllowPrivate: true`),
  or OIDC sign-in stops working. Before, the admin of one tenant could make a shared Control Plane
  connect to its operator's network (ADR-0031).

### Security

- Rules with the action `ask` now also apply to private apps on the Edge. Before, the Edge let the
  flow through without asking. A TCP connection waits up to 3 seconds for the decision, UDP
  datagrams are dropped until it is there, and without a decision the flow is blocked. A default
  action `ask` still does not apply to private apps.
- Admin API: 20 refused credentials a minute from one address block admin requests from it for
  the rest of the minute (`-admin-auth-rate`); warning at start when the super-admin token is
  shorter than 32 characters (ADR-0062).
- Started OIDC, SAML and local browser sign-ins are capped per tenant (2,000, the oldest is
  dropped) instead of for the whole installation, and one address can start 60 a minute.
  Before, anonymous requests could block single sign-on for every tenant for 10 minutes.
- Local users: parallel sign-in attempts can no longer pass the lockout after 5 failures, and
  only a few password hashes are computed at once (ADR-0061).
- The limit on failed sign-ins and enrolments also holds for parallel requests, and counts an
  IPv6 source as its /64.
- Intrusion prevention and dedicated egress addresses now also cover the subnets routed behind
  gateway and site devices; before, only the devices' own tunnel addresses. Rule updates on the
  Edge no longer leave a moment without rules.
- Browser isolation: a name that is an alias (CNAME) of a blocked name is blocked in a session
  too, and an isolated category over plain HTTP opens the isolated browser also when no other web
  rule is set.
- Desktop and headless clients: the kill switch keeps blocking while new network settings are
  applied. If they fail, the previous ones are put back; if that fails too, the desktop client
  stays blocked until the user connects again or disconnects (ADR-0054).
- An error about overlapping subnets no longer shows the device, site or subnet of another tenant.

### Fixed

- Edge: a UDP flow whose exit socket had closed kept one CPU core busy until it expired.
- Admin portal: saving the DNS page after **Reload** no longer writes back the older version of
  the other policy settings, and first setup no longer replaces a policy that failed to load. The
  portal refuses to save a policy that it did not read from the server.
- Container images: `latest` is the highest stable version. Before, a release candidate also
  took it.

## [1.1.0-rc.2] - 2026-12-21

Second release candidate for 1.1, with everything merged since rc.1 and the fixes of 1.0.4. 1.1.0 is published once this candidate passes the [manual checklist](docs/testing/manual-checklist.md). Upgrade the Control Plane, the Edges, the Connectors and the clients to the same release: browser isolation and the exit through a site need clients and Branch Connectors 1.1.0-rc.2 or later, and older ones get the block or the rule's fallback instead.

### Added

- Forwarding through a site (ADR-0060): forwarding rules can now target a branch site
  (`"via": {"kind": "site", "site": "<site ID>"}`) with every match condition (domains, CIDRs,
  countries, ASNs, source CIDRs, protocols and ports). Turn the site's internet exit on with
  `opensasectl site set -tenant T -id <ID> -egress` (or **Internet exit for forwarding rules**
  in the portal; API field `egress`). Traffic leaves from the site's active Branch Connector
  (version 1.1.0-rc.2 or later) for TCP and UDP, including inspected web traffic, and only to public
  addresses; the connector checks the signed policy itself, so turning the setting off stops
  running traffic. Flow records show `site:<site ID>` and the forwarding rule ID; older or
  offline connectors and ping apply the rule's fallback (`block` or `edge`). Intrusion
  prevention does not see traffic that leaves through a site or a connector.
- Usage charts in the client apps (Android, Windows and Linux): the new **Insights** screen shows
  data received and sent, allowed and blocked connections over the last 24 hours or 7 days, top
  sites and apps, most blocked sites and why connections were blocked. The data stays on the
  device: only hourly totals and numeric fingerprints of recent connections are stored, never
  sites, addresses or apps. The per-app statistics moved to its **Apps** tab.
- Forwarding control (ADR-0060): forwarding rules send allowed traffic for chosen names out
  through an App Connector, so the destination sees the address of the Connector's network. Rules
  match names, ports, protocols, users, groups and posture; when no Connector of the group is
  connected, the flow is blocked (default) or leaves from the Edge. Firewall, web and DLP rules
  still decide first. The portal has a **Forwarding** tab and an **Exit** column in the flows.
  Connectors must be updated to take part.
- Local names while connected (ADR-0058): on Windows and Linux, names under the tenant's local
  suffixes (`localDomains`, by default `lan`, `home`, `home.arpa` and `localdomain`) resolve
  through the resolver of the device's own network, so `nas.lan` works while the tunnel is up.
  Only the operating system resolver (the DNS Client service on Windows, systemd-resolved on
  Linux) may reach that resolver, and only when it sits in a local network kept outside the
  tunnel. `localMdns` permits `.local` names. Every other name stays in the tunnel. Android is
  not supported. The portal's **Local networks** card has a **Local names** list and an mDNS
  switch.
- Browser isolation (ADR-0059): `isolate` is a new outcome for web URL rules and web
  categories. A visit to an isolated site opens a viewer page from the Edge that shows the site
  as a live VP8 video from a disposable Chromium on an isolation node; clicks, scrolling,
  typing and pasted text go back to it, and nothing from the site runs on the device.
  Downloads, uploads, printing, copying out and audio are off. The remote browser's traffic
  goes through the tenant's web policy (`where: "isolation"` in flows); private addresses,
  tenant names and private apps are refused. Isolation nodes (`isolation-node`, new in the
  Linux release archive) are run by the operator, enrolled by the super-admin on the new
  **Isolation nodes** page, connect out to their Edges and start one container per session
  (no network, read-only root, Chromium sandbox on, gVisor recommended). Build the session
  image with `make isolation-image` and rebuild it every two weeks; the portal warns after
  21 days. Clients before 1.1.0-rc.2 get a block instead. See
  [Isolation nodes](docs/operations/isolation-nodes.md).
- TCP 443 fallback (ADR-0056): when UDP to the Edge is blocked, the client carries WireGuard
  over post-quantum TLS on the Edge session port (ALPN `opensase-wg/1`) and returns to UDP
  when it works again. "Always use TCP 443" in the app settings, `-transport` in the Linux
  client, `GET/POST /v1/transport` in the desktop daemon, `"transport"` in `Status()`.
  Publish the Edge session port and the Control Plane on 443 to use it.
- Read-only browsing (ADR-0057): `readonly` is a new outcome for web URL rules and, through
  `web.categoryRules`, for web categories. On the inspected path a read-only site gets only
  GET, HEAD and OPTIONS without a body, no WebSocket and no file downloads. A read-only site
  the Edge cannot inspect is blocked unless `web.failOpenUninspected` is set. It is not
  browser isolation: pages still run on the device.
- Newly registered and unknown web categories: `newly-registered` (domains registered in the
  last 30 days, Control Plane flag `-nrd-url`, default WhoisDS) and `unknown` (domains in no
  category, popular-site list `-popular-url` default CrUX top 1 million, or built-in
  infrastructure list), usable for block or read-only. Only the leader downloads the lists and
  stores them as hashes in the database; OpenSASE ships no list data, so check the source terms
  (WhoisDS forbids redistribution; the CrUX derived list has no stated licence) or point the
  flags at a licensed source. Categories are now enforced on the destination of every
  connection, including the QUIC Initial server name (HTTP/3) without TLS inspection, resolved
  names on other ports, IP list entries, and unnamed public web connections (`cat:unknown`,
  unless an admin allow rule with those destination addresses allowed them).
- Default policy for new tenants: new tenants start with default-block firewall rules opening
  DNS (UDP/TCP 53), web (TCP 80, 443 and UDP 443), email (TCP 465, 587, 993), calls (UDP
  3478-3481, 19302) and NTP (UDP 123), DNS redirected to the Edge resolver, ECH removed,
  users' own rules off, and `newly-registered` and `unknown` blocked; existing tenants are
  unchanged.
- Dev stack: `ISOLATION=1 ./bootstrap.sh` starts an isolation node, and `e2e.sh` section 17
  opens an isolated page with a headless WebRTC viewer over the tunnel and checks the video, the
  flow records, a blocked site inside the remote browser and the cleanup. A `testdns` service
  answers `.test` names with the e2e origin.

### Changed

- Dependencies: Go 1.27.5 (go.mod), Gradle wrapper 9.9.4, org.json 20261213,
  docker/setup-qemu-action v4, Flutter mobile packages (path_provider 2.1.7, jni 1.3.0).
- Browser isolation: the Edge sends the tenant's inspection root with each session, so
  operators no longer copy roots to isolation nodes. `-inspection-roots` stays as a fallback
  for older Edges (#143).

### Fixed

- Direct links between devices work again when a device has a public address on one of its own
  network interfaces, for example a global IPv6 address on Wi-Fi or a cloud host: the client
  reported it as a LAN address, and the Control Plane refused the whole report (ADR-0034).
- Android: changing your own rules (for example which apps bypass the tunnel) no longer drops
  rules you set on another device. The app now reads your current rules from the Control Plane
  before it saves, and falls back to the local copy only when the Control Plane is unreachable.
- Android: the app now reports network changes (Wi-Fi, cellular) to the core and sets the right
  underlying network on the VPN. It followed its own VPN as default network and missed every
  change, so per-network rules kept the network seen at connect time (#128).
- Browser isolation: the Edge refused the viewer's video on its tunnel address, so an isolated
  page never showed. The Edge now accepts UDP to an open session's relay port, only from that
  session's device, and the Edge container entrypoint accepts the relay ports
  (`EDGE_ISOLATION_PORTS`, default `40000-40999`) in its tunnel `INPUT` rules.
- Browser isolation: flow records of the remote browser's own requests are stored with
  `where: "isolation"`; the Control Plane recorded them as `edge`.
- Clients now report their release version (`pkg/version`, stamped by the release build) in the
  device posture, and the headless Linux client `opensase-client` reports posture at all.
  Before, a client built without VCS information reported `dev` and `opensase-client` reported
  nothing, so `isolate` rules reached those devices as `block`.
- Dev stack: `e2e.sh` ran bash-only syntax under `/bin/sh` (`$RANDOM`, `$'\n'`), which stopped
  the nightly suite at the risk categories section.
- Connector and isolation node: after the first certificate renewal every config poll was refused
  with 403, because the config long-poll kept the old HTTP/2 connection busy and later requests
  reused it with the previous certificate, which the Control Plane accepts only for renewal. A
  renewal now moves to a new connection pool and closes the old one once the poll has ended.
- Dev stack: on Docker 28 and later with `br_netfilter` loaded, the `vpc` network (marked
  `internal`) dropped the workload's traffic to its gateway. The network is no longer
  `internal`; host masquerading is off instead, so the gateway stays the only way out.
- E2E workflow: the isolation node is stopped before the security suite, which forbids
  Docker socket mounts in the core stack.
- Isolation node with gVisor: sessions stopped as soon as they started, because gVisor refuses
  host Unix sockets by default. The operations guide now installs `runsc` with
  `--host-uds=open` (and from the release archive, as gVisor no longer publishes a bare
  `runsc`), and the node logs a hint when a session container exits before reaching it.

## [1.0.4] - 2026-12-20

### Fixed

- Connector: after its first certificate renewal (12 hours after enrolment) the Control Plane
  refused every configuration poll with 403, because the long-poll kept the old HTTP/2
  connection, and its previous certificate, in use. The Connector kept serving with its last
  configuration but missed every change until restarted. A renewal now moves the Connector
  to a new connection pool and closes the old one once the poll has ended.

### Security

- Go 1.27.5 and golang.org/x/net 0.64.0: fixes GO-2026-7052, GO-2026-7051, GO-2026-7049,
  GO-2026-7038, GO-2026-7037 and GO-2026-6859 in `net/http`, HTTP/2 and `encoding/json`.

### Changed

- Release workflow: Wintun is extracted with PowerShell, because the Windows runner image
  no longer has `unzip`.

## [1.1.0-rc.1] - 2026-12-12

First release candidate for 1.1. 1.1.0 is published once this candidate passes the [manual checklist](docs/testing/manual-checklist.md). Upgrade the Control Plane, the Edges and the clients to the same release: clients older than 1.1 ignore the local network settings and keep blocking the LAN while connected.

### Added

- Local networks outside the tunnel (ADR-0054): connected devices reach their own network by default; `excludedNetworks` and `enforceFullTunnel` in the tenant policy, editable in the portal.
- Theme toggle in the client app (Settings > Theme) and in the admin portal (top bar): System,
  Light or Dark. The dark theme of both apps now uses the Dracula palette. The documentation
  shows each screenshot in both themes.
- Log export to external SIEMs and webhooks: up to 4 per-tenant destinations (`syslog` over TLS with RFC 5424 / RFC 5425 octet-counting framing, or signed NDJSON `webhook` over HTTPS) streaming flow records and admin audit entries from the leader replica, with `/v1/admin/tenants/{t}/exports` endpoints, `opensasectl export list|add|rm|test`, `-export-allow-private`, and Prometheus metrics `opensase_cp_export_events_total` and `opensase_cp_export_lag` (ADR-0042).
- Client update notice: build-time release version stamping (`pkg/version`), per-tenant `/v1/admin/tenants/{t}/client-updates` settings (migration `0024`), `opensasectl client-updates get|set`, Control Plane `-client-release-url` mirror flag, `DeviceEdges.Update` delivery on `GET /v1/edges`, and persistence/exposure under `"update"` in the Client core `Status()` JSON (ADR-0043).
- Windows: the OpenSASE service can install a newer release itself (ADR-0043, #102): "Update
  now" in the app, or automatically in a maintenance window set by the administrator. It
  installs only after verifying the Sigstore signature of `SHA256SUMS` (bound to the release
  workflow and tag) and the MSI checksum.
- Firewall rules by destination country and ASN (`pkg/geoip` DB-IP Lite CSV/gzip loader and subset codec, Control Plane `-geo-country-url` / `-geo-asn-url` weekly loader, `GET /v1/edge/geo` ETag subset endpoint, `FlowRecord.Country` tagging, `opensase_cp_geo_data_age_seconds` / `AdminStatus.GeoDataAgeSec`, Edge wanted-set subset sync and local evaluation with `ask` fallback, and Admin Portal rule editor Countries/ASNs fields) (ADR-0044, #103).
- Dedicated egress addresses (ADR-0045, #104): the operator gives a tenant its own source
  address on each Edge (`opensasectl egress set`), so SaaS allowlists can trust that tenant's
  traffic; forwarded traffic, inspected web traffic and Internet DNS use it. Tenants see their
  addresses in the portal (Settings, Egress addresses).
- SAML 2.0 sign-in for tenant admins and device enrollment (ADR-0047, #106): per-tenant SAML SP
  configuration (`tenant_saml` and `saml_requests` tables, RSA-3072 SP key pair, `/v1/admin/tenants/{t}/saml`,
  SP metadata/login/ACS/enroll endpoints, SHA-1 refusal, 2-minute clock skew, OIDC/SAML mutual
  exclusion, automatic redirect from OIDC login/enroll start), `opensasectl saml get|set|delete`,
  and a SAML tab on the Admin Portal Single sign-on screen.
- UDP private applications through the Connector (ADR-0049, #108): Edge Linux TPROXY UDP broker (`-ztna-udp-listen`, default `0.0.0.0:15002`), length-prefixed datagram framing (`internal/udpframe`), Connector `POST /v1/dial-udp` relay, Admin Portal UDP ports column and editor field (`udpPorts`), Prometheus counters (`opensase_edge_ztna_udp_flows_total`, `opensase_edge_ztna_udp_dropped_total`), and dev e2e coverage.
- Step-up authentication for sensitive apps (ADR-0048, #107): Control Plane sign-in timestamp storage (migration `0027`: `devices.auth_at`, `provisioning_keys.auth_at`, `reauth_requests`), OIDC `auth_time` and SAML `AuthnInstant` propagation into `Snapshot.AuthAt`, `POST /v1/device/reauth` (rate-limited 6/h) with `/v1/device/reauth/start`, OIDC `/v1/device/reauth/callback` (`prompt=login&max_age=0`) and SAML `ForceAuthn` re-authentication pushing a new device snapshot and `device.reauth` audit entry, Client core `StartReauth` and desktop daemon `POST /v1/reauth`, mobile/desktop app step-up prompt banner with Android `opensase://reauth` deep link and desktop loopback flow, and Admin Portal allow-rule "Require sign-in within" editor and rule list chip.
- Branch sites and active/standby VRRP high availability (ADR-0041, #109): first-class site object in the Control Plane (migration `0028`, `/v1/admin/tenants/{t}/sites`, `EnrollRequest.Site`, `POST /v1/site/active` with monotonic epoch and 5 s anti-flap, automatic route distribution to the active connector of routed sites), `opensase-client -site` / `-site-claim` and `site-active` subcommand, `keepalived` integration in the `opensase-branch` image (`OPENSASE_SITE`, `OPENSASE_VRRP_*`, `branch-vrrp.sh`, `deploy/branch/compose.ha.yaml`), `opensasectl site list|add|get|set|rm`, and the Admin Portal **Sites** screen with connector online/active/standby status.
- Per-host firewall rules for routed branches and Workload Gateways (ADR-0041, #109): `policy.Match.SrcCIDRs` (`match.srcCidrs`) evaluated at the Edge only against `Flow.SrcIP`, and an optional "Source subnets" field with tenant site subnet suggestion chips in the Admin Portal firewall rule editor.
- Edge intrusion prevention with Suricata sidecars (ADR-0046, #105): per-tenant `ips.mode` (`off`, `detect`, `prevent`) validated and compiled into snapshots, Edge `OPENSASE-IPS` mangle steering (`NFQUEUE` with fail-open `--queue-bypass` or `-ips-fail-closed`, and `NFLOG`), Unix stream EVE JSON reader with 60 s alert deduplication and Prometheus metrics (`opensase_edge_ips_up`, `opensase_edge_ips_alerts_total`), Control Plane flow alert sanitization, storage (`flows.alert`, migration `0029`) and log export, optional `suricata-ips`/`suricata-ids` sidecars (`deploy/dev/docker-compose.yml` profile `ips`, Helm `ips.enabled`, `deploy/suricata/`), and Admin Portal policy card plus flows IPS alert badges and filter chip.
- Edge IPS fixes from a live Suricata test (ADR-0046 amendment): detect mode uses a second fail-open NFQUEUE (`-ips-detect-queue`, default `1`) instead of NFLOG, which `jasonish/suricata` lacks; the EVE socket moves to `/run/opensase-ips/eve.sock` because the image hides `/run/suricata` behind its own volume; the Suricata overlay defines every rule variable (about 6,800 ET Open rules failed to load before); the dev Edge gets `CAP_CHOWN` so it can own the socket directory.
- Edge IPS status on the Admin Portal **Status** page: Edges report Suricata state (`up`/`down`) in `POST /v1/edge/sessions`, the Control Plane persists it (`edge_reports.ips`, migration `0030`) and returns it in `GET /v1/admin/status`, and the portal Edges table displays an **IPS** column (ADR-0046).
- Site address mapping for overlapping routed branch LAN subnets (ADR-0051): Branch Connector `-gateway-map` / `OPENSASE_MAP` with 1:1 IPv4/IPv6 `NETMAP` rules (`OSASE_GW_MAP`, `OSASE_GW_SMAP`) and `site-active` mapping verification, Admin Portal `SiteMapping` model and per-subnet "Mapped to" fields with `LAN → mapped` display, and documentation.
- Branch Connector multi-WAN failover with up to 2 IPv4 uplinks (ADR-0052): `-wan` / `OPENSASE_WAN` flag and container variable, per-uplink routing tables (`51830`+) and fwmark probe rules (`0x51830`+ at priority `5190`), `SO_MARK`/`SO_BINDTODEVICE` Edge probes with hysteresis (2 s interval, 3 failures down, 5 successes up), bypass and mesh-table route switching with immediate WireGuard keepalives (`Engine.SendKeepalives` / `Engine.ProbeTarget`), `GET /uplinks` JSON status on the health server, and KB/component documentation.
- Reach hosts in a routed site with mesh rules (ADR-0053): `MeshSelector.Sites` (`from.sites` / `to.sites`, routed sites only; `all` never selects sites), `MeshGrant.Site` compiled into connector snapshots and evaluated by `Compiled.SiteAllows`, Edge site mesh forwarding for routed destinations, routed-mode connector `OSASE_GW_FWD` accept rules for site subnets, and dev e2e coverage.
- Edge backbone (ADR-0050): Edges link to each other over WireGuard with a post-quantum PSK (`-backbone-listen`, `backboneEndpoint` in the Edge list), so device-to-device and device-to-site traffic works when the two ends use different Edges. The receiving Edge checks every new flow again. Devices are located on the Edge with their most recent WireGuard handshake; an Edge stops reporting a peer after 150 s without a handshake.

### Changed

- The kill switch no longer blocks private and link-local networks unless the tenant enforces a full tunnel.
- IPS `detect` is the default when a tenant sets no mode; set `off` to disable (ADR-0046).

### Security

- `golang.org/x/net` 0.64.0 (GO-2026-7051: excessive CPU in IDNA processing, reachable from the client's HTTP transport) and `golang.org/x/crypto` 0.60.0.

### Fixed

- Branch Connector documentation claimed hosts in routed sites were reachable from users and other sites; it now documents that routed sites require a mesh rule selecting the site and that NAT sites stay unreachable (ADR-0053).

## [1.0.3] - 2026-12-06

### Added

- Branch Connector: container image `opensase-branch` (amd64 and arm64) that runs the Linux
  client's gateway mode for branch office subnets, configured with `OPENSASE_*` environment
  variables (ADR-0040). The `opensase-client -gateway` binary stays a supported way to run it.
  Guide: `docs/components/branch-connector.md`, example in `deploy/branch/`.
- Desktop app: layout for wide windows, with side navigation from 840 px and a readable content
  width, plus keyboard shortcuts (Ctrl+1..N for the sections, Ctrl+, for Settings).
- Desktop app: "Start at login" in Settings starts the app hidden in the system tray (Linux XDG
  autostart, Windows per-user Run key).

### Fixed

- Desktop app: "Sign in with your organisation (SSO)" enrolment did nothing. It now opens the
  browser and receives the key on a loopback address, like `opensase enroll -sso`.
- Desktop app: the "Today" counters no longer drop to zero between statistics updates.
- Desktop and Android app: About shows the release version instead of 0.1.0.

## [1.0.2] - 2026-12-06

### Fixed

- Linux desktop app: on GPU drivers without `glBlitFramebuffer` (the NVIDIA proprietary driver
  among them) only the bottom-left quarter of the window was drawn (#32). The app is now built
  with Flutter 3.50.2, which fixes the upstream defect (flutter/flutter#195885). The `opensase-app`
  launcher still prefers Mesa EGL; set `OPENSASE_GL=native` to use the default driver.

## [1.0.1] - 2026-12-06

### Fixed

- Linux: the desktop app and the `opensase` CLI now work for members of the `opensase` group. The
  `opensased` unit dropped `CAP_CHOWN`, so the API socket stayed `root:root` and only root could
  use it. The daemon now logs a warning when it cannot hand the socket to the group.
- Linux: the "service not running" banner also explains how to join the `opensase` group.
- Desktop: the default device name at enrolment is the host name instead of "Android".

## [1.0.0] - 2026-12-06

First stable release. It ships the `1.0.0-rc.5` code, which passed the manual checklist on
Debian, Fedora, Arch, Windows and Android and met the ADR-0037 performance targets.

### Added

- `loadgen -rate` (fixed request rate per device, skipped slots reported) and `-first` (device
  index offset), used to measure the ADR-0037 latency target at half load.

### Upgrade notes

- Windows: the MSI of a `1.0.0-rc.N` build has the same Windows Installer version (`1.0.0`).
  Uninstall the release candidate before you install `1.0.0`.

## [1.0.0-rc.5] - 2026-12-04

### Added

- Per-tenant retention of flow records and experience samples (`GET`/`PUT /v1/admin/tenants/{t}/retention`, portal Settings, `opensasectl retention`) (ADR-0039).
- Performance targets and a CI benchmark gate: pull requests fail when a policy, packet, firewall or DNS filter benchmark is more than 20% slower than the base branch (ADR-0037).
- `test/tools/loadgen`, a load generator that enrols simulated devices and measures latency and throughput through the Edge, and a [sizing](docs/operations/sizing.md) page.
- Release and support policy: only the latest release is supported (ADR-0038, `SECURITY.md`).

### Changed

- New project page: README and documentation home with banner, screenshots and a quick start; the Download page lists every package of the current release.

### Upgrade notes

- Migration `0022` adds two retention columns to `tenants`; existing tenants keep the global `-flow-retention` default (value `0`).

## [1.0.0-rc.4] - 2026-12-04

### Fixed

- Release binaries no longer report a `+dirty` version: build output and downloads in the release workflow are ignored by Git, and the workflow fails if the tree is modified before building.
- `SHA256SUMS` lists the Fedora `.rpm` under the file name GitHub serves (`~` in the version becomes `.`), so `sha256sum -c` finds it.

## [1.0.0-rc.3] - 2026-12-01

### Added

- Optional Edge flag `-inspect-upstream-ca` (environment variable `OPENSASE_INSPECT_UPSTREAM_CA`) to supply extra PEM CA certificates trusted alongside system roots when verifying upstream servers on inspected HTTPS traffic.

### Changed

- Edge container entrypoint now detects the WAN interface from the default IPv4 route automatically unless `EDGE_WAN` is set (falling back to `eth0` if no default route is present).

### Upgrade notes

- `-inspect-upstream-ca` / `OPENSASE_INSPECT_UPSTREAM_CA` is optional; leave it unset to verify upstream servers with system roots only.
- On multi-homed Edge containers where a specific egress interface is required instead of the default-route interface, set `EDGE_WAN` explicitly.

## [1.0.0-rc.2] - 2026-11-30

### Added

- User data export (`POST /v1/admin/tenants/{t}/users/{u}/export`) and permanent user erasure (`DELETE /v1/admin/tenants/{t}/users/{u}` and SCIM `DELETE /Users/{id}`) covering user records, devices, posture, routes, personal rules, flows, and experience samples (ADR-0036).
- Private application (ZTNA) access over IPv6 through the Edge broker.
- Desktop system tray icon showing connection state with quick actions, hide-to-tray on window close, and OpenSASE application icons on Windows, Linux, and the admin portal.

### Fixed

- Shipped the Visual C++ runtime DLLs with the Windows desktop app installer so it runs on clean Windows installations without a separate redistributable.
- Desktop app now surfaces daemon errors accurately instead of reporting the service as down.
- Release packaging fixes for pre-release tags: numeric MSI version formatting, GitHub pre-release marking for suffixed versions, strict Android release APK signature verification, and Helm OCI push error reporting.

## [1.0.0-rc.1] - 2026-11-30

Tag only: its release build failed and nothing was published.

## [0.9.0] - 2026-11-29

### Added

- Multi-replica Control Plane support with a PostgreSQL backend (`-db postgres://...` / `OPENSASE_DB`), leader election, replica-safe policy writes, OIDC sign-in state, audit appends, and database-stored sealed tenant and inspection CA keys (`-ca-kek-file`, default `<pki>/ca-kek.key`) (ADR-0033).
- Scheduled SQLite database and PKI backups (`-backup-dir`, `-backup-every`, `-backup-keep`) with verified restore.
- High-availability Edges: stable per-device tunnel addresses across Edges, session liveness probing (`GET /v1/session/{sessionId}`), dynamic priority-ordered Edge lists (`GET /v1/edges`), and automatic client failover within 30 seconds with fail-back.
- Signed OCI Helm charts for `opensase-controlplane` and `opensase-edge`.
- Plain-HTTP ops listener (`-ops-listen`) exposing `/metrics`, `/healthz`, and `/readyz`, together with the super-admin deployment status endpoint (`GET /v1/admin/status`) and portal Status page.
- Identity provider integration: OIDC single sign-on device enrollment (desktop and Android), SCIM 2.0 user and group provisioning (`/scim/v2/{tenant}`), and group-scoped policy rules.
- Device mesh (ADR-0034): device-to-device traffic relayed through the Edge and optional direct peer-to-peer links with post-quantum mutual TLS PSK derivation, mesh discovery APIs (`/v1/mesh/candidates`, `/v1/mesh/peers`), and on-device mesh firewall enforcement (Windows uses LAN candidates only).
- Device posture (ADR-0035): posture collection on Linux, Windows, and Android (`POST /v1/posture`), Control Plane posture checks and restricted-snapshot enforcement, and portal posture status.
- Digital experience monitoring: client RTT, packet loss, and tunnel DNS latency probes summarized per device and Edge (`GET /v1/admin/tenants/{t}/experience`) and displayed on the portal Experience page.
- Policy simulator (`POST /v1/admin/tenants/{t}/policy-test` and portal Policy Test page) and multi-field `records` datasets for exact data match DLP.
- Internal DNS zone with device names, custom records, and conditional forwarding; forced tunnel DNS (`dns.redirectQueries`) on IPv4 and IPv6; URL-based custom blocklists and a built-in malware blocklist (`GET /v1/admin/blocklists`); and portal DNS and first-run onboarding pages.
- Desktop kill switches: dynamic WFP filters on Windows and nftables with systemd-resolved tunnel DNS on Linux.
- End-to-end IPv6 support: Edge IPv6 egress with NAT66 and forwarding rules, routed IPv6 subnets behind Workload Gateways, and opt-in IPv6 TLS inspection (`-inspect-ipv6` / `EDGE_INSPECT_IPV6=1`).
- Fedora `.rpm` and Arch Linux desktop packages, release-signed Android APKs with versioned build numbers, and keyless cosign signatures, SPDX SBOMs, and SLSA build provenance for container images, Helm charts, and `SHA256SUMS`.

### Changed

- Edge now refuses to start when IPv4 forwarding (`net.ipv4.ip_forward`) is disabled in its network namespace.
- Windows `opensased` configures its unrestricted service SID from the service itself rather than through the MSI installer.

### Fixed

- Prevented IPv6 leaks around the tunnel on Linux, Windows, and Android, and fixed IPv6 handling across Edge filtering, DNS resolution, ICMPv6 error inspection, mesh grants, and cloud decisions.
- Edge TLS inspection now covers routed Workload Gateway subnets and fails closed per source.
- Fixed an Edge mesh `FORWARD` firewall rule that had duplicate destination matches.
- Linux `.rpm` packaging now enables and starts `opensased` on install and removes state on erase.
- Fixed Windows CLI admin commands and automatic client reconnection after a daemon crash.
- Marked the Linux mesh WireGuard socket so direct-link traffic bypasses tunnel capture.

### Security

- Applied mitigations from the mesh direct-link security review, including rate-limiting denied direct-link flows and tenant-scoped mesh peer queries.
- Added rate limiting on device posture reports (`POST /v1/posture`).
- Published the public threat model and added continuous fuzzing targets in CI.

### Upgrade notes

- **Baseline for 1.0 upgrades:** `0.9.0` is the feature-freeze baseline for in-place upgrades to `1.0.0`. Earlier `0.1.0` and `0.2.0` pre-releases do not carry an in-place upgrade guarantee.
- **Android APK signing key:** Starting in `0.9.0`, the Android APK is signed with the project release key (`opensase-<version>-android.apk`). Android cannot upgrade a debug-signed build in place; uninstall any `0.2.0` debug APK first and re-enrol the device.
- **CA key encryption key (`-ca-kek-file`):** Tenant and inspection CA keys are now stored sealed in the database using a 32-byte key file (default `<pki>/ca-kek.key`, created automatically if missing). For multi-replica PostgreSQL deployments, create and share the same key file across all Control Plane replicas before starting them.
- **Edge IPv4 forwarding:** Ensure IPv4 forwarding (`net.ipv4.ip_forward=1`) is enabled in the Edge network namespace or container, as the Edge now refuses to start without it.
- **IPv6 TLS inspection:** Opt-in via `-inspect-ipv6` (or `EDGE_INSPECT_IPV6=1` in the container); enable only on Edges with working IPv6 Internet egress.

## [0.2.0] - 2026-11-24

### Added

- All-in-one `opensase-quickstart` trial container image combining the Control Plane (with admin portal) and an Edge.
- `opensase` desktop CLI alongside the `opensased` daemon, Windows MSI, Linux `.deb`, debug-signed Android APK, and standalone Linux/Windows binary archives.

## [0.1.0] - 2026-11-24

### Added

- Initial pre-release of the OpenSASE platform: multi-tenant Control Plane with post-quantum TLS 1.3 (`X25519MLKEM768`) and admin portal, Edge gateway with post-quantum WireGuard tunnels, ZTNA Connector, Workload Gateway, DNS/web/SaaS/TLS inspection/DLP/malware enforcement, `opensasectl`, and client packages.

[Unreleased]: https://github.com/yuky2020/opensase/compare/v1.4.0-rc.1...HEAD
[1.4.0-rc.1]: https://github.com/yuky2020/opensase/compare/v1.3.0...v1.4.0-rc.1
[1.3.0]: https://github.com/yuky2020/opensase/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/yuky2020/opensase/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/yuky2020/opensase/compare/v1.0.4...v1.1.0
[1.1.0-rc.3]: https://github.com/yuky2020/opensase/compare/v1.1.0-rc.2...v1.1.0-rc.3
[1.1.0-rc.2]: https://github.com/yuky2020/opensase/compare/v1.1.0-rc.1...v1.1.0-rc.2
[1.1.0-rc.1]: https://github.com/yuky2020/opensase/compare/v1.0.3...v1.1.0-rc.1
[1.0.4]: https://github.com/yuky2020/opensase/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/yuky2020/opensase/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/yuky2020/opensase/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/yuky2020/opensase/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/yuky2020/opensase/compare/v1.0.0-rc.5...v1.0.0
[1.0.0-rc.5]: https://github.com/yuky2020/opensase/compare/v1.0.0-rc.4...v1.0.0-rc.5
[1.0.0-rc.4]: https://github.com/yuky2020/opensase/compare/v1.0.0-rc.3...v1.0.0-rc.4
[1.0.0-rc.3]: https://github.com/yuky2020/opensase/compare/v1.0.0-rc.2...v1.0.0-rc.3
[1.0.0-rc.2]: https://github.com/yuky2020/opensase/compare/v0.9.0...v1.0.0-rc.2
[1.0.0-rc.1]: https://github.com/yuky2020/opensase/releases/tag/v1.0.0-rc.1
[0.9.0]: https://github.com/yuky2020/opensase/compare/v0.2.0...v0.9.0
[0.2.0]: https://github.com/yuky2020/opensase/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/yuky2020/opensase/releases/tag/v0.1.0
