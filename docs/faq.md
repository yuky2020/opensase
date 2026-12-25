# Frequently asked questions

This page is for users, tenant admins, and operators looking for quick answers to common OpenSASE
questions. Each answer links to the page with full steps and details.

## Why does device enrolment fail?

Common causes are an expired or used-up provisioning key (`HTTP 403`; keys default to 24 hours,
or 5 minutes for SSO enrolment), hitting the enrolment rate limit (`HTTP 429`; 30 attempts per
minute per IP), a deactivated user account, or a mismatched root CA fingerprint (`#sha256=...`,
check with `opensasectl info`). Enrolment also returns `HTTP 403` when the device OS or client
version is below the tenant's `minOsVersion` or `minClientVersion`; in that case the key is not
consumed.

See [Troubleshooting — Enrolment refused](operations/troubleshooting.md#2-enrolment-refused) and
[Device posture — Enrolment enforcement](operations/posture.md#enrolment-enforcement).

## Why is the tunnel connected, but no traffic gets through?

Check that the Edge has IPv4 forwarding enabled (`net.ipv4.ip_forward=1`), `/dev/net/tun` with
`NET_ADMIN`, and UDP port `51820` reachable. On the Control Plane, confirm the device was not
revoked (`opensasectl devices`). On the client, check `opensase status` or the Android Home screen
for failing posture checks: when `posture.restrict` is enabled, non-compliant devices can reach
only configured remediation domains.

See [Troubleshooting — Tunnel down](operations/troubleshooting.md#3-tunnel-down),
[Device posture — Restricted snapshot](operations/posture.md#restricted-snapshot), and
[Policy editor — Test a flow](admin/policy.md#test-a-flow).

## Why is the kill switch blocking everything?

The desktop kill switch is enabled by default on Linux and Windows while connected so Internet
traffic cannot leave outside the tunnel. Local private and link-local networks (`10.0.0.0/8`,
`172.16.0.0/12`, `192.168.0.0/16`, `fe80::/10` by default) are permitted outside the tunnel unless
your tenant sets `"enforceFullTunnel": true` (DNS queries to local networks still stay blocked).
Disconnect normally with `opensase disconnect` to remove the rules. If the Linux daemon stopped
unexpectedly and left its `nftables` table behind, restart `opensased` or run
`sudo nft delete table inet opensase_killswitch`. On Windows, run `sc stop OpenSASE` from an
elevated prompt to flush the dynamic filters. To turn off the kill switch for a tenant, set
`"disableKillSwitch": true` in the tenant policy.

See [Troubleshooting — Kill switch blocking traffic](operations/troubleshooting.md#5-kill-switch-blocking-traffic),
[Policy editor — Local networks](admin/policy.md#local-networks),
[Linux client — Kill switch](user/linux.md#kill-switch), and
[Windows client — Kill switch](user/windows.md#kill-switch).

## Why does status show PQ as `false`?

`pq` is `true` (with `kex: "X25519MLKEM768"`) only while a live session-setup TLS connection to an
Edge has been verified to use `X25519MLKEM768`. When the tunnel is stopped, connecting, or in an
error state, `pq` is `false`. OpenSASE enforces post-quantum hybrid TLS 1.3 with no classic
fallback. If a connection fails with `post-quantum TLS required` (`HTTP 426`), verify the path
with `opensasectl pq-check -edge-id <id>`.

See [Client core — JSON results](mobile-client.md#json-results) and
[Troubleshooting — Edge not reachable](operations/troubleshooting.md#1-edge-not-reachable).

## Why is DNS not resolving over the tunnel?

Enrolled devices resolve names through the Edge resolver at `100.64.0.1`, and the Edge blocks DNS
sent to external resolvers (port 53, DoT on port 853, and known DoH endpoints) by default. Test
resolution directly with `dig @100.64.0.1 example.com`, confirm the Edge can reach `-upstream-dns`
(default `1.1.1.1:53`), and check tenant blocklists and web categories with
`opensasectl policy get`. If local applications use a hard-coded plain DNS resolver, enable
`dns.redirectQueries: true` in the tenant policy. On Android, set **Private DNS** to **Automatic**: with
a server name set there, no name resolves while the tunnel is connected.

See [Troubleshooting — DNS not resolving](operations/troubleshooting.md#4-dns-not-resolving),
[DNS management](admin/dns.md), and [DNS security](operations/dns-security.md).

## How do I update clients without re-enrolling?

Click **Update now** in the app, or ask an administrator to
[request the update from the console](kb/manage-client-updates.md). You can also install the new
release over the existing installation. In all cases device keys, certificates, and cached policy
snapshots stay intact.

- **Linux:** `sudo apt install ./opensase_<version>_amd64.deb`.
- **Windows:** run the updated `.msi` installer as an administrator (`C:\ProgramData\OpenSASE` is kept).
- **Android:** install the release APK over the existing app (`adb install -r opensase-<version>-android.apk`).

!!! note "Switching from a debug-signed Android APK"
    Android does not allow updating a debug-signed build with a release-signed APK. Uninstall the
    debug build first and enrol the device again.

See [Upgrading — Upgrading client packages](operations/upgrade.md#upgrading-client-packages) and
[Download](download.md).

## How do I move a device to another user?

A device registration and certificate are bound to one user and cannot be reassigned in place.
Revoke the old device in the portal (**Devices**) or with
`opensasectl revoke -tenant <tenant> -device <id>`, unenroll the client
(`opensase unenroll -yes` on desktop or **Settings > Unenroll device** on Android), and enrol it
again using a provisioning key or SSO sign-in for the new user.

See [Users, sign-in and admin tokens](admin/identity.md#users) and
[CLI reference — revoke](reference/cli.md#revoke).

## What data does the Control Plane store?

The Control Plane database stores tenants, users, user groups, devices, provisioning keys, tenant
policies, user rules, policy snapshots, registered Edges, Connectors, DLP exact-data-match keyed
hashes, AES-256-GCM sealed tenant CA keys, flow records (7 days by default via `-flow-retention`),
and the hash-chained admin audit log (365 days). Flow records and security events keep metadata
and match counts only: never packet payloads, never URLs of uninspected traffic, never matched DLP
content, and never tokens or secrets in audit entries.

See [Backup and restore — What to back up](operations/backup.md#what-to-back-up) and
[Activity, events and audit](admin/activity.md).

## What happens if the Control Plane is unreachable?

Enrolled Clients, Edges, and Connectors keep forwarding traffic using their locally cached, signed
Policy Snapshots. A Private Edge configured with `-state-dir` can also start offline from its
signed cache. New enrolments, policy updates, certificate renewals, and flow uploads wait until
the Control Plane is reachable again.

See [Control Plane — Failure modes & HA](components/control-plane.md#database-replicas-and-failures) and
[Certificates and PKI](operations/certificates.md#renewal-and-rotation).

## Do device certificates expire if a device stays offline?

Yes. Device and Connector certificates are valid for 24 hours and renew automatically at 12 hours
while the client runs. A device that was off for longer gets a new certificate by itself when it
connects again, up to 30 days after the expiry (an administrator can choose 0 to 90 days). After
that the user signs in, or an administrator readmits the device. Only if the client reports
`certificate expired, re-enrollment required` must you unenroll the device and enrol it again: for
example, the device was revoked, or the Control Plane is older than the client.

See [Certificates and PKI — Device and Connector certificate renewal](operations/certificates.md#device-and-connector-certificate-renewal)
and [Client core — Security](mobile-client.md#security).

## Why can users reach private apps only by domain name?

Private apps are published by domain name and port, never by raw IP address. When an entitled
device queries a private app domain, the Edge resolver returns a synthetic IP from `100.96.0.0/12`
and passes the connection to an online Connector in the app's group. TCP works in every release, UDP
from 1.1 ([Publish a UDP app](kb/publish-a-udp-app.md)).

See [Private apps and Connectors — How private access works](admin/private-apps.md#how-private-access-works).

## Why do HTTPS sites fail after turning on TLS inspection?

Every device in the tenant must install and trust the tenant's inspection root CA certificate
(from **Web inspection > Inspection root** or `opensasectl inspection-ca -tenant <tenant>`).
Applications that pin their own certificates should be added to **Never decrypt** (`web.bypass`).

See [Web and SaaS security — Web inspection](admin/web-security.md#web-inspection) and
[Certificates and PKI — Web inspection CAs](operations/certificates.md#web-inspection-cas).
