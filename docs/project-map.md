# Project map

What OpenSASE already does, what is being built and what comes next. Maintainers and agents read
this page first to know where the project stands, and update it in the same pull request that
changes a state ([how to update](#how-to-update)).

**Last update:** 2026-12-30 · **Stable release:** 1.3.0 · **Release candidate:** 1.4.0-rc.2

<div class="os-map-summary" id="os-map-summary" hidden></div>

| State | Meaning |
|---|---|
| ✅ Done | Merged into `main`. The *Since* column gives the first release that has it; *next* means that it is merged but not yet in a published build. |
| 🚧 In progress | Someone is working on it now, on a branch or in an open pull request. |
| 📋 To do | Decided and wanted, not started. |
| 💤 Deferred | Not planned now. Not counted in the progress. |

## Now

| Work | State | Next step |
|---|---|---|
| Field test on a public server | 🚧 In progress | Fix what it finds, in the next release |
| [AI agent tool control](adr/0069-mcp-tool-control.md), [identity provider signals](adr/0066-shared-signals-receiver.md) and [hardware device keys](adr/0067-hardware-bound-device-key.md) | 🚧 In progress | Designs accepted; next steps in their rollout sections |
| [Post-quantum snapshot signatures](adr/0068-hybrid-snapshot-signatures.md) | 📋 To do | Proposal only: decide after the review of the post-quantum key handling ([#117](https://github.com/yuky2020/opensase/issues/117)) |
| Release 1.4.0 | 🚧 In progress | Run the [checks on real devices](testing/manual-checklist.md#additional-checks-for-14) on 1.4.0-rc.2, then the final release |

## Network and tunnel

| Feature | State | Since | Details |
|---|---|---|---|
| Post-quantum WireGuard tunnel | ✅ Done | 1.0 | [ADR-0002](adr/0002-client-tunnel-wireguard-pq-psk.md) |
| Edge selection by latency and failover | ✅ Done | 1.0 | |
| Private Edge for one tenant | ✅ Done | 1.0 | [ADR-0014](adr/0014-private-edge.md) |
| Workload Gateway for a server subnet | ✅ Done | 1.0 | [ADR-0015](adr/0015-workload-gateway-mvp.md) |
| Branch Connector image | ✅ Done | 1.0.3 | [ADR-0040](adr/0040-branch-connector-packaging.md) |
| Sites with an active/standby Connector pair | ✅ Done | 1.1 rc.1 | [ADR-0041](adr/0041-branch-sites-ha-per-host-policy.md) |
| Dedicated egress address per tenant | ✅ Done | 1.1 rc.1 | [ADR-0045](adr/0045-tenant-egress-ip.md) |
| Edge backbone | ✅ Done | 1.1 rc.1 | [ADR-0050](adr/0050-edge-backbone.md) |
| Same subnet in several sites | ✅ Done | 1.1 rc.1 | [ADR-0051](adr/0051-site-address-mapping.md) |
| Two Internet lines at a branch | ✅ Done | 1.1 rc.1 | [ADR-0052](adr/0052-branch-multi-wan.md) |
| Local networks outside the tunnel | ✅ Done | 1.1 rc.1 | [ADR-0054](adr/0054-local-networks-outside-the-tunnel.md) |
| WireGuard over TLS on TCP 443 | ✅ Done | 1.1 rc.2 | [ADR-0056](adr/0056-wireguard-over-tls-443.md) |
| Local names while connected | ✅ Done | 1.1 rc.2 | [ADR-0058](adr/0058-local-names-while-connected.md) |
| Forwarding: exit through an App Connector | ✅ Done | 1.1 rc.2 | [ADR-0060](adr/0060-forwarding-control.md), steps 1-3 |
| Forwarding: exit through a site | ✅ Done | 1.1 rc.2 | [ADR-0060](adr/0060-forwarding-control.md), step 4 and its amendment |
| Forwarding: exit shown by the policy test | ✅ Done | 1.1 rc.3 | [Guide](kb/test-a-policy.md) |
| Forwarding: end-to-end tests of the Connector and site exits | ✅ Done | 1.1 rc.2 | [ADR-0060](adr/0060-forwarding-control.md), step 5 |

## Access to private apps

| Feature | State | Since | Details |
|---|---|---|---|
| TCP apps through a Connector | ✅ Done | 1.0 | [ADR-0013](adr/0013-ztna-connector.md) |
| UDP apps through a Connector | ✅ Done | 1.1 rc.1 | [ADR-0049](adr/0049-connector-udp.md) |
| Company DNS zones through a Connector | ✅ Done | 1.1 rc.3 | [ADR-0063](adr/0063-dns-zones-through-a-connector.md) |
| Device-to-device mesh rules | ✅ Done | 1.0 | [Guide](operations/mesh.md) |
| Mesh rules to hosts in a site | ✅ Done | 1.1 rc.1 | [ADR-0053](adr/0053-reach-hosts-in-a-site.md) |
| Step-up authentication | ✅ Done | 1.1 rc.1 | [ADR-0048](adr/0048-step-up-auth.md) |

## Web, DNS and data security

| Feature | State | Since | Details |
|---|---|---|---|
| DNS filtering, blocklists, internal zones | ✅ Done | 1.0 | [Guide](admin/dns.md) |
| Web and SaaS control without decryption | ✅ Done | 1.0 | [ADR-0017](adr/0017-web-saas-control-sni.md) |
| TLS inspection, HTTP/2 | ✅ Done | 1.0 | [ADR-0018](adr/0018-tls-inspection.md), [ADR-0023](adr/0023-http2-inspected-path.md) |
| Web categories | ✅ Done | 1.0 | [ADR-0022](adr/0022-web-categories-ut1.md) |
| SafeSearch | ✅ Done | 1.0 | [ADR-0025](adr/0025-safesearch.md) |
| Malware scanning | ✅ Done | 1.0 | [ADR-0020](adr/0020-malware-scanning.md) |
| DLP: patterns, documents, images, exact match | ✅ Done | 1.0 | [ADR-0019](adr/0019-dlp-request-bodies.md), [0021](adr/0021-dlp-documents-downloads.md), [0024](adr/0024-dlp-legacy-office-ocr.md), [0026](adr/0026-pdf-structure-cid-images.md), [0029](adr/0029-dlp-exact-data-match.md) |
| Firewall rules by country and ASN | ✅ Done | 1.1 rc.1 | [ADR-0044](adr/0044-geo-asn-criteria.md) |
| Intrusion prevention | ✅ Done | 1.1 rc.1 | [ADR-0046](adr/0046-edge-ips.md) |
| Read-only browsing | ✅ Done | 1.1 rc.2 | [ADR-0057](adr/0057-remote-browser-isolation.md) |
| Newly registered and unknown sites | ✅ Done | 1.1 rc.2 | [Article](kb/block-newly-registered-domains.md) |
| Remote browser isolation | ✅ Done | 1.1 rc.2 | [ADR-0059](adr/0059-pixel-streaming-browser-isolation.md) |
| AI agent tools (MCP), log and block | ✅ Done | 1.4 rc.1 | Design in ADR-0069 |
| Downloads from isolated sites | 💤 Deferred | | Not allowed, an accepted limit for now; proposal in [#149](https://github.com/yuky2020/opensase/pull/149) |
| Scanning of files already stored in SaaS apps | 💤 Deferred | | [CASB](components/casb.md) |
| Inspection of HTTP/3 | 💤 Deferred | | HTTP/3 falls back to TCP today ([ADR-0030](adr/0030-ech-and-http3.md)) |

## Identity and administration

| Feature | State | Since | Details |
|---|---|---|---|
| Portal roles, tenant tokens, tamper-evident audit | ✅ Done | 1.0 | [ADR-0016](adr/0016-tenant-admin-tokens.md), [0027](adr/0027-tenant-roles.md), [0028](adr/0028-audit-hash-chain.md) |
| OIDC sign-in | ✅ Done | 1.0 | [ADR-0031](adr/0031-portal-oidc-sign-in.md) |
| SCIM user sync | ✅ Done | 1.0 | [Article](kb/sync-users-with-scim.md) |
| Security events from the identity provider, with a new sign-in after a revoked session | ✅ Done | 1.4 rc.1 | [Article](kb/receive-identity-provider-events.md), design in ADR-0066 |
| SAML 2.0 sign-in | ✅ Done | 1.1 rc.1 | [ADR-0047](adr/0047-saml.md) |
| Data retention per tenant | ✅ Done | 1.0 | [ADR-0039](adr/0039-per-tenant-retention.md) |
| Log export to a SIEM or webhook | ✅ Done | 1.1 rc.1 | [ADR-0042](adr/0042-log-export-siem.md) |
| PostgreSQL and several Control Plane replicas | ✅ Done | 1.0 | [ADR-0033](adr/0033-postgresql-and-replicas.md) |
| Helm charts | ✅ Done | 1.0 | [Article](kb/deploy-on-kubernetes.md) |
| Local users with password and TOTP, portal limits by network and country | ✅ Done | 1.1 rc.3 | [ADR-0061](adr/0061-local-users.md) |
| Encrypt every stored secret with the installation key, and rotate that key | ✅ Done | 1.1 rc.3 | [ADR-0062](adr/0062-sealed-secrets-and-admin-guessing-limit.md) |
| Terraform provider (policy, sites, retention, OIDC, SAML) | 🚧 In progress | | Works from source, not in a registry yet: [repository](https://github.com/yuky2020/terraform-provider-opensase), [ADR-0064](adr/0064-terraform-provider.md) |
| One operator view over many tenants (MSP) | 💤 Deferred | | |

## Client apps

| Feature | State | Since | Details |
|---|---|---|---|
| Android app | ✅ Done | 1.0 | [Guide](user/android.md) |
| Linux client and desktop app | ✅ Done | 1.0 | [Guide](user/linux.md) |
| Windows client and desktop app | ✅ Done | 1.0 | [Guide](user/windows.md) |
| Update notice and Windows self-update | ✅ Done | 1.1 rc.1 | [ADR-0043](adr/0043-client-updates.md) |
| Client updates started from the console, install from the app on Linux and Android | ✅ Done | 1.4 | [ADR-0065](adr/0065-client-updates-from-the-console.md), [Guide](kb/manage-client-updates.md) |
| Real-device tests of the client updates | 📋 To do | | Before 1.4: [checklist](testing/manual-checklist.md#additional-checks-for-14) |
| Windows kill switch during an update | 🚧 In progress | | Written, waits for a test on a real machine: [#216](https://github.com/yuky2020/opensase/pull/216) |
| Usage charts (Insights) | ✅ Done | 1.1 rc.2 | [Guide](user/android.md#insights); data stays on the device |
| Device key in the security hardware, Android first | 🚧 In progress | | ADR-0067, [Guide](operations/device-keys.md); Android keeps the key in hardware and the Control Plane checks it; next: a tenant requirement, a test on a real phone |
| Return of a device that was off for a long time | 🚧 In progress | | [ADR-0074](adr/0074-return-with-an-expired-certificate.md); Control Plane done; next: clients, apps, console |
| Windows test on a physical PC | 📋 To do | | [#115](https://github.com/yuky2020/opensase/issues/115) |
| Linux packages for more distributions | 📋 To do | | NixOS [#211](https://github.com/yuky2020/opensase/issues/211), Flatpak for the app [#212](https://github.com/yuky2020/opensase/issues/212) |
| iOS app | 💤 Deferred | | [#30](https://github.com/yuky2020/opensase/issues/30), [ADR-0055](adr/0055-ios-client.md) |
| macOS app | 💤 Deferred | | |

## Assurance

| Work | State | Since | Details |
|---|---|---|---|
| Security test suite and threat model | ✅ Done | 1.0 | [Test suite](security/test-suite.md) |
| Performance targets and benchmark gate | ✅ Done | 1.0 | [ADR-0037](adr/0037-performance-targets.md) |
| Signed releases behind a CI and e2e gate | ✅ Done | 1.0 | [ADR-0038](adr/0038-release-and-support-policy.md) |
| Outside review of the post-quantum session | 📋 To do | | [#117](https://github.com/yuky2020/opensase/issues/117) |

## How to update

- Change the row in the **same pull request** that starts, finishes or drops the work, and set
  *Last update*. The page is published when the pull request is merged.
- A row is *Done* only when the code is in `main`. Fill *Since* with the release that ships it, and
  change *next* when that build is published.
- At each release, update the release line at the top and the **Now** table.
- The progress bars are counted from the rows: do not write numbers by hand.
- Live lists: [open pull requests](https://github.com/yuky2020/opensase/pulls),
  [open issues](https://github.com/yuky2020/opensase/issues),
  [changelog](changelog.md).
