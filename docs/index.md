---
hide:
  - navigation
  - toc
---

<div class="os-hero" markdown>

<div markdown>

# OpenSASE

<p class="os-tagline">Secure access to the Internet, SaaS and internal apps. Open source, on your own servers.</p>

<div class="os-pills">
  <span>Stable 1.0.4</span>
  <span>Post-quantum</span>
  <span>Apache-2.0</span>
</div>

People and offices connect through an encrypted tunnel to a server you run. It checks every
connection against your rules: who may open which app, which sites are blocked, what may leave the
company.

[Get started](getting-started.md){ .md-button .md-button--primary }
[How it works](how-it-works.md){ .md-button }
[Download](download.md){ .md-button }

</div>

<div class="os-shot os-carousel">

<div class="os-carousel-tabs" role="tablist" aria-label="Client screenshots">
  <button type="button" role="tab" aria-selected="true" data-slide="0">Android</button>
  <button type="button" role="tab" aria-selected="false" data-slide="1">Windows</button>
  <button type="button" role="tab" aria-selected="false" data-slide="2">Linux</button>
</div>

<div class="os-carousel-track" tabindex="0" aria-label="Client screenshots, scroll sideways">
<figure class="os-slide os-slide--phone">
  <a href="assets/screenshots/android/home.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/home.png#only-dark" alt="OpenSASE Android client home screen" width="1080" height="2400"></a><a href="assets/screenshots/android/home_dark.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/home_dark.png#only-light" alt="OpenSASE Android client home screen" width="1080" height="2400"></a>
  <figcaption>Android: connected over post-quantum WireGuard</figcaption>
</figure>
<figure class="os-slide">
  <a href="assets/screenshots/desktop/windows_home.png" target="_blank" rel="noopener"><img src="assets/screenshots/desktop/windows_home.png#only-dark" alt="OpenSASE Windows client home screen" loading="lazy" width="1255" height="712"></a><a href="assets/screenshots/desktop/windows_home_dark.png" target="_blank" rel="noopener"><img src="assets/screenshots/desktop/windows_home_dark.png#only-light" alt="OpenSASE Windows client home screen" loading="lazy" width="1255" height="712"></a>
  <figcaption>Windows 11: connected to an Edge</figcaption>
</figure>
<figure class="os-slide">
  <a href="assets/screenshots/desktop/linux_home.png" target="_blank" rel="noopener"><img src="assets/screenshots/desktop/linux_home.png#only-dark" alt="OpenSASE Linux client home screen" loading="lazy" width="1280" height="720"></a><a href="assets/screenshots/desktop/linux_home_dark.png" target="_blank" rel="noopener"><img src="assets/screenshots/desktop/linux_home_dark.png#only-light" alt="OpenSASE Linux client home screen" loading="lazy" width="1280" height="720"></a>
  <figcaption>Linux desktop app (demo data)</figcaption>
</figure>
</div>

</div>

</div>

## What do you want to do?

<div class="grid cards" markdown>

-   :material-rocket-launch-outline:{ .lg .middle } __Try it__

    ---

    One container and one device, in about 15 minutes.

    [:octicons-arrow-right-24: Get started](getting-started.md)

-   :material-lightbulb-on-outline:{ .lg .middle } __Understand it__

    ---

    The parts in plain words, then 20 common situations with diagrams.

    [:octicons-arrow-right-24: How it works](how-it-works.md) · [Use cases](use-cases.md) · [FAQ](faq.md)

-   :material-server-network:{ .lg .middle } __Install and run it__

    ---

    Deploy with Docker or Kubernetes, then upgrade, back up and monitor.

    [:octicons-arrow-right-24: Docker Compose](kb/deploy-with-docker-compose.md) · [Kubernetes](kb/deploy-on-kubernetes.md) · [Upgrade](operations/upgrade.md)

-   :material-shield-account-outline:{ .lg .middle } __Manage users and rules__

    ---

    The admin portal page by page, and a step-by-step article for each task.

    [:octicons-arrow-right-24: Admin guide](admin/index.md) · [How-to articles](kb/index.md)

-   :material-devices:{ .lg .middle } __Use the app__

    ---

    Install the client on your device and connect.

    [:octicons-arrow-right-24: Android](user/android.md) · [Windows](user/windows.md) · [Linux](user/linux.md)

-   :material-new-box:{ .lg .middle } __See what changed__

    ---

    The highlights of each version, the full changelog and what comes next.

    [:octicons-arrow-right-24: What's new](whats-new.md) · [Changelog](changelog.md) · [Project map](project-map.md)

</div>

## What it does

| You want to | OpenSASE gives you |
|---|---|
| Give access to internal apps without a VPN into the whole network | [Private apps](admin/private-apps.md) by user and group, with no inbound port |
| Protect people wherever they work | [DNS and web filtering](admin/dns.md), [firewall rules](admin/policy.md), [malware scanning](kb/scan-files-for-malware.md), [intrusion prevention](kb/turn-on-intrusion-prevention.md) (1.1) |
| Open risky sites safely | An [isolated browser](kb/isolate-risky-sites.md) or [read-only access](kb/browse-risky-sites-read-only.md) (1.1) |
| Keep company data inside | [Data loss prevention](kb/prevent-data-leaks-with-dlp.md) and [control of SaaS apps](kb/control-saas-apps.md) |
| Connect offices and servers | [Branch Connector](kb/connect-a-branch-office.md) and [Workload Gateway](kb/connect-a-workload-subnet.md) |
| Let only healthy devices in | [Device posture checks](admin/posture.md) |
| Use your existing accounts | [OpenID Connect](kb/set-up-oidc-sign-in.md), [SAML](kb/set-up-saml-sign-in.md) (1.1), [SCIM](kb/sync-users-with-scim.md) |
| Know what happened | [Activity and audit log](admin/activity.md), [export to a SIEM](kb/export-logs-to-a-siem.md) (1.1) |

(1.1) marks features of the coming version, available in the release candidate. The
[project map](project-map.md) lists every feature with its version.

## Why OpenSASE

- **Yours to run.** Everything runs on your servers, under the Apache-2.0 licence.
- **No open ports.** [Connectors](components/connector.md) call out from your network; nothing
  listens for the Internet.
- **Ready for quantum computers.** Every tunnel and API connection uses a hybrid post-quantum key
  exchange, with [no weaker fallback](how-it-works.md#why-post-quantum).
- **Tested in the open.** Each release passes the [security suite](security/test-suite.md) and a
  [manual checklist](testing/manual-checklist.md), and has a public
  [threat model](security/threat-model.md).

## See it

=== "Admin portal"

    <div class="os-gallery">
    <figure><a href="assets/screenshots/admin/overview.png" target="_blank" rel="noopener"><img src="assets/screenshots/admin/overview.png#only-dark" alt="Overview: devices, Connectors and verdicts by layer" loading="lazy"></a><a href="assets/screenshots/admin/overview_dark.png" target="_blank" rel="noopener"><img src="assets/screenshots/admin/overview_dark.png#only-light" alt="Overview: devices, Connectors and verdicts by layer" loading="lazy"></a><figcaption>Overview: devices, Connectors and verdicts by layer</figcaption></figure>
    <figure><a href="assets/screenshots/admin/policy.png" target="_blank" rel="noopener"><img src="assets/screenshots/admin/policy.png#only-dark" alt="Policy page: default action, tenant rules and DNS" loading="lazy"></a><a href="assets/screenshots/admin/policy_dark.png" target="_blank" rel="noopener"><img src="assets/screenshots/admin/policy_dark.png#only-light" alt="Policy page: default action, tenant rules and DNS" loading="lazy"></a><figcaption>Policy: default action, tenant rules and DNS</figcaption></figure>
    <figure><a href="assets/screenshots/admin/private_apps.png" target="_blank" rel="noopener"><img src="assets/screenshots/admin/private_apps.png#only-dark" alt="Private apps published through a Connector group" loading="lazy"></a><a href="assets/screenshots/admin/private_apps_dark.png" target="_blank" rel="noopener"><img src="assets/screenshots/admin/private_apps_dark.png#only-light" alt="Private apps published through a Connector group" loading="lazy"></a><figcaption>Private apps published through a Connector group</figcaption></figure>
    <figure><a href="assets/screenshots/admin/web_inspection.png" target="_blank" rel="noopener"><img src="assets/screenshots/admin/web_inspection.png#only-dark" alt="Web inspection: TLS inspection, URL rules, DLP and request headers" loading="lazy"></a><a href="assets/screenshots/admin/web_inspection_dark.png" target="_blank" rel="noopener"><img src="assets/screenshots/admin/web_inspection_dark.png#only-light" alt="Web inspection: TLS inspection, URL rules, DLP and request headers" loading="lazy"></a><figcaption>Web inspection: TLS inspection, URL rules and DLP</figcaption></figure>
    <figure><a href="assets/screenshots/admin/saas.png" target="_blank" rel="noopener"><img src="assets/screenshots/admin/saas.png#only-dark" alt="SaaS apps by category" loading="lazy"></a><a href="assets/screenshots/admin/saas_dark.png" target="_blank" rel="noopener"><img src="assets/screenshots/admin/saas_dark.png#only-light" alt="SaaS apps by category" loading="lazy"></a><figcaption>SaaS apps by category</figcaption></figure>
    <figure><a href="assets/screenshots/admin/activity.png" target="_blank" rel="noopener"><img src="assets/screenshots/admin/activity.png#only-dark" alt="Activity: recent flows with verdict, layer and rule" loading="lazy"></a><a href="assets/screenshots/admin/activity_dark.png" target="_blank" rel="noopener"><img src="assets/screenshots/admin/activity_dark.png#only-light" alt="Activity: recent flows with verdict, layer and rule" loading="lazy"></a><figcaption>Activity: recent flows with verdict, layer and rule</figcaption></figure>
    </div>

=== "Android client"

    <div class="os-gallery">
    <figure><a href="assets/screenshots/android/home.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/home.png#only-dark" alt="Home screen connected" loading="lazy"></a><a href="assets/screenshots/android/home_dark.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/home_dark.png#only-light" alt="Home screen connected" loading="lazy"></a><figcaption>Home screen connected</figcaption></figure>
    <figure><a href="assets/screenshots/android/rules.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/rules.png#only-dark" alt="Firewall rules list" loading="lazy"></a><a href="assets/screenshots/android/rules_dark.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/rules_dark.png#only-light" alt="Firewall rules list" loading="lazy"></a><figcaption>Firewall rules list</figcaption></figure>
    <figure><a href="assets/screenshots/android/apps.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/apps.png#only-dark" alt="Per-app policy list" loading="lazy"></a><a href="assets/screenshots/android/apps_dark.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/apps_dark.png#only-light" alt="Per-app policy list" loading="lazy"></a><figcaption>Per-app policy list</figcaption></figure>
    <figure><a href="assets/screenshots/android/activity.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/activity.png#only-dark" alt="Activity tab" loading="lazy"></a><a href="assets/screenshots/android/activity_dark.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/activity_dark.png#only-light" alt="Activity tab" loading="lazy"></a><figcaption>Activity log</figcaption></figure>
    <figure><a href="assets/screenshots/android/dns.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/dns.png#only-dark" alt="DNS tab" loading="lazy"></a><a href="assets/screenshots/android/dns_dark.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/dns_dark.png#only-light" alt="DNS tab" loading="lazy"></a><figcaption>DNS tab</figcaption></figure>
    <figure><a href="assets/screenshots/android/stats.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/stats.png#only-dark" alt="Statistics tab" loading="lazy"></a><a href="assets/screenshots/android/stats_dark.png" target="_blank" rel="noopener"><img src="assets/screenshots/android/stats_dark.png#only-light" alt="Statistics tab" loading="lazy"></a><figcaption>Statistics tab</figcaption></figure>
    </div>

=== "Desktop client"

    <div class="os-gallery os-gallery--wide">
    <figure><a href="assets/screenshots/desktop/windows_home.png" target="_blank" rel="noopener"><img src="assets/screenshots/desktop/windows_home.png#only-dark" alt="Windows client home screen connected" loading="lazy"></a><a href="assets/screenshots/desktop/windows_home_dark.png" target="_blank" rel="noopener"><img src="assets/screenshots/desktop/windows_home_dark.png#only-light" alt="Windows client home screen connected" loading="lazy"></a><figcaption>Windows 11: connected to an Edge</figcaption></figure>
    <figure><a href="assets/screenshots/desktop/linux_home.png" target="_blank" rel="noopener"><img src="assets/screenshots/desktop/linux_home.png#only-dark" alt="Linux client home screen connected" loading="lazy"></a><a href="assets/screenshots/desktop/linux_home_dark.png" target="_blank" rel="noopener"><img src="assets/screenshots/desktop/linux_home_dark.png#only-light" alt="Linux client home screen connected" loading="lazy"></a><figcaption>Linux desktop app (demo data)</figcaption></figure>
    </div>

---

Current stable release: **1.0.4** (2026-12-20). Only the latest release is supported: see the
[support policy](adr/0038-release-and-support-policy.md) and the
[security policy](security-policy.md).
