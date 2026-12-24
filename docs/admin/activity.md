# Activity, events and audit

This page is for tenant admins, policy editors, viewers, and super-admins who review flow records,
security events, audit history, and connection quality. Four portal screens show what happens in
the tenant: **Activity** (every flow), **Security events** (blocks and detections), **Audit**
(admin changes) and **Experience** (connection quality). Metrics and the APIs behind these screens
are in [Monitoring](../operations/monitoring.md).

<figure markdown="span">
  ![Activity: recent flows with verdict, layer and rule](../assets/screenshots/admin/activity.png#only-dark){ loading=lazy }![Activity: recent flows with verdict, layer and rule](../assets/screenshots/admin/activity_dark.png#only-light){ loading=lazy }
  <figcaption>Activity: recent flows with verdict, layer and rule</figcaption>
</figure>

<figure markdown="span">
  ![Experience: RTT, loss and DNS latency per device](../assets/screenshots/admin/experience.png#only-dark){ loading=lazy }![Experience: RTT, loss and DNS latency per device](../assets/screenshots/admin/experience_dark.png#only-light){ loading=lazy }
  <figcaption>Experience: RTT, loss and DNS latency per device</figcaption>
</figure>

## Activity

**Activity** searches the tenant's flow records: one row per connection, from devices, Edges and
the cloud decision API. It shows the last 24 hours at first.

| Column | Meaning |
|---|---|
| **Time** | When the flow started. |
| **Verdict** | Allowed or blocked, with the **Rule** that decided. |
| **Layer** | Which policy layer decided: tenant, user rules, web, DNS, built-in deny and so on. |
| **Where** | Who enforced it: `device` (the device's own firewall), `device-mesh` (a direct device-to-device link), `edge`, or `cloud`. |
| **Device**, **Destination**, **App** | The source device, the destination (name, address and port) and the SaaS app or local app, when known. |
| **Bytes out/in** | Traffic of the flow. |

- The filters at the top search every stored event: period, verdict, kind of security event, device,
  user, and domain with its subdomains. **Load more** adds 100 older events.
- **Filter the loaded events** narrows what is on the page by layer, place, IP address, port, app or rule.
- **Auto refresh (10 s)** keeps the list live while you test a rule. It pauses after **Load more**.
- Searches about a person or a device are recorded in the audit log, with who searched and for which
  period, but without the domain.
- Flow records are kept for 7 days by default (`-flow-retention` on the Control Plane).
- Only metadata is stored: no payloads, no URLs of uninspected traffic, no DLP matches.

## Security events

**Security events** shows the blocks and detections of the web security features: DLP, malware
scanning, URL rules, web categories, SafeSearch, SaaS control and TLS inspection, over the
chosen period (the last 7 days at first). Chips at the top count all the events of each kind (DLP, Malware, URL rule,
Category, SafeSearch, SaaS, Inspection) and filter the list. Each row shows the time, kind, rule,
host, device and result: **Blocked**, or **Logged** when the rule records without blocking. The
matched data itself is never recorded. Configure these features in [Web and SaaS security](web-security.md).

## Audit

**Audit** lists every admin change on the tenant, and every event search about a person or a device: who made it (an admin token, an SSO session
or the super-admin), what changed and with what result. Entries are kept for 365 days.

The log is a hash chain ([ADR-0028](../adr/0028-audit-hash-chain.md)): each entry includes the
hash of the one before, so an entry cannot be changed or removed without breaking the chain.
For the super-admin the screen also checks the chain:

- **Audit chain intact: N entries verified**, with the head entry and its hash. Keep a copy of
  the head hash outside OpenSASE; checking it later proves the history before it is unchanged.
- **Audit chain broken at entry N** with the reason, if a stored entry was altered.

Tokens and secrets never appear in audit entries.

## Experience

**Experience** shows how well devices reach their Edge, from the probes devices send with their
flow reports.

- Choose a **Period** (1 hour, 24 hours, 7 days or 30 days) and **Filter by device name**.
- The summary shows **Devices measured**, the **Median RTT p50** and the number of **Rows with
  loss > 2%**.
- Each row is one device on one Edge: **Samples**, **RTT p50** and **RTT p95** to the Edge,
  **Loss**, **DNS p50** through the tunnel resolver, and the **Last sample**.

A device with high loss or RTT on one Edge but not another points to its network path, not to
OpenSASE. Samples follow the flow retention period.

**See also:** [Web and SaaS security](web-security.md), [Deployment status](status.md), and [Monitoring](../operations/monitoring.md).
