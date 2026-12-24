# Web and SaaS security

This page is for tenant admins and policy editors configuring SaaS controls, web category
filtering, TLS inspection, data loss prevention, and malware scanning. Three portal screens
control what users reach on the web: **SaaS apps**, **Web categories** and **Web inspection**.
The first two work on every device without decrypting anything. Web inspection decrypts HTTPS at
the Edge for URL rules, request headers, data loss prevention and malware scanning. How the pieces
work inside the Edge is in [SWG](../components/swg.md), [CASB](../components/casb.md) and
[DLP](../components/dlp.md).

<figure markdown="span">
  ![Web inspection: TLS inspection, URL rules, DLP and request headers](../assets/screenshots/admin/web_inspection.png#only-dark){ loading=lazy }![Web inspection: TLS inspection, URL rules, DLP and request headers](../assets/screenshots/admin/web_inspection_dark.png#only-light){ loading=lazy }
  <figcaption>Web inspection: TLS inspection, URL rules, DLP and request headers</figcaption>
</figure>

<figure markdown="span">
  ![SaaS apps by category](../assets/screenshots/admin/saas.png#only-dark){ loading=lazy }![SaaS apps by category](../assets/screenshots/admin/saas_dark.png#only-light){ loading=lazy }
  <figcaption>SaaS apps by category</figcaption>
</figure>

<figure markdown="span">
  ![Security events from DLP, malware scanning and URL rules](../assets/screenshots/admin/security_events.png#only-dark){ loading=lazy }![Security events from DLP, malware scanning and URL rules](../assets/screenshots/admin/security_events_dark.png#only-light){ loading=lazy }
  <figcaption>Security events from DLP, malware scanning and URL rules</figcaption>
</figure>

All three screens edit the tenant policy, like the [Policy editor](policy.md): changes reach
devices and Edges in their next snapshot, within seconds.

## SaaS apps

**SaaS apps** blocks well-known SaaS applications, one by one or a whole category at a time
(file sharing, webmail, AI assistants, social media, messaging, collaboration, streaming, code
hosting and paste sites) ([ADR-0017](../adr/0017-web-saas-control-sni.md)).

- Tick an app to block it, or **Block every app of this category**.
- **Seen in recent flows** lists apps the tenant's devices used recently, with a flow count, to
  help decide what to block.
- Enforcement: devices and Edges answer DNS for the app's domains with a block, and the Edge
  checks the TLS server name of every flow, so the app cannot be reached by IP address either.
  No decryption and no certificate on the devices are needed.

## Web categories

**Web categories** blocks whole categories of sites from a public category list
([ADR-0022](../adr/0022-web-categories-ut1.md)).

- The Control Plane loads the list with `-categories-file` or `-categories-url`. Without a list
  the screen says so: selected categories are saved but not enforced.
- **Filter categories** finds a category; each shows how many domains it holds, and how many
  single pages, which are blocked only on inspected traffic.
- The Edge enforces categories on DNS and on the server name of every connection. The tenant's
  DNS allow list wins over a category.
- **Force SafeSearch** makes Google, Bing and DuckDuckGo return safe results and YouTube run in
  restricted mode, through DNS at the Edge. Connections that try to reach the search engines
  another way are reset ([ADR-0025](../adr/0025-safesearch.md)).

### Newly registered and unknown sites

Two risk categories, `newly-registered` and `unknown`, can be chosen like any other category in
**Web categories** (block) or in `web.categoryRules` (read-only):

- `newly-registered`: domains registered in the last 30 days. The Control Plane downloads the
  daily lists of newly registered domains from WhoisDS (`-nrd-url`). The free lists cover about
  the last 4 days; the Control Plane keeps up to 30 days as it downloads them.
- `unknown`: a domain in no category, not in the popular-site list (Chrome UX Report top 1
  million, via `github.com/zakird/crux-top-lists`, updated weekly, `-popular-url`) and not in a
  built-in list of infrastructure domains (operating systems, app stores, common CDNs and SaaS).
  A subdomain of a popular or categorised domain is known.

Until its lists are downloaded, a risk category matches nothing; the **Web categories** screen
says "Lists not downloaded yet". Only the leader Control Plane downloads the lists; they are
stored in the database as hashes and every replica reads them from there. OpenSASE ships no list
data. The operator chooses the sources and must accept their terms: WhoisDS states the free lists
may be used commercially, but its terms of use forbid redistribution; the CrUX derived list has
no stated licence. Check the terms before using them in production, or point the flags at a
source you have a licence for.

The following are never `unknown`:

- names in the tenant's DNS allow list;
- private app names;
- conditional forwarder zones;
- CNAME targets (CDN host names);
- when a tenant uses `unknown`, the Control Plane, Edge and identity provider host names (added
  to the snapshot automatically).

Categories are enforced on the destination of every connection, not only on DNS:

- DNS answers (the queried name and CNAME targets);
- TLS server name, HTTP `Host`, and the server name in the QUIC Initial packet (HTTP/3), read
  without TLS inspection;
- other protocols and ports: the name the device resolved for that address;
- list entries that are IP addresses block every connection to that address;
- a web connection (TCP 80 or 443, UDP 443) that carries no name and goes to a public address
  the device never resolved counts as `unknown`, unless an admin allow rule with those
  destination addresses (CIDRs) in **Policy** allowed it; on other ports such a connection gets
  no category (calls, games and peer-to-peer use addresses learnt elsewhere); private, CGNAT
  and tunnel addresses are never `unknown`.

The rule ID recorded is `cat:<category>`, for example `cat:unknown`.

## Web inspection

**Web inspection** turns on TLS inspection at the Edge for the tenant's devices
([ADR-0018](../adr/0018-tls-inspection.md)).

### Before you turn it on

!!! warning "Install the tenant inspection root first"
    Click **Inspection root** and install that certificate as a trusted root on every device of the
    tenant (MDM or the system certificate store). Devices that do not trust it cannot open inspected
    sites. The root is per tenant; its private key stays on the Control Plane.

### Settings

| Setting | What it does |
|---|---|
| **Inspect TLS** | The Edge terminates TLS with a certificate from the tenant's inspection root and checks every request. QUIC is refused, so browsers use TCP. IPv6 web traffic is inspected only on Edges started with `-inspect-ipv6`; elsewhere it is refused and browsers use IPv4. |
| **Block Encrypted Client Hello** | Removes ECH from DNS answers, so the Edge sees the real server name ([ADR-0030](../adr/0030-ech-and-http3.md)). |
| **Never decrypt** | One domain per line (`*.bank.example`). Use it for certificate-pinned apps, banking and health sites. These connections are spliced untouched. |
| **URL rules** | Domains, path prefixes, methods and an action (`allow`, `block`, `readonly` or `isolate`). Matched in order on each request; the first match decides; no match allows. Paths are normalised and case-insensitive, so encoding tricks do not bypass a rule. |
| **Request headers** | Headers set on every request to a matching host, replacing what the client sent, for example to restrict a SaaS login to the company's own tenant. |
| **Data loss prevention** | Rules that scan uploads, and file downloads where enabled. See below. |
| **Scan uploads / file downloads for malware** | ClamAV on the Edge, up to 20 MiB. Downloads cover attachments and file types such as archives, executables and documents; web pages and streamed media are not held back. **Block what cannot be scanned** also blocks files over 20 MiB, partial downloads, and everything while no scanner is reachable ([ADR-0020](../adr/0020-malware-scanning.md)). |

### Read-only browsing

Read-only browsing lets users read chosen sites but not send anything to them
([ADR-0057](../adr/0057-remote-browser-isolation.md)). On a read-only site, the Edge lets
through only GET, HEAD and OPTIONS requests without a body. Form posts, logins, uploads, other
methods and WebSocket get a page that explains read-only mode. File downloads are blocked
whatever their type: attachments, and files opened as a page (an archive, an executable, a
PDF). What the page loads for itself (scripts, images, media, fonts, JSON and XML data,
WebAssembly, streaming manifests) passes; other content fetched by scripts, such as
`application/octet-stream`, is blocked.

Read-only is an outcome, like allow and block:

| Where | How |
|---|---|
| **URL rules** | Set the action of a rule to `readonly`. The rule's domains are read-only; rules are still checked in order, and the first one that matches a request decides. A `readonly` rule for a domain also makes that domain read-only on connections the Edge cannot inspect. |
| **Read-only categories** | Web categories from the **Web categories** page (`web.categoryRules` with action `readonly`). A category you block stays blocked (block wins). A URL rule for a whole host (no paths, no methods) decides before its category: an `allow` rule exempts that host from a read-only category. DNS allow domains do not exempt a site. |
| **Allow sites that cannot be inspected** | `web.failOpenUninspected`, off by default: a read-only site the Edge cannot inspect is blocked, for example a site in **Never decrypt**, a connection without a server name, TLS on a port other than 443, or any UDP traffic (QUIC on another port included). When on, it passes without restrictions and the flow is recorded with rule `readonly:uninspected`. The setting covers every outcome that needs inspection. |

!!! warning "Read-only browsing is not browser isolation"
    Pages still run on the device, so it does not protect against browser exploits that run
    when a page loads. Data can still leave in URLs of GET requests. The Edge knows a site
    by the server name and by the device's DNS lookups through the Edge: traffic to a hard-coded
    address with no server name is not seen as read-only.

Read-only categories apply once the Edge has the category list; until then only `readonly`
URL rules apply. Open connections keep the policy they started with.

Read-only browsing needs **Inspect TLS**; the Control Plane refuses a policy with a `readonly`
rule or a read-only category when inspection is off, and a `readonly` rule whose domain is also
in **Never decrypt**. `unknown` and `newly-registered` can be read-only like other categories.

Rule IDs recorded are `readonly:url:<rule id>`, `readonly:cat:<category>`,
`readonly:download` and `readonly:uninspected`; they appear under **Security events** and in
flows like the other web rules.

### Browser isolation

Browser isolation opens chosen sites in a disposable remote browser
([ADR-0059](../adr/0059-pixel-streaming-browser-isolation.md)). The user's browser shows a
viewer page from the Edge with a live video of the site, and the user's clicks, scrolling and
typing are sent to the remote browser. The site's code, scripts and files never reach the
device. Uploads, printing and copying text out of the page are off; pasting text into it works.
Downloads are off unless you allow safe copies of files.

It needs an [isolation node](../operations/isolation-nodes.md), run by whoever operates the
deployment. Isolation is an outcome, like read-only:

| Where | How |
|---|---|
| **URL rules** | Set the action of a rule to `isolate`. A visit to the rule's domains opens the viewer. |
| **Isolated categories** | Web categories on the **Browser isolation** card (`web.categoryRules` with action `isolate`), for example `newly-registered` and `unknown`. Among categories, block wins over isolate, and isolate over read-only. A URL rule for the whole host decides before its category. |
| **Allow sites that cannot be inspected** | The same `web.failOpenUninspected` setting as read-only. Off by default: an isolated site the Edge cannot inspect is blocked (rule `isolate:uninspected`). |
| **Allow safe copies of files** | `web.isolation.downloads`, off by default (`off`). When set to `safe-copy`, users can download a rebuilt PDF of supported files from isolated sites. See below. |

The **Browser isolation** card says whether isolation can be used. The admin portal refuses the
`isolate` action with the reason when no isolation node is available for the tenant, or when
**Inspect TLS** is off. The Control Plane refuses such a policy as well. The card also shows
open sessions and how many devices run a client older than 1.1.0. Those devices get a block
instead of the viewer.

Only the first page load opens the viewer. The site's other requests from the device (images,
scripts, API calls) get 403, so nothing from the site runs there. The viewer also clears what
the browser had stored for the site. The remote browser's own requests go through the
tenant's policy as if the device made them: URL rules, categories, DNS filtering and DLP
apply, a blocked site stays blocked, and `readonly` and `isolate` act as allow inside it.
Private addresses, internal names and private apps cannot be reached from a session.

A session ends when the user closes the tab, after 5 minutes without input, or after
60 minutes. Each device may have two isolated pages open. When every isolation node is full, the
viewer says *No isolation capacity right now* and the flow is recorded with rule
`isolate:no-capacity`.

Flows record the visit with rule `isolate:url:<rule id>` or `isolate:cat:<category>`. The
remote browser's requests appear with **Where** `isolation`.

#### Safe copies of files

When **Allow safe copies of files** (`web.isolation.downloads: "safe-copy"`) is on, users can
take PDF, PNG, JPEG, GIF and WebP files out of an isolated site, up to 20 MiB and 100 pages
([ADR-0073](../adr/0073-safe-copy-of-isolated-downloads.md)). The Edge captures the file,
converts each page into an image on an isolation node, and rebuilds a new PDF. The original
file never reaches the device.

When a supported file arrives, the viewer bar shows its name and **Get a safe copy**. The user
clicks **Get a safe copy** and the browser downloads the new PDF. Because the copy contains
only page images, selectable text, links and digital signatures are lost, and screen readers
cannot read the text.

Security checks still apply before the Edge offers a file:

- A file that malware scanning refused or could not check is never offered.
- DLP download rules apply to the file.
- Read-only sites give no files.
- Office files, programs, archives and password-protected files are refused with a message in
  the viewer bar.

Flows record each safe copy with rule `isolate:safe-copy` and **Where** `isolation`. The record
includes the file's type, size, SHA-256 and outcome, but not its name.

Safe copies are off by default. Turning the setting on needs **Inspect TLS** and at least one
connected isolation node running the
[converter image](../operations/isolation-nodes.md#converter-image-for-safe-copies).

!!! note "Read-only browsing or isolation"
    Read-only browsing keeps the site on the device but stops anything from being sent to it.
    Isolation keeps the site off the device but lets the user use it. Isolation costs an
    isolation node (about 1 vCPU and 1 GB per open page) and some bandwidth (up to about
    2.5 Mbit/s while the page moves).

### Data loss prevention rules

**Add DLP rule** creates a rule with the following settings:

| Setting | Description |
|---|---|
| **Detectors** | Built-in detectors `credit-card`, `iban`, `private-key`, `it-tax-code` and `email`. Card numbers, IBANs and tax codes are checksum-validated. |
| **Custom patterns** | Regular expressions, one per line (at most 20). |
| **Datasets** | Exact values or protected documents uploaded with `opensasectl dlp-dataset put`. Only their hashes are stored ([ADR-0029](../adr/0029-dlp-exact-data-match.md)). |
| **Domains** | Where the rule applies; empty means every inspected host. |
| **Matches needed** | Minimum matches required before the rule fires. |
| **Options** | **Log**, **Also scan file downloads**, and **Block bodies that cannot be scanned** (too large or compressed). |

The scanner reads up to 8 MiB per body, including the text inside Office documents, PDF files
and ZIP archives ([ADR-0021](../adr/0021-dlp-documents-downloads.md),
[ADR-0024](../adr/0024-dlp-legacy-office-ocr.md)). Matches are recorded, never the data.

### AI agent tools (MCP)

OpenSASE records which tools AI agents call on remote Model Context Protocol (MCP) servers over
HTTPS or HTTP (ADR-0069). This lets you see which servers and tools agents use across the tenant
before deciding what to allow or block.

Web inspection (**Inspect TLS**) must be on. The Control Plane refuses a policy with `web.mcp`
when `web.inspect` is off, or when a server domain is also in **Never decrypt**.

There is no portal editor for MCP rules yet. Set `web.mcp` in the tenant policy with the policy
API, or export the policy with `opensasectl policy get -tenant ID`, edit the JSON and upload it
with `opensasectl policy set -tenant ID -f policy.json`.

```json
{
  "web": {
    "inspect": true,
    "mcp": [
      {
        "id": "docs-mcp",
        "domains": ["mcp.example.com"],
        "pathPrefixes": ["/mcp"],
        "mode": "log",
        "default": "block",
        "tools": [
          {
            "id": "no-secrets",
            "names": ["get_secret"],
            "action": "block"
          },
          {
            "id": "read-only",
            "names": ["get_*", "list_*"],
            "action": "allow"
          }
        ]
      }
    ]
  }
}
```

Servers are matched in order by domain and optional `pathPrefixes`; empty `pathPrefixes` matches
every path. Within a server, `tools` rules are checked in order and the first matching rule
decides. Each name in `names` is an exact case-sensitive tool name or a prefix ending in `*`.
Tools that match no rule count as blocked unless `default` is set to `allow`.

Only `mode` `"log"` is available in this release; the Control Plane refuses `"enforce"` for now.
In log mode nothing is blocked. Every call goes through as normal, and the flow record says
whether the rule would allow or block it.

To see the results, run `opensasectl mcp -tenant ID`. It lists the MCP servers and tool names
found in the newest 10,000 flow records. Servers that are not listed in `web.mcp` are recorded
too when the agent sends the `MCP-Protocol-Version` header; older agents that omit that header
may be missed unless their server is in the policy.

Tool names are recorded, while tool arguments, tool results and resource addresses are never
recorded.

Some MCP traffic is not seen by the Edge:

- local MCP servers running on the device itself (for example over standard input/output or
  loopback);
- sites in **Never decrypt** (`web.bypass`);
- traffic on ports other than 80 and 443;
- private apps reached through a Connector;
- agents running in a provider's cloud rather than on a device behind OpenSASE.

## Default policy for new tenants

A new tenant starts with the policy below. Existing tenants are not changed. An admin edits it
like any policy.

| Part | Default |
|---|---|
| Firewall default action | block |
| default-dns | allow UDP and TCP 53 (answered by the Edge resolver) |
| default-web-tcp | allow TCP 80, 443 |
| default-web-quic | allow UDP 443 |
| default-email | allow TCP 465, 587, 993 |
| default-calls | allow UDP 3478-3481, 19302 |
| default-ntp | allow UDP 123 |
| Users' own rules | not allowed |
| DNS | queries to other resolvers redirected to the Edge resolver |
| Web | inspection off; ECH removed from DNS answers |
| Categories blocked | `newly-registered`, `unknown` |

To open another service (for example SSH or a VPN), add an allow rule in Policy.

## Where to see the results

Blocks and detections from all three screens appear under **Security events**, and every flow
under **Activity**. See [Activity, events and audit](activity.md).

**See also:** [Policy editor](policy.md), [Security events](activity.md#security-events), and [Certificates and PKI](../operations/certificates.md#web-inspection-cas).
