# Risk categories and the default tenant policy — design

Status: approved by the lead (2026-12-15), with enforcement on the destination added. The lead confirmed blocking `unknown` at DNS in the default policy.
Builds on: read-only browsing as an outcome (`feat/rbi-readonly`, PR #132), ADR-0022 (web
categories), issue #63 (blocklists from URLs), ADR-0057 (browser isolation, later).

## Intent

Two web categories that catch what no category list names yet, and a starting policy for new
tenants that is safe and works out of the box.

- **newly-registered**: domains registered in the last 30 days. Phishing and malware sites are
  usually days old, before any blocklist knows them.
- **unknown**: domains in no category and not among the popular sites. Rare, never-classified
  sites are where new threats live; popular uncategorised sites (shops, councils, suppliers)
  are not.

Both are ordinary categories: the admin gives them an outcome like any other category (block,
read-only now; isolate once the isolation node exists). The default policy blocks both.

Today a new tenant has no policy and the zero policy blocks everything. The new default lets a
tenant start working: web, DNS and the common services pass, the rest is blocked, and the
admin adjusts from there.

## Goals

- `newly-registered` and `unknown` usable wherever a category name is: `Snapshot.Categories`
  (block, enforced on DNS and on the SNI/Host like today) and `web.categoryRules` (read-only).
- The Control Plane downloads the data daily; the Edge needs no new download path.
- A new tenant gets the default policy below, stored as its tenant policy and editable.
- Admin console: both categories appear on the categories page with a short explanation.

## Non-goals

- Browser isolation (`isolate`), which stays reserved: separate project (pixel streaming).
- WHOIS/RDAP lookups: the lead chose lists only, so no visited domain leaves the Control Plane.
- Changing the policy of existing tenants.
- Domain reputation scores, typosquatting detection, a paid feed.

## Anti-goals

- Breaking ordinary browsing: a popular uncategorised site must never count as `unknown`.
- Shipping or redistributing list data with OpenSASE: each Control Plane downloads the lists
  itself, from URLs its operator can change (licences below).
- Turning `unknown` on when no data is loaded: a domain is `unknown` only when the Control
  Plane has the data to say so (otherwise every site would be blocked).

## Constraints

- Contract `pkg/policy/types.go`: no field changes. `newly-registered` and `unknown` stop being
  refused as reserved names (that list lives in `pkg/policy/readonly.go`, not the contract);
  `isolate` stays reserved.
- Contract `pkg/api/types.go`: no change expected; if the builder needs one, it needs the
  lead's approval first (`CONTRACT-CHANGE-REQUEST`).
- Only stdlib crypto, `log/slog`, `context.Context`, table-driven tests, `-race` clean.
- The Edge memory budget (ADR-0037): the `unknown` data must fit in tens of MB at most.

## Data sources

| Category | Source (default URL, operator-configurable) | Refresh | Notes |
|---|---|---|---|
| newly-registered | WhoisDS free daily list: `https://www.whoisds.com//whois-database/newly-registered-domains/<base64("YYYY-MM-DD.zip")>/nrd`, a zip with one domain per line | daily | The site offers about the last 4 days free. The Control Plane keeps every day it downloads and builds the category from the last 30 days it holds; after 30 days of uptime it is complete. |
| unknown (popular part) | CrUX top 1M origins: `https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz`, CSV `origin,rank` | monthly (check weekly) | Origins (`https://www.example.com`) are reduced to their registrable domain (public suffix list, `golang.org/x/net/publicsuffix`), so a popular site covers all its subdomains (`api.`, `mail.`, the apex). |
| unknown (infrastructure part) | A built-in list in the repository of domains that operating systems, browsers and common apps use in the background (update, push, telemetry, connectivity checks, major CDNs) | with releases | Maintained by the project (our own list, no licence question). The admin cannot edit it; DNS allow domains remain the per-tenant fix. |
| unknown (categorised part) | The loaded UT1 list (every category, black and white) plus `newly-registered` and the built-in lists | with them | No new download. |

**Licences (to state in the docs, not to settle here).** The WhoisDS page says the free list
"may be reused, including for commercial purposes, without a license"; its general terms of use
forbid redistributing its data. The CrUX top lists publish no licence (the data comes from
Google's public CrUX dataset). OpenSASE ships no data and redistributes none: each Control
Plane downloads the lists for its own Edges, like the URLhaus list today. The admin docs name
both sources, link their terms, and tell the operator to accept them; the URLs are settings so
an operator can point to a paid or self-hosted feed instead. The lead asks WhoisDS for written
clarification before 1.1 final.

## How it works

**Control Plane.**
- Two new downloaders next to the category and blocklist loops (`internal/controlplane`):
  newly-registered (daily) and popular sites (weekly check of the monthly list). Same HTTP
  client rules as blocklists (public addresses only, size limits, timeouts, ETag).
- The downloads run as leader-only jobs (`singletonJobs`, ADR-0033) and store their results in
  the shared Store, so every replica builds the same category and known set (same ETag); the
  30 days of NRD survive restarts and replica changes.
- `newly-registered` becomes a category in the DB served to Edges, like a blocklist category.
- `unknown` is served as one pseudo-category whose entries are the **known** set: the union
  of every UT1 category, the newly-registered category, the built-in lists and the popular
  hosts. The Edge treats `unknown` as "host and all its parents are absent from the known set".
  The Control Plane builds the known set once per change of any input, not per request.
- The known set is served only when both UT1 and the popular list are loaded. Without it, an
  Edge that wants `unknown` has nothing to match and `unknown` never applies (anti-goal 3).
- Validation: the two names are valid category names (block and read-only) once the feature
  ships; `isolate` stays refused.

**Edge.**
- `newly-registered`: no change beyond fetching it when a policy names it.
- `unknown`: wherever the Edge looks up a category (DNS answer, SNI/Host, read-only), a policy
  that names `unknown` matches a host that is not in the known set. Precedence is unchanged:
  DNS allow domains exempt a host (the admin's fix for a false positive), blocked categories
  win over read-only, URL rules decide before categories.
- Bare IP addresses and names without a dot are never `unknown`.
- Names the tenant itself defines are never `unknown`: the tenant zone and its records,
  private app hostnames (ZTNA), forwarder zones, and the Control Plane, Edge and identity
  provider hosts. The Edge checks the first three itself before `unknown`; the Control Plane
  adds its own host, the Edge hosts and the tenant's identity provider hosts to the DNS allow
  domains of the snapshot it builds (not to the stored tenant policy).
- On DNS, `unknown` applies to the queried name only, not to CNAME targets: CDN targets
  (`*.edgekey.net`, `*.cloudfront.net`, ...) are rarely in the popular list. Other categories
  keep checking CNAME targets as today.
- A tenant's custom lists do not count as known: the known set is shared by all tenants. A
  tenant fixes a false positive with DNS allow domains.

**Enforcement on the destination, not only on DNS.** The lead's rule: the Edge sees all
traffic, so a category's outcome applies to where a flow goes, whatever the device resolved.
This holds for every category (blocked, read-only, `unknown`, `newly-registered`):

- **A name for every flow.** TCP (any port): the SNI or Host of the first bytes, as today.
  UDP 443: the SNI of the QUIC Initial packet, which anyone can decrypt with the version's
  public keys (RFC 9001 §5.2); the Edge reads it without TLS inspection, reassembling the
  ClientHello across the first Initial packets. Otherwise: the name the device resolved
  through the Edge (DNS snooping, per device). The category outcome is applied to that name on
  the first packet (or the first bytes), for every protocol and port.
- **Addresses in the lists.** Category entries that are IP addresses (UT1 and URLhaus have
  them) are matched against the destination address of every flow, exactly (no parents).
- **A flow with no name at all to a public address** (no SNI or Host, never resolved by the
  device): on web ports (TCP 80/443, UDP 443) it counts as `unknown`, so a policy that names
  `unknown` applies its outcome to it; on other ports the firewall decides (call audio and
  video, games and P2P use addresses learned elsewhere).
- **ECH.** The default policy sets `web.blockECH`, so the Edge strips ECH from DNS answers and
  the SNI stays readable.
- **No Edge-wide IP-to-name map.** A CDN address serves thousands of sites; blocking an
  address because one blocked site uses it would block the clean ones too. Only the device's
  own lookups and the wire name count.

**Default policy for new tenants.** When the Control Plane creates a tenant, it stores this
tenant policy (the admin edits it like any other):

- Firewall: `defaultAction: block`, `allowUserRules: false`, `lockdown: false`, rules (allow,
  logged off):
  - web: TCP 80 and 443, UDP 443
  - DNS: the default policy sets `dns.redirectQueries: true`, so every plain DNS query goes
    to the Edge resolver; no firewall rule opens port 53 to other resolvers. Known
    DNS-over-HTTPS resolvers stay blocked by SNI as today (`RuleDNSBypass`).
  - email: TCP 465, 587, 993
  - calls: UDP 3478–3481 and 19302
  - time: UDP 123
- DNS: no extra lists.
- Web: inspection off, `blockECH: true`.
- Categories blocked: `newly-registered`, `unknown`. All other categories allowed.

The rule IDs start with `default-` so the admin can tell them apart.

**Admin console.** The categories page lists both categories with a sentence each, their data
date, and a warning when their data is not loaded yet. No other UI change.

## Approaches considered

- **Data**: lists (chosen by the lead) vs RDAP on first visit (privacy cost: every new domain
  is sent to a registry) vs both.
- **unknown**: "not categorised and not popular" (chosen by the lead) vs "not categorised"
  (blocks most of the web by default) vs "never seen by this tenant" (everything unknown at
  first).
- **Where unknown is computed**: a known set built by the Control Plane (chosen: one place,
  Edges download one more category) vs every Edge loading all categories (more memory on every
  Edge, more traffic).

## Calls I made (check these)

1. 30-day window for newly-registered, built up from what the Control Plane downloads.
2. The known set is a sorted hash set like the other categories (8 bytes per entry; with
   popular sites reduced to registrable domains, roughly 30–50 MB for UT1 plus the popular and
   infrastructure lists; an Edge briefly holds two copies while it swaps them). A compact filter (a few bits per entry, small false
   positive rate) is a later optimisation; a false positive there would let a rare domain pass
   as known.
3. `unknown` and `newly-registered` are blocked at DNS in the default policy, which also stops
   their subdomains (same as other categories).
4. Default firewall: `allowUserRules: false` (users cannot add their own rules until the admin
   allows it).
5. Existing tenants are untouched; there is no "reset to default" button in this project.
6. Popular sites cover their whole registrable domain; a built-in infrastructure list covers
   background hosts of OSes and common apps.
7. Tenant-defined names (tenant zone, private apps, forwarder zones, Control Plane, Edge,
   identity provider) are never `unknown`.
8. `unknown` is not applied to CNAME targets.
9. NRD and popular-list downloads are leader-only and stored in the shared Store.
10. The default policy turns on `dns.redirectQueries` and `web.blockECH`.
11. Nameless flows count as `unknown` only on web ports.

## Tests

- Category DB: known-set lookup (host, parent, bare IP, no-dot name), unknown absent when data
  is missing.
- Control Plane: NRD zip parsing, 30-day window across restarts, CrUX origin parsing, known
  set build, download limits; tenant creation stores the default policy; validation accepts the
  two names.
- Edge: DNS and SNI blocking for both categories, DNS allow exemption, read-only for `unknown`;
  QUIC Initial SNI (single and split ClientHello, other versions, garbage); category outcome
  on UDP and on non-web TCP by resolved name; IP entries; nameless web flows as `unknown`.
- e2e: a new tenant's device can browse and resolve; a domain in a test NRD list is blocked.

## Left to the builder

File layout, the on-disk format for kept NRD days, the exact refresh schedule within the
stated cadence, how the admin page shows data dates, and test fixtures.
