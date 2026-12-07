# ADR-0044: Firewall rules by country and ASN

Status: Accepted (2026-12-07). Tracks issue #103. Contract changes approved by the lead
(`pkg/policy/types.go` and `pkg/api/types.go`).

## Context

Blocking or allowing destinations by country or network owner (ASN) is a standard firewall
control. Today OpenSASE firewall rules (`policy.Match` in `pkg/policy/types.go`) match only
addresses (`CIDRs`), ports, protocols, domains, apps, and networks. Tenants cannot express
country or ASN rules without maintaining large CIDR lists by hand.

## Decision

- **Geolocation and ASN data.** The Control Plane downloads the DB-IP "IP to Country Lite" and
  "IP to ASN Lite" CSV files (CC BY 4.0, updated monthly, covering IPv4 and IPv6). Operator
  flags `-geo-country-url` and `-geo-asn-url` configure the URLs; when empty, the feature is
  off. The Control Plane refreshes both files weekly using the same HTTP client restrictions as
  blocklists (`publicListClient` in `internal/controlplane/lists.go`: HTTPS only, public
  addresses only, limited redirects) and keeps sorted IP range tables in memory. The admin
  portal and documentation display the required attribution: "IP geolocation by DB-IP".
- **Policy syntax.** Firewall rules gain two destination conditions on `Match`:
  - `Match.Countries`: list of upper-case ISO 3166-1 alpha-2 country codes.
  - `Match.ASNs`: list of autonomous system numbers.
  Both match the flow's destination address (`Flow.DstIP`). `policy.Compile` validates country
  codes and ASN numbers.
- **Contract changes (need the lead's approval):**
  - `pkg/policy/types.go`: add `Countries []string` and `ASNs []uint32` to `Match`.
  - `pkg/api/types.go`: add `Country string` to `FlowRecord`.
- **Enforcement at the Edge only.** Following the web categories model (ADR-0022,
  `internal/edge/categories.go`), only Edges evaluate `Countries` and `ASNs`. Each Edge computes
  the union of countries and ASNs used by its devices' policies and fetches only those ranges
  from the Control Plane via `GET /v1/edge/geo?countries=..&asns=..` (Edge mTLS, with ETag
  revalidation), refreshing when the wanted set changes or periodically. Clients do not
  evaluate country or ASN conditions and leave them to the Edge decision, like other Edge-only
  conditions.
- **Missing data and visibility.** If geo or ASN data is not loaded yet, country and ASN
  conditions do not match (fail open, like web categories in `internal/edge/categories.go`).
  The portal shows the age of the loaded data.
- **Flow tagging.** When storing flow records, the Control Plane tags `FlowRecord.Country` with
  the destination country, following the same pattern as `FlowRecord.Categories` and
  `FlowRecord.SaaSApp` (values sent by devices or Edges are ignored). Flow logs and SIEM log
  export (ADR-0042) include `Country`.
- **Portal and CLI.** The portal rule editor adds a country picker and an ASN list field.
  `opensasectl` needs no change beyond accepting the new fields in policy JSON.

## Consequences

- **Licence attribution.** The CC BY 4.0 licence requires keeping the "IP geolocation by DB-IP"
  attribution visible in the portal and docs. The CSV files are downloaded at run time and are
  never committed to the repository.
- **Memory.** Roughly 30 MB of CSV data parses into about 35 MB of sorted range tables (measured with the December 2026 files: 0.3 s to parse, about 80 ns per lookup) in the
  Control Plane. Each Edge holds only the ranges referenced by its tenants' policies.
- **Accuracy limits.** Free IP geolocation databases have known inaccuracies. Anycast CDNs and
  VPN providers often map to the provider's registration country rather than where a service
  operates.
- **Backward compatibility.** The new fields on `Match` and `FlowRecord` are additive; older
  Clients ignore them.

## Not decided here

- Matching on the source country of connecting Clients.
- Routing or selecting per-country Edge egress.
