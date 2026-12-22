# Firewall (FWaaS)

The firewall decides which connections may pass. It runs twice with the same rules: on the device,
and at the Edge, where the user cannot change it. Step by step:
[Write firewall rules](../kb/write-firewall-rules.md).

## What it does

- **Rules** by user, group, app, network type, protocol, port, address, domain, country and device
  posture ([all conditions](policy-engine.md#match-conditions)).
- **Hostname check.** The Edge reads the server name of each connection and applies the domain rules
  to it, also when the name was not resolved through the Edge.
- **DNS filtering** with blocklists and categories. Plain DNS to other servers, DNS over TLS and
  known DNS-over-HTTPS services are blocked ([DNS security](../operations/dns-security.md)).
- **Intrusion prevention** with Suricata, on or off for each tenant
  ([Edge](edge.md#intrusion-prevention-suricata)).
- **Exit address.** Traffic leaves from the Edge's address, from a dedicated address of the tenant
  ([guide](../kb/use-dedicated-egress-addresses.md)), or through a Connector or site
  ([ADR-0060](../adr/0060-forwarding-control.md)).
- **Private networks** are closed by default: devices cannot reach the operator's own network
  through the Edge.
- **Records** of each decision, shown under **Activity**.

## Country and ASN rules

Firewall rules may match on destination country (`match.countries`, ISO 3166-1 alpha-2 upper-case codes, up to 300 per rule) and destination autonomous system number (`match.asns`, 32-bit integers `1..4294967295`, up to 1000 per rule) for both IPv4 and IPv6 traffic (ADR-0044).

### Data source and licence attribution
- OpenSASE uses the [DB-IP](https://db-ip.com) IP to Country Lite and IP to ASN Lite CSV datasets, released under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- **Attribution:** IP geolocation by DB-IP.
- Databases are downloaded at runtime by the Control Plane and are never committed to the repository or bundled into container images.

### Control Plane configuration
Both flags are optional independently and default to empty (feature off):

- `-geo-country-url`: e.g. `https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz`
- `-geo-asn-url`: e.g. `https://download.db-ip.com/free/dbip-asn-lite-{month}.csv.gz`

Any `{month}` placeholder is replaced with the current `YYYY-MM` (UTC); if that download returns HTTP 404 (for example, at the start of a new month before DB-IP publishes the new file), the Control Plane automatically retries the previous month. Each Control Plane replica downloads the configured files on startup and refreshes them every 7 days over HTTPS using the public-address-only HTTP client. When a refresh fails, the previously loaded dataset remains active and a warning is logged.

When country data is loaded, the Control Plane also populates `FlowRecord.Country` on recorded flows. Operators can monitor dataset freshness via `AdminStatus.GeoDataAgeSec` and the Prometheus gauge `opensase_cp_geo_data_age_seconds` (age of the older loaded file, or `-1` when disabled or not yet loaded).

### Where rules are evaluated
- **Edge:** Each Edge computes the union of country codes and ASNs referenced by its devices' compiled policies and fetches only that subset from the Control Plane via `GET /v1/edge/geo` (authenticated with the Edge mTLS certificate, using `ETag`/`If-None-Match` revalidation on wanted-set changes and every 6 hours). Flows are evaluated locally against the cached subset with no per-flow round trip. Before the subset for the current wanted set is loaded, matching rules return `ask` so the existing cloud decision path evaluates them on the Control Plane.
- **Control Plane:** The `/v1/decide` and policy-test endpoints resolve destination country and ASN directly against the full in-memory database before evaluating rules, overwriting any client-supplied values.
- **Devices:** Clients do not download geolocation databases; when a rule with country or ASN criteria would otherwise match on a device, the evaluator answers `ask` so the Edge or Control Plane decides.

### Fail open and accuracy limits
- **Fail open without data:** When the feature is disabled or no geolocation dataset has been loaded yet, country and ASN conditions never match (fail open), and the Control Plane does not block traffic solely because geo data is unavailable.
- **Accuracy limits:** Free IP geolocation databases map IP ranges with imperfect accuracy, especially around recent allocations and mobile/ISP pools. Anycast CDNs, cloud providers, and VPN services often map to the operator's registration country rather than the user's or origin server's physical location; country and ASN rules should therefore be treated as coarse policy controls rather than strict geographic boundaries.
