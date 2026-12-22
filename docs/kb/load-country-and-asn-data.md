# How to load country and ASN data for geo rules

Configure the Control Plane to download DB-IP Country Lite and ASN Lite databases so Edges can enforce country and ASN firewall rules and tag flow records by destination country.

**Who:** Operator (super-admin)
**Before you start:**

- Ensure the Control Plane host has outbound HTTPS access to the CSV download URLs (HTTPS only, public IP addresses only).
- Ensure the Control Plane has about 35 MB of free RAM for the parsed IPv4 and IPv6 range tables (roughly 30 MB of CSV input).
- Review the DB-IP Lite CC BY 4.0 licence requirement: OpenSASE keeps the attribution **"IP geolocation by DB-IP"** visible in the admin portal and documentation.

## Steps

1. Add `-geo-country-url` and/or `-geo-asn-url` to the `controlplane` command. Both flags accept `.csv` or `.csv.gz` files over HTTPS. Use `{month}` in the URL template to substitute the current UTC `YYYY-MM` automatically (if the current month returns HTTP `404`, the Control Plane falls back to the previous month):

    ```sh
    controlplane ... \
      -geo-country-url "https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz" \
      -geo-asn-url "https://download.db-ip.com/free/dbip-asn-lite-{month}.csv.gz"
    ```

    When both flags are empty, the feature is off and country/ASN conditions fail open (do not match).

2. Restart the Control Plane. Each Control Plane replica downloads the configured files on startup and refreshes them weekly (retrying every hour if a refresh fails, while keeping the previous data in memory).

3. No extra flags are needed on Edges. Each Edge computes the union of countries and ASNs referenced by its tenants' policies and fetches only those ranges from the Control Plane (`GET /v1/edge/geo?countries=...&asns=...` with ETag caching).

!!! note "Accuracy limits"
    Free IP geolocation databases can map anycast CDNs and VPN providers to the provider's registration country instead of the physical server location.

## Check that it works

1. Check the Control Plane logs for `geo country data loaded` and `geo asn data loaded` (with the `ranges` count).
2. Check the data age via the Control Plane status API (`GET /v1/admin/status`, field `geoDataAgeSeconds`) or Prometheus `/metrics`:

    ```sh
    curl -s http://127.0.0.1:9090/metrics | grep opensase_cp_geo_data_age_seconds
    ```

    A non-negative number of seconds confirms the database is loaded (`-1` means not loaded or disabled).

3. Test a country or ASN firewall rule in the admin portal under **Policy test** (or send traffic through an Edge and check the destination country tag in **Activity**).

## If something goes wrong

- **`geoDataAgeSeconds` and `opensase_cp_geo_data_age_seconds` stay `-1`:** Check Control Plane logs for `geo country download failed` or `geo asn download failed`. The URL must use `https://` and resolve to a public IP address.
- **Download returns HTTP `404` on the first day of the month:** If you used `{month}`, the Control Plane automatically falls back to the previous month. If you hard-coded a month, replace it with `{month}`.
- **Country or ASN rules do not block traffic:** Confirm the Edge can reach the Control Plane (`GET /v1/edge/geo`). If geo data is not loaded yet, country and ASN conditions fail open.

## Related

- [How to monitor OpenSASE with Prometheus and Grafana](monitor-with-prometheus.md)
- [ADR-0044: Country and ASN rules](../adr/0044-geo-asn-criteria.md)
- [Deployment status](../admin/status.md)
