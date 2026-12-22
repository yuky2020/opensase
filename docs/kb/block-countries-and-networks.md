# How to block or allow traffic by country or ASN

Filter outbound traffic by destination country or autonomous system number (ASN) in tenant firewall rules.

**Who:** Tenant admin (role: `admin` or `policy-editor`) or Operator (super-admin)
**Before you start:**

- Your Control Plane operator must enable GeoIP/ASN data with `-geo-country-url` and `-geo-asn-url` on `controlplane` (DB-IP Country Lite and ASN Lite CSVs, refreshed weekly). If the data is not loaded, country and ASN conditions do not match (fail open).
- Look up the two-letter ISO 3166-1 alpha-2 country codes (for example `IT`, `US`, `DE`) or numeric ASNs (for example `13335`, `15169`) you want to match.

## Steps

=== "Portal"

    1. Open **Policy** in the navigation menu and stay on the **Form** tab.
    2. In **Tenant rules**, click **Add** (or edit an existing rule).
    3. Set **ID**, **Priority**, and **Action** (**Allow**, **Block**, or **Ask cloud**).
    4. Under **Match**, fill one or both fields:
        - **Countries:** comma-separated two-letter ISO codes, for example `IT, US, DE` (up to 300 per rule).
        - **ASNs:** comma-separated ASN numbers from `1` to `4294967295`, for example `13335, 15169` (up to 1000 per rule).
    5. Optionally check **Log matching flows** and click **Save** in the dialog.
    6. Click **Save** at the top of the **Policy** page.

=== "CLI"

    1. Export the current policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Add `countries` and/or `asns` inside `match` on a tenant rule:

        ```json
        {
          "id": "block-country-example",
          "source": "tenant",
          "priority": 80,
          "action": "block",
          "match": {
            "countries": ["XX"],
            "asns": [64512]
          },
          "log": true
        }
        ```

    3. Apply the policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

### How enforcement works on devices and Edges

- Only Edges and the Control Plane hold country and ASN lookup tables. Each Edge downloads only the ranges referenced by its tenants' policies.
- When a client device evaluates a rule with `countries` or `asns` and the rule's other conditions match, the device returns `ask` so the Edge or Control Plane decides the flow.
- The Control Plane tags stored flow records with the destination `country`, which appears in **Activity** and SIEM log exports.

!!! note "Attribution"
    IP geolocation by DB-IP. Country and ASN conditions are enforced by the Edge.

## Check that it works

1. Open [Policy test](test-a-policy.md), select a device, enter a **Destination IP** belonging to the target country or ASN, turn on **Evaluate as the Edge**, and click **Test**.
2. Confirm **Action** and **Rule ID** match your rule.
3. For live traffic, check **Activity** to see the rule verdict and destination country.

## If something goes wrong

- **Country or ASN rule never matches:** Ask your operator to verify that `controlplane` is running with `-geo-country-url` and `-geo-asn-url` and that `geoDataAgeSeconds` in `GET /v1/admin/status` (or the `opensase_cp_geo_data_age_seconds` metric) is not `-1`.
- **Validation error on country code or ASN:** Country codes must be two uppercase ASCII letters (max 300); ASNs must be integers from `1` to `4294967295` without the `AS` prefix (max 1000).
- **Unexpected country for a CDN or VPN IP:** Free IP geolocation databases map anycast CDNs and VPN providers to the provider's registration country rather than the service's local PoP.

## Related

- [How to write firewall rules](write-firewall-rules.md)
- [How to test a policy](test-a-policy.md)
- [ADR-0044: Firewall rules by country and ASN](../adr/0044-geo-asn-criteria.md)
