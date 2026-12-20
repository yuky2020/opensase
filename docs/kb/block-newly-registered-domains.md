# How to block or restrict newly registered and unknown domains

Block, or make read-only, sites on domains registered in the last 30 days and domains that no
list knows. Phishing and malware often use such domains for a few days before any list catches
them. To let users open them without the site running on their device, isolate the categories
instead (see [How to open risky sites in an isolated browser](isolate-risky-sites.md)).

**Who:** Tenant admin (role: `admin` or `policy-editor`); operator for the list sources
**Before you start:**

- Know the two risk categories:
    - `newly-registered`: domains registered in the last 30 days, from the daily WhoisDS lists the
      Control Plane downloads (`-nrd-url`). The free lists cover about the last 4 days; the
      Control Plane keeps up to 30 days as it downloads them.
    - `unknown`: a domain in no category, not in the popular-site list (`-popular-url`) and not in
      the built-in list of infrastructure domains. A subdomain of a popular or categorised domain
      is known.
- Operators: OpenSASE ships no list data. Check the terms of the list sources before using them
  in production ([Web security](../admin/web-security.md#newly-registered-and-unknown-sites)).
- To make them read-only instead of blocking them, TLS inspection must be on (see
  [How to turn on TLS inspection](turn-on-tls-inspection.md)).

## Steps

=== "Portal"

    1. Open **Web categories** in the navigation menu.
    2. Check that the risk categories do not say "Lists not downloaded yet". Until the lists are
       downloaded, a risk category matches nothing.
    3. To block them, select `newly-registered` and `unknown` like any other category, then click
       **Save**.
    4. To make them read-only instead, open **Web inspection** and add `newly-registered` and
       `unknown` under **Read-only categories**, one per line, then click **Save** in the top
       action bar.
    5. Add any domain your company uses that would count as unknown (a new partner portal, an
       internal service on a public domain) to the DNS allow list: names in the tenant's DNS
       allow list are never `unknown`.

=== "CLI"

    1. Download the current tenant policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. To block them, add the names to `categories`. To make them read-only, add them to
       `web.categoryRules` with action `readonly` (and `web.inspect: true`):

        ```json
        {
          "categories": ["newly-registered"],
          "web": {
            "inspect": true,
            "categoryRules": [{ "category": "unknown", "action": "readonly" }]
          }
        }
        ```

    3. Upload the updated policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

## Check it worked

1. On an enrolled device, open a domain registered in the last few days: the browser shows
   **Access blocked**, or, for read-only, the page loads but forms are refused.
2. In **Activity**, blocked flows carry the rule `cat:newly-registered` or `cat:unknown`;
   read-only refusals carry `readonly:cat:newly-registered` or `readonly:cat:unknown`.

## If it does not work

- **Nothing is blocked:** the **Web categories** screen says "Lists not downloaded yet". Only the
  leader Control Plane downloads the lists; check its logs and the `-nrd-url` and `-popular-url`
  flags.
- **A company site is blocked as `unknown`:** add it to the DNS allow list. Private app names,
  conditional forwarder zones and the Control Plane, Edge and identity provider host names are
  never `unknown`.
- **An app that connects to an address with no name is blocked:** a web connection (TCP 80 or
  443, UDP 443) to a public address the device never resolved counts as `unknown`. Allow those
  destination addresses with an admin allow rule in **Policy**.

**See also:** [Web security](../admin/web-security.md#newly-registered-and-unknown-sites), [How to let users read risky sites without sending data to them](browse-risky-sites-read-only.md), [How to open risky sites in an isolated browser](isolate-risky-sites.md), [How to filter DNS and web categories](filter-dns-and-web-categories.md).
