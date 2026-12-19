# How to let users read risky sites without sending data to them

Make chosen sites or web categories read-only: users can open and read them, but forms, logins,
uploads, WebSocket and file downloads are refused. Optionally, let users open such a site in an
isolated browser.

**Who:** Tenant admin (role: `admin` or `policy-editor`)
**Before you start:**

- Turn on TLS inspection and install the tenant inspection root on devices (see [How to turn on TLS inspection](turn-on-tls-inspection.md)). The Control Plane refuses a policy with read-only sites while inspection is off.
- For read-only categories, check the category names on the **Web categories** page (see [How to filter DNS and web categories](filter-dns-and-web-categories.md)).

!!! warning "Read-only browsing is not browser isolation"
    Pages still run on the device, so read-only browsing does not stop browser exploits that run
    when a page loads. Data can still leave in the URLs of GET requests. For pages that must not
    run on the device at all, see [Open read-only sites in an isolated browser](#open-read-only-sites-in-an-isolated-browser).

## Steps

=== "Portal"

    1. Open **Web inspection** in the navigation menu and make sure **Inspect TLS** is on.
    2. To make one site read-only, click **Add rule** under **URL rules**, enter an **ID** (for
       example `ro-forum`), the **Domains** (for example `forum.example`) and the action
       `readonly`, then click **Save** in the dialog.
    3. To make whole categories read-only, find **Read-only browsing** and enter the category
       names under **Read-only categories**, one per line (for example `gambling` or `unknown`).
    4. Leave **Allow sites that cannot be inspected** off unless you have a reason: when it is
       off, a read-only site the Edge cannot inspect (a site in **Never decrypt**, a connection
       without a server name, TLS on a port other than 443, QUIC) is blocked.
    5. To exempt one host from a read-only category, add a URL rule for the whole host (no paths,
       no methods) with action `allow`. URL rules are checked in order, and a host rule decides
       before its category.
    6. Click **Save** in the top action bar.

=== "CLI"

    1. Download the current tenant policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Add the read-only settings inside `web`:

        ```json
        {
          "web": {
            "inspect": true,
            "rules": [
              { "id": "forum-ok", "domains": ["support.forum.example"], "action": "allow" },
              { "id": "ro-forum", "domains": ["*.forum.example"], "action": "readonly" }
            ],
            "categoryRules": [
              { "category": "gambling", "action": "readonly" },
              { "category": "unknown", "action": "readonly" }
            ],
            "failOpenUninspected": false
          }
        }
        ```

    3. Upload the updated policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

A category you also block in **Web categories** stays blocked: block wins over read-only.

## Check it worked

1. On an enrolled device, open a read-only site: pages load as usual.
2. Submit a form or download a file there: the browser shows **Access blocked** with "this site
   is open in read-only mode".
3. In **Activity**, look for flows with these rules:
    - `readonly:url:<rule id>` or `readonly:cat:<category>`: a request refused on a read-only site;
    - `readonly:download`: a file download refused;
    - `readonly:uninspected`: a read-only site the Edge could not inspect (blocked, or allowed
      and logged when **Allow sites that cannot be inspected** is on).

## Open read-only sites in an isolated browser

When the operator runs an isolation node and starts the Edge with `-isolation-url` (see
[Isolation node](../components/isolation.md)), the read-only page also offers **Open this site
in an isolated browser**. The site then runs on a remote server and the user sees a picture of
it: nothing from the page runs on the device. The isolated tab stays on that site and stays
read-only, and copy and paste between the device and the isolated page are off.

Flows with rule `isolate:ticket` show each isolated session the Edge started; `isolate:refused`
shows refused attempts.

## If it does not work

- **The policy is refused when you save:** turn on **Inspect TLS**, and remove the read-only
  domain from **Never decrypt**.
- **A read-only category has no effect:** the Edge applies categories once it has the category
  list; until then only `readonly` URL rules apply. Connections that were already open keep the
  policy they started with.
- **A site breaks because it posts data to load its pages:** add a URL rule with action `allow`
  for that host above the read-only rule, or remove it from the read-only category with a host
  rule.
- **The isolated browser link is missing:** the Edge has no `-isolation-url`, or the request was
  not a user's click (the link works only from the read-only page).

**See also:** [Web security](../admin/web-security.md#read-only-browsing), [How to block newly registered and unknown domains](block-newly-registered-domains.md), [ADR-0057](../adr/0057-remote-browser-isolation.md), [ADR-0059](../adr/0059-isolation-node.md).
