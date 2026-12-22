# How to set up internal DNS

Resolve internal names, device hostnames, and corporate DNS zones through the Edge resolver (`100.64.0.1`), and redirect plain DNS queries sent to external resolvers. Internal names and forwarders are answered before blocklists and never go to public upstream resolvers.

**Who:** Tenant admin (role: `admin` or `policy-editor`)
**Before you start:**

- Sign in to the admin portal or configure `opensasectl` with a token for your tenant.
- For conditional forwarders to a company DNS server, run a [Connector](publish-a-private-app.md) that can reach the server on UDP and TCP port 53.

## Steps

=== "Portal"

    1. Open **DNS** in the navigation menu.
    2. Under **Resolver**, turn on **Redirect DNS queries to the Edge resolver** if applications use hard-coded external DNS servers. Optionally turn on **Log allowed queries** to record allowed DNS lookups as flow records.
    3. Under **Internal zone**, enter an **Internal zone name** (for example `corp.internal`). Every enrolled device receives `<device>.<user>.<zone>` pointing to its static tunnel addresses.
    4. Under **Records**, click **Add** to create static records. Enter **Name** (FQDN, for example `nas.corp.internal`), **Type** (`A`, `AAAA`, `CNAME`, or `TXT`), **Value**, and **TTL (seconds)** (`0` uses the default `300`; maximum `86400`).
    5. Under **Forwarders**, click **Add** to delegate a corporate domain. Enter **Zone** (for example `ad.example.com`) and **Servers (comma-separated)** as IP or `IP:port` (for example `10.0.0.53, 10.0.0.54`). Under **Through**, choose the Connector group that reaches the servers. **Edge** works only for public DNS servers.
    6. Click **Save** in the top action bar.

=== "CLI"

    1. Download the current tenant policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Edit the `dns` object in `policy.json`:

        ```json
        {
          "dns": {
            "blockResponse": "nxdomain",
            "redirectQueries": true,
            "logQueries": false,
            "zone": "corp.internal",
            "records": [
              {"name": "nas.corp.internal", "type": "A", "value": "10.0.0.5", "ttl": 300}
            ],
            "forwarders": [
              {"zone": "ad.example.com", "servers": ["10.0.0.53", "10.0.0.54"], "connectorGroup": "default"}
            ]
          }
        }
        ```

    3. Upload the updated policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

## Check that it works

1. On a connected device, resolve a device name (`<device>.<user>.<zone>`), a static record (`nas.corp.internal`), or a forwarded name. Expect the expected IP or record value.
2. Test forced redirect by querying an external IP directly (for example `dig @8.8.8.8 nas.corp.internal`). With **Redirect DNS queries to the Edge resolver** on, the Edge answers the query.

## If something goes wrong

- **DoT, DoH, or IPv6 external DNS is still blocked:** `dns.redirectQueries` redirects plain IPv4 port 53 queries only. DNS over TLS (port 853), known DNS-over-HTTPS endpoints, and external IPv6 DNS queries stay blocked.
- **Two devices of one user share a name:** The Control Plane adds a suffix to the second device's hostname under `<zone>`.
- **Names of a forwarded zone do not resolve (`SERVFAIL`):** Check that a Connector of the chosen group is connected and up to date, and that its host reaches the DNS server on UDP and TCP port 53. If two forwarders overlap, the most specific zone wins.
- **"server ... is not a public address" when saving:** Choose the Connector group that reaches the server. The Edge never asks private DNS servers itself.
- **The name resolves but the host does not answer:** A forwarder gives no access. Publish the host as a private app, or allow it with a mesh rule if it is in a site.
- **Flow logs grow quickly:** Turn off **Log allowed queries** (`dns.logQueries: false`). Blocked DNS queries are always logged.

## Related

- [How to filter DNS and block web categories](filter-dns-and-web-categories.md)
- [DNS management](../admin/dns.md)
- [DNS security operations](../operations/dns-security.md)
