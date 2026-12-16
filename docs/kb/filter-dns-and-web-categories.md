# How to filter DNS and block web categories

Block malicious or unwanted domains and whole web categories for every device in your tenant. Every enrolled device resolves names through its Edge resolver (`100.64.0.1`), which enforces these rules on DNS queries and on the TLS server name of each connection.

**Who:** Tenant admin (role: `admin` or `policy-editor`)
**Before you start:**

- Sign in to the admin portal or configure `opensasectl` with a token for your tenant.
- To block web categories, confirm that the operator started the Control Plane with `-categories-file` or `-categories-url`.

## Steps

=== "Portal"

    1. Open **DNS** in the navigation menu.
    2. Under **Resolver**, choose a **Block response**: **NXDOMAIN** (default) or **0.0.0.0 / ::**.
    3. Under **Security blocklists**, turn on built-in lists such as **Malware distribution sites** or add a custom list (see [How to add custom or built-in blocklists](add-custom-blocklists.md)).
    4. Under **Domain overrides**, enter domains in **Blocked domains** or **Allowed domains** (one at a time, using `example.com` or `*.example.com`) and click **+**. Allowed domains override blocklists, web categories, and SaaS blocks.
    5. Click **Save**.
    6. Open **Web categories** in the navigation menu.
    7. Use **Filter categories** to find a category, then select the categories you want to block.
    8. Click **Save**.

=== "CLI"

    1. List the web categories loaded on the Control Plane:

        ```sh
        opensasectl categories
        ```

    2. Download the current tenant policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    3. Edit `policy.json` to set `dns.blockResponse` (`"nxdomain"` or `"zero"`), `dns.blockDomains`, `dns.allowDomains`, `builtinLists`, and `categories`:

        ```json
        {
          "dns": {
            "blockResponse": "nxdomain",
            "allowDomains": ["trusted.example.com"],
            "blockDomains": ["*.blocked.example"]
          },
          "builtinLists": ["malware"],
          "categories": ["phishing", "malware"]
        }
        ```

    4. Upload the updated policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

## Check that it works

1. On a connected device, resolve a blocked domain (for example `nslookup blocked.example`). Expect `NXDOMAIN` or `0.0.0.0` according to **Block response**.
2. Open **Security events** in the portal and filter by **Category**, or open **Activity** and filter by layer `dns`. Expect a **Blocked** record for the test domain.

## If something goes wrong

- **Categories are saved but not blocked:** Open **Web categories** or run `opensasectl categories`. If no category list is loaded, ask the operator to start the Control Plane with `-categories-file` or `-categories-url`.
- **Single-page entries in a category are not blocked:** Page-level URL entries in the category list apply only when TLS inspection is on. See [How to turn on TLS inspection](turn-on-tls-inspection.md).
- **A legitimate domain is blocked by a list or category:** Add the domain to **Allowed domains** on the **DNS** screen (`dns.allowDomains`). The allow list overrides blocklists and web categories.
- **A site or app is blocked with `cat:unknown`:** No category or popular-site list knows its domain, or the connection carried no site name. Add the domain to the DNS allow list, or, for an app that connects to bare addresses, add an allow rule with those addresses (CIDRs) in Policy.
- **Changes do not apply on a device:** Wait a few seconds for the device snapshot to recompile, or check that the device is connected to an Edge.

## Related

- [How to add custom or built-in blocklists](add-custom-blocklists.md)
- [How to enforce SafeSearch and restricted video modes](enforce-safesearch.md)
- [How to set up internal DNS](set-up-internal-dns.md)
- [DNS management](../admin/dns.md)
- [Web and SaaS security](../admin/web-security.md)
