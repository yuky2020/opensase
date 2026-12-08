# How to add custom or built-in blocklists

Block domains from OpenSASE's built-in threat lists or from external HTTPS blocklists. The Control Plane downloads custom lists and refreshes them every 6 hours, and Edges enforce them on DNS queries and web traffic.

**Who:** Tenant admin (role: `admin` or `policy-editor`)
**Before you start:**

- Sign in to the admin portal or configure `opensasectl` with a token for your tenant.
- Host your custom blocklist at an `https://` URL on a public IP address (maximum 64 MiB per list, up to 32 custom lists per tenant).
- Use one of the supported formats: hosts file (`0.0.0.0 bad.example`), one domain per line (`bad.example`), or domain-only adblock syntax (`||bad.example^`). Lines starting with `#` or `!` are ignored.

## Steps

=== "Portal"

    1. Open **DNS** in the navigation menu.
    2. Under **Security blocklists** > **Built-in blocklists**, turn on any built-in list you want (for example, `malware` — Malware distribution sites from URLhaus / abuse.ch).
    3. Under **Custom blocklists**, click **Add**.
    4. Enter an **ID** (lowercase letters, numbers, and hyphens, for example `corp-bad`), a **Title**, and the **URL (https://)**.
    5. Click **Save** in the dialog.
    6. Click **Save** in the top action bar to apply the policy.

=== "CLI"

    1. Download the current tenant policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Add `builtinLists` and `customLists` at the top level of `policy.json`:

        ```json
        {
          "builtinLists": ["malware"],
          "customLists": [
            {
              "id": "corp-bad",
              "title": "Corporate blocklist",
              "url": "https://lists.example.com/hosts.txt"
            }
          ]
        }
        ```

    3. Upload the updated policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

## Check that it works

1. Wait a few seconds for the Control Plane to fetch the list and update Edge state.
2. On a connected device, resolve a domain from the list. Expect the configured **Block response** (`NXDOMAIN` or `0.0.0.0`).
3. Open **Activity** in the portal and filter by layer `dns`. Expect a **Blocked** record for the domain and its subdomains.

## If something goes wrong

- **The Control Plane rejects the URL:** Custom list URLs must start with `https://` and resolve to a public IP address. Private, loopback, and link-local addresses are refused.
- **List ID is rejected:** Use only lowercase letters, numbers, and hyphens (`a-z`, `0-9`, `-`).
- **A refresh fails temporarily:** The Control Plane keeps the last successfully downloaded copy in effect until the next refresh succeeds.
- **A needed domain is on a blocklist:** Add it to **Allowed domains** under **Domain overrides** on the **DNS** screen (`dns.allowDomains`).

## Related

- [How to filter DNS and block web categories](filter-dns-and-web-categories.md)
- [DNS management](../admin/dns.md)
- [DNS security operations](../operations/dns-security.md)
