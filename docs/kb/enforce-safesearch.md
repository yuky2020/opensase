# How to enforce SafeSearch and restricted video modes

Force safe search results on Google, Bing, and DuckDuckGo and strict restricted mode on YouTube for all devices in your tenant. Enforcement works through DNS and hostname checks at the Edge without requiring TLS inspection.

**Who:** Tenant admin (role: `admin` or `policy-editor`)
**Before you start:**

- Sign in to the admin portal or configure `opensasectl` with a token for your tenant.

## Steps

=== "Portal"

    1. Open **Web categories** in the navigation menu.
    2. Turn on **Force SafeSearch**.
    3. Click **Save**.

=== "CLI"

    1. Fetch the current tenant policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Set `"safeSearch": true` at the top level of `policy.json`.
    3. Apply the policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

## How SafeSearch works

- The Edge DNS resolver answers queries for covered hostnames with a `CNAME` to the provider's safe hostname:
  - Google (`google.<tld>`, `google.co.<cc>`, `google.com.<cc>`, with or without `www.`): `forcesafesearch.google.com`
  - YouTube (`www.youtube.com`, `m.youtube.com`, `music.youtube.com`, `youtube.com`, `youtubei.googleapis.com`, `youtube.googleapis.com`, `www.youtube-nocookie.com`): `restrict.youtube.com`
  - Bing (`bing.com`, `www.bing.com`): `strict.bing.com`
  - DuckDuckGo (`duckduckgo.com`, `www.duckduckgo.com`): `safe.duckduckgo.com`
- The Edge resets TCP connections whose TLS SNI or HTTP `Host` matches a covered name if the destination IP is not a known safe address, and records `safesearch:bypass` in layer `web`.
- When TLS inspection is also enabled, the Edge adds provider search parameters (`safe=active` for Google, `adlt=strict` for Bing, `kp=1` for DuckDuckGo) and the `YouTube-Restrict: Strict` header for YouTube.

## Check that it works

1. On a connected device, run a DNS lookup for `www.google.com` or `www.youtube.com`. Expect a `CNAME` to `forcesafesearch.google.com` or `restrict.youtube.com`.
2. Open **Security events** in the portal and check the **SafeSearch** chip for any bypass attempts (`safesearch:bypass`).

## If something goes wrong

- **Users bypass SafeSearch with another search engine:** SafeSearch covers Google, YouTube, Bing, and DuckDuckGo only. Block other search engines with **Web categories** or **Blocked domains** on the **DNS** screen.
- **QUIC bypasses the IP check:** The Edge does not inspect SNI inside UDP QUIC packets. Turn on TLS inspection (which refuses UDP 443) or add a tenant firewall rule to block UDP port 443.
- **YouTube blocks too many videos:** OpenSASE enforces strict restricted mode (`restrict.youtube.com`); moderate restricted mode is not configurable.

## Related

- [How to filter DNS and block web categories](filter-dns-and-web-categories.md)
- [How to turn on TLS inspection](turn-on-tls-inspection.md)
- [Web and SaaS security](../admin/web-security.md)
- [ADR-0025: SafeSearch enforcement](../adr/0025-safesearch.md)
