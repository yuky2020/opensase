# How to block URL paths and HTTP methods and inject headers

Control HTTP requests on the inspected path by blocking specific URL paths or upload methods (`POST`, `PUT`), or by injecting request headers such as SaaS tenant restrictions.

**Who:** Tenant admin (role: `admin` or `policy-editor`)
**Before you start:**

- Turn on TLS inspection and install the tenant inspection root on devices (see [How to turn on TLS inspection](turn-on-tls-inspection.md)). Without TLS inspection, URL rules and request headers apply to plain HTTP only.

## Steps

=== "Portal"

    1. Open **Web inspection** in the navigation menu.
    2. To add a URL rule, click **Add rule** under **URL rules** and fill in:
       - **ID:** Stable rule identifier with no spaces (for example `no-admin` or `no-upload`).
       - **Domains (comma-separated):** Target hosts (for example `app.example.com, *.files.example`).
       - **Path prefixes (empty = every path):** Paths starting with `/` (for example `/admin, /upload`).
       - **Methods (empty = every method):** HTTP methods (for example `POST, PUT`).
       - **Action (allow or block):** Enter `allow` or `block`.
    3. Click **Save** in the dialog. Rules are evaluated in order; the first match decides, and no match allows.
    4. To inject a request header, click **Add header** under **Request headers** and fill in:
       - **Domains (comma-separated):** Target hosts (for example `*.saas.example`).
       - **Header name:** Header to set (for example `X-Allowed-Tenant`).
       - **Value:** Header value (for example `acme`).
    5. Click **Save** in the dialog, then click **Save** in the top action bar.

=== "CLI"

    1. Download the current tenant policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Add `rules` and `headers` inside `web` in `policy.json`:

        ```json
        {
          "web": {
            "inspect": true,
            "rules": [
              {
                "id": "no-admin",
                "domains": ["app.example.com"],
                "pathPrefixes": ["/admin"],
                "action": "block"
              },
              {
                "id": "no-upload",
                "domains": ["*.files.example"],
                "methods": ["POST", "PUT"],
                "action": "block"
              }
            ],
            "headers": [
              {
                "domains": ["*.saas.example"],
                "name": "X-Allowed-Tenant",
                "value": "acme"
              }
            ]
          }
        }
        ```

    3. Upload the updated policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

## Check that it works

1. On a connected device, request a blocked path or send a blocked `POST`/`PUT` request. Expect an HTTP `403` block page from the Edge.
2. Open **Security events** in the portal and select the **URL rule** chip. Expect a **Blocked** entry with rule `url:<id>`.

## If something goes wrong

- **A path prefix matches too broadly:** Prefixes match literally after normalization (for example `/admin` also matches `/administrator`). Use `/admin/` to match only that directory and `/admin` itself. Paths are case-insensitive and dot segments (`..`) are resolved before matching.
- **The Control Plane rejects a header:** Framing and connection headers (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`) and values with control characters cannot be set.
- **A request returns HTTP `421` (`web:host-mismatch`):** The client sent a `Host` header that differs from the TLS SNI. The Edge blocks mismatched requests on inspected connections.
- **Rules do not trigger on HTTPS:** Confirm **Inspect TLS** is on and the domain is not in **Never decrypt**.

## Related

- [How to turn on TLS inspection](turn-on-tls-inspection.md)
- [How to control SaaS apps and find shadow IT](control-saas-apps.md)
- [Web and SaaS security](../admin/web-security.md)
- [ADR-0018: TLS inspection](../adr/0018-tls-inspection.md)
