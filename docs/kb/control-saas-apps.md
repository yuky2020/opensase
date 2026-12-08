# How to control SaaS apps and find shadow IT

Discover which SaaS apps your devices use, block individual apps or whole categories, and restrict SaaS logins to your company tenant using injected HTTP headers.

**Who:** Tenant admin (role: `admin` or `policy-editor`)
**Before you start:**

- Sign in to the admin portal or configure `opensasectl` with a token for your tenant.
- Blocking SaaS apps works without TLS inspection. Restricting logins to a company tenant with HTTP headers requires TLS inspection (see [How to turn on TLS inspection](turn-on-tls-inspection.md)).

## Steps

### Find shadow IT and allow or block SaaS apps

=== "Portal"

    1. Open **SaaS apps** in the navigation menu.
    2. Review **Seen in recent flows** at the top of the screen to see which catalog apps your devices used and their flow counts.
    3. Under a category (such as **File sharing**, **Webmail**, **AI assistants**, **Social media**, **Messaging**, **Collaboration**, **Streaming**, or **Code hosting and paste sites**):
       - Turn on **Block every app of this category** to block the whole category, then uncheck individual apps to allow exceptions.
       - Or select individual apps to block them.
    4. Click **Save**.

=== "CLI"

    1. Download the current tenant policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Edit the `saas` object in `policy.json` using catalog IDs from `GET /v1/admin/saas/catalog`:

        ```json
        {
          "saas": {
            "blockCategories": ["file-sharing"],
            "allowApps": ["google-drive"],
            "blockApps": ["chatgpt"]
          }
        }
        ```

    3. Upload the updated policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

### Restrict a SaaS app to your company tenant (headers)

1. Turn on TLS inspection and install the tenant inspection root on devices (see [How to turn on TLS inspection](turn-on-tls-inspection.md)).
2. Open **Web inspection** in the portal and click **Add header** under **Request headers**.
3. Enter the SaaS **Domains (comma-separated)**, **Header name**, and **Value** required by your SaaS provider (for example `X-Allowed-Tenant` or your provider's tenant restriction header).
4. Click **Save**. The Edge replaces any value sent by the client on every matching request.

## Check that it works

1. On a connected device, try to open a blocked SaaS app. Expect DNS resolution to be blocked and direct IP connections to fail on TLS SNI.
2. Open **Security events** in the portal and select the **SaaS** chip. Expect a **Blocked** entry for the app.

## If something goes wrong

- **An allowed app in a blocked category is still blocked:** Confirm the app is unchecked in **SaaS apps** (`saas.allowApps`) and not blocked by a **Web categories** rule or **Blocked domains**.
- **Tenant restriction headers are not applied:** Verify that **Inspect TLS** is on in **Web inspection** and that the SaaS domain is not listed in **Never decrypt**.
- **A SaaS app is missing from the catalog:** Block its domains on the **DNS** screen under **Blocked domains** (`dns.blockDomains`).

## Related

- [How to turn on TLS inspection](turn-on-tls-inspection.md)
- [How to block URL paths and HTTP methods and inject headers](block-urls-and-uploads.md)
- [Web and SaaS security](../admin/web-security.md)
- [ADR-0017: Web and SaaS control](../adr/0017-web-saas-control-sni.md)
