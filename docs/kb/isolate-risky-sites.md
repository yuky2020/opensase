# How to open risky sites in an isolated browser

Open chosen sites, or whole web categories such as newly registered domains, in a disposable
remote browser. Users see and use the page as a live video in their own browser, and the site's
code never runs on their device ([ADR-0059](../adr/0059-pixel-streaming-browser-isolation.md)).

**Who:** Operator (isolation node) and Tenant admin (role: `admin` or `policy-editor`)
**Before you start:**

- Turn on TLS inspection for the tenant (see [How to turn on TLS inspection](turn-on-tls-inspection.md)).
- Ask the operator to run an isolation node for your Edges, and to install your tenant's
  inspection root on it (see [Isolation nodes](../operations/isolation-nodes.md)).
- Devices need client 1.1.0 or later. Older clients get a block for isolated sites.

## Steps

### 1. Check that isolation is available

Open **Web inspection** and scroll to the **Browser isolation** card. If it says
*No isolation node is available*, the operator has no isolation node connected to the Edges that
serve your tenant. If it says *Turn on TLS inspection first*, turn on **Inspect TLS** at the top
of the page.

### 2. Isolate sites or categories

=== "Portal"

    To isolate one site:

    1. In **URL rules**, select **Add rule**.
    2. Enter an ID, the domains (for example `files.example.net`), and the action `isolate`.

    To isolate a whole category:

    1. On the **Browser isolation** card, add category names under **Isolated categories**,
       one per line, for example `newly-registered` and `unknown`.

    Then select **Save**.

=== "CLI"

    1. Download the current tenant policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Add a rule, a category, or both inside `web`:

        ```json
        {
          "web": {
            "inspect": true,
            "rules": [
              { "id": "iso-files", "domains": ["files.example.net"], "action": "isolate" }
            ],
            "categoryRules": [
              { "category": "newly-registered", "action": "isolate" }
            ]
          }
        }
        ```

    3. Upload the updated policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

The Control Plane refuses the policy when no isolation node is enrolled or inspection is off.

## Check that it works

1. On a connected device, open an isolated site in the browser. Expect a bar that says
   **Isolated browsing** with the site's name, *Starting the remote browser…*, and then the
   site as a video. Clicking, scrolling, typing and pasting text into the page work.
2. Open **Activity**. Expect the visit with rule `isolate:url:<rule id>` or
   `isolate:cat:<category>`, and the remote browser's requests with **Where** `isolation`.

## If something goes wrong

- **The site is blocked instead of isolated:** the device runs a client older than 1.1.0 (the
  **Browser isolation** card counts them), or the Edge could not inspect the connection (rule
  `isolate:uninspected`), for example because the domain is in **Never decrypt**.
- **"No isolation capacity right now":** every isolation node is busy. Ask the operator to add
  capacity. The flow is recorded with rule `isolate:no-capacity`.
- **"Too many isolated pages are open on this device":** each device may have two isolated
  pages open. Close one.
- **The remote page shows a certificate error:** the isolation node does not have your tenant's
  current inspection root. Ask the operator to install it again.
- **"Session ended":** sessions end after 5 minutes without input and after 60 minutes.
  Reload the page to start a new one.
- **Downloads, uploads, printing or copying text out do not work:** these are off inside
  isolated sites. Pasting text into the page works. If users need them on a site, allow it
  with a URL rule instead.

## Related

- [Web security: Browser isolation](../admin/web-security.md#browser-isolation)
- [Isolation nodes](../operations/isolation-nodes.md)
- [How to filter DNS and block web categories](filter-dns-and-web-categories.md)
