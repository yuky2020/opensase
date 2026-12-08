# A website is blocked

Find out why OpenSASE blocked a website by locating the flow record, reading its layer and rule ID, and either adjusting your personal rules or asking an administrator for an exception.

**Who:** End user or Tenant admin
**Before you start:**

- Note the website domain, the approximate time it was blocked, and your device name.
- Confirm you are not seeing a browser TLS certificate warning instead (if so, see [Certificate errors in the browser with TLS inspection](troubleshoot-certificate-errors.md)).

## Steps

### 1. Find the blocked flow

- **End user (OpenSASE app):**
  1. Open the **Activity** tab and select the **Blocked** filter (or check the **DNS** tab for blocked domain lookups).
  2. Tap the blocked entry for the website and note the **layer** and **rule** (shown as `<layer> · <rule>`).
  3. On desktop, you can also run `opensase flows -n 50`.

- **Tenant admin (Portal or CLI):**

=== "Portal"

    1. Open **Security events** to see blocks from **DLP**, **Malware**, **URL rule**, **Category**, **SafeSearch**, **SaaS**, and **Inspection** (use the top chips to filter by kind).
    2. Open **Activity**, set **Verdict** to **Blocked**, and search for the domain or device name. Read the **Layer**, **Rule**, and **Where** (`device`, `edge`, or `cloud`) columns.

=== "CLI"

    ```sh
    opensasectl flows -tenant <tenant> -limit 100
    ```

### 2. Identify the cause from the layer and rule ID

| Layer / Event kind | What blocked it | Where to change it |
|---|---|---|
| `dns` (`dns:<listId>`, **Category**, **SaaS**, **SafeSearch**) | A DNS blocklist, blocked domain, web category, SaaS control, or SafeSearch rule. | Admin portal: **DNS > Allowed domains** (overrides blocklists and categories), **Web categories**, or **SaaS apps**. |
| `edge` (`builtin-dns-bypass`) | The browser or app sent DNS directly to an external resolver instead of `100.64.0.1`. | Use system DNS, or admin enables **DNS > Redirect DNS queries to the Edge resolver** (`dns.redirectQueries: true`). |
| `tenant` or `cloud` | A company firewall rule (domain, CIDR, port, country, ASN, or cloud `ask` rule). | Admin portal: **Policy** (verify with **Policy test**). |
| **URL rule**, **DLP**, **Malware**, **Inspection** | A TLS inspection rule matched the URL path, upload/download content, or malware scan. | Admin portal: **Web inspection** (**URL rules**, **Data loss prevention**, **Never decrypt**). |
| `user` (`my rule`) or `app` | A personal rule or per-app setting on your device. | OpenSASE app: **Rules > My rules**, **DNS > My domains**, or **Apps**. |
| `lockdown` | Company **Lockdown mode** is on and the app has no allow policy. | Ask your administrator to allow the app in **Policy > Per-app policies**. |

### 3. Ask an administrator (for end users)

If the block came from company policy (`dns`, `tenant`, `cloud`, `lockdown`, or web security), send your administrator:

- The website domain (and full URL if it was a **URL rule**).
- Your device name and the time of the block.
- The **layer** and **rule ID** from the **Activity** tab.

## Check that it works

1. After a policy change is saved, wait a few seconds for the new snapshot to reach the device (check **Policy version** on the **Home** tab).
2. Reload the website (you may need to refresh the tab or wait for DNS cache to expire).
3. Confirm the new flow in **Activity** shows **Allowed**.

## If something goes wrong

- **Domain is in **Allowed domains** but still blocked:** Check **Security events** and **Activity**. **Allowed domains** overrides DNS blocklists and web categories, not firewall rules in **Policy** or **Web inspection > URL rules**.
- **Website still blocked by a SaaS app rule:** SaaS rules are enforced on both DNS and the TLS server name (SNI) at the Edge. Remove the app or category block under **SaaS apps**.
- **No blocked flow appears in Activity:** Check if the device is restricted for failing posture checks (**Home > Device needs attention**).

## Related

- [Certificate errors in the browser with TLS inspection](troubleshoot-certificate-errors.md)
- [How to add your own rules and app settings](add-your-own-rules.md)
- [Web and SaaS security guide](../admin/web-security.md)
- [Activity, events and audit](../admin/activity.md)
