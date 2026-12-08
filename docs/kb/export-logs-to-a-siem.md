# How to export flows and audit logs to a SIEM or webhook

Stream flow records and admin audit events continuously from the Control Plane to up to 4 external SIEM or webhook destinations per tenant. OpenSASE supports TLS syslog (RFC 5424 / RFC 5425) and HTTPS NDJSON webhooks with optional HMAC-SHA256 signatures.

**Who:** Tenant admin (role: `admin` to add, edit, test, or delete destinations; any tenant role can view status)
**Before you start:**

- Prepare a TLS syslog receiver (`host:port`, TLS 1.2 minimum, octet-counting framing) or an HTTPS webhook endpoint. Plain-text UDP/TCP syslog and HTTP webhooks are not supported.
- If your SIEM is on a private network (RFC 1918, RFC 4193, CGNAT), ask the operator to start the Control Plane with `-export-allow-private`. Loopback, link-local, multicast, and cloud metadata addresses are always refused.

## Steps

=== "Portal"

    1. Open **Settings** in the navigation menu and scroll to **Log export**.
    2. Click **Add destination**.
    3. Enter a **Name** (1 to 64 characters), select **Kind** (**Syslog (TLS)** or **Webhook (HTTPS)**), and select **Streams** (**Flow records**, **Admin audit**, or both).
    4. Fill in the destination settings:
       - For **Syslog (TLS):** enter **Address (host:port)** (for example `siem.example.com:6514`) and optionally paste a **CA certificate (optional, PEM)** to replace system roots.
       - For **Webhook (HTTPS):** enter **Webhook URL** (`https://...`), optional **Authorization header (optional)** (for example `Bearer <token>` or `Splunk <token>`), and optional **Signing secret (optional)** (16 to 256 characters).
    5. Click **Save**.
    6. Open the menu (`⋮`) on the destination row and click **Send test event** to verify connectivity.

=== "CLI"

    1. Add a **Syslog (TLS)** destination:

        ```sh
        opensasectl export add -tenant <tenant> -name siem-tls -kind syslog \
          -streams flows,audit -address siem.example.com:6514 -ca-file siem-ca.pem
        ```

    2. Or add a **Webhook (HTTPS)** destination (secret files must have mode `0600`):

        ```sh
        opensasectl export add -tenant <tenant> -name splunk-hec -kind webhook \
          -streams flows,audit -url https://siem.example.com/events \
          -authorization-file auth.txt -signing-secret-file hmac.txt
        ```

    3. Send a synthetic test event:

        ```sh
        opensasectl export test -tenant <tenant> -id <destination-id>
        ```

## Payload format and webhook verification

- Each event is a JSON object: `{"type":"flow"|"audit","tenant":"<id>","id":<row-id>,"at":"<RFC 3339>","event":{...}}`.
- **Syslog:** JSON is sent as the RFC 5424 MSG (`APP-NAME=opensase`, `MSGID=flow` or `audit`, facility `local0`, severity `warning` for blocked flows or failed audit writes, `informational` otherwise).
- **Webhook:** Sent as `POST` with `Content-Type: application/x-ndjson` (up to 500 events per batch, every 5 seconds). Each request includes `X-OpenSASE-Timestamp` (Unix seconds). When a signing secret is set, `X-OpenSASE-Signature` carries `sha256=<hex HMAC-SHA256 of "<timestamp>.<body>">`.
- Delivery is at least once; deduplicate on `tenant` + `type` + `id`. New destinations start from the current end of the tables (no backfill).

## Check that it works

1. Run **Send test event** in the portal (expect **Test event delivered**) or `opensasectl export test` (expect `OK`).
2. Check the destination row in **Settings** > **Log export** (or run `opensasectl export list -tenant <tenant>`) to confirm **Last delivery** updates and **Lag** stays near `0`.

## If something goes wrong

- **Test fails with a refused address:** Private IP destinations are blocked unless the operator starts the Control Plane with `-export-allow-private`. Webhooks do not follow redirects.
- **Lag grows or **Dropped** increases:** Check the error message on the destination tile or `LAST ERROR` in `opensasectl export list`. After failures, delivery backs off from 5 seconds up to 5 minutes; rows deleted by data retention before delivery are counted as **Dropped**.
- **HTTP `403` when creating or testing:** Managing and testing export destinations requires the tenant `admin` role.

## Related

- [How to set how long flows and experience data are kept](set-data-retention.md)
- [How to review activity, security events and the audit log](review-activity-and-audit.md)
- [ADR-0042: Log export to SIEM](../adr/0042-log-export-siem.md)
