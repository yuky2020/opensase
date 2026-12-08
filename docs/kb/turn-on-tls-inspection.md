# How to turn on TLS inspection

Decrypt your tenant's HTTPS traffic at the Edge so you can enforce URL rules, inject request headers, scan uploads and downloads with DLP, and scan files for malware.

**Who:** Tenant admin (role: `admin` or `policy-editor`)
**Before you start:**

- Confirm that the operator started the Edge with `-inspect-listen` set (for example `127.0.0.1:15002`; the default is `off`).
- Prepare your MDM or device management tool to deploy the tenant inspection root CA certificate to every device before turning inspection on.

!!! warning "Install the tenant inspection root first"
    Devices that do not trust your tenant inspection root cannot open inspected HTTPS sites. Deploy the certificate to devices before you turn on **Inspect TLS**.

## Steps

### 1. Download and install the tenant inspection root

=== "Portal"

    1. Open **Web inspection** in the navigation menu.
    2. Click **Inspection root** in the top action bar.
    3. Copy the PEM certificate and save it as `opensase-inspect-ca.crt`.

=== "CLI"

    ```sh
    opensasectl inspection-ca -tenant <tenant> -o opensase-inspect-ca.crt
    ```

Install `opensase-inspect-ca.crt` as a trusted root CA on your tenant's devices (via MDM or the operating system trust store). Each tenant has its own inspection root (`CN=OpenSASE web inspection <tenant>`); its private key never leaves the Control Plane, and each Edge receives a 7-day intermediate certificate.

### 2. Enable TLS inspection, bypasses, and ECH blocking

=== "Portal"

    1. Open **Web inspection** in the navigation menu.
    2. Turn on **Inspect TLS**.
    3. Turn on **Block Encrypted Client Hello** to strip ECH parameters from DNS HTTPS/SVCB answers so the Edge sees real server names.
    4. Under **Never decrypt**, list domains to splice untouched, one per line (for example `*.bank.example`). Add certificate-pinned apps, banking sites, and health sites here.
    5. Click **Save**.

=== "CLI"

    1. Download the current tenant policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Set the `web` section in `policy.json`:

        ```json
        {
          "web": {
            "inspect": true,
            "blockECH": true,
            "bypass": ["*.bank.example"]
          }
        }
        ```

    3. Upload the updated policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

!!! note "QUIC and IPv6 behaviour"
    When **Inspect TLS** is on, the Edge refuses QUIC (UDP port 443, recorded as `web:quic`) so browsers fall back to inspected TCP (HTTP/1.1 or HTTP/2). IPv6 web traffic is refused (`web:ipv6`) so browsers use IPv4, unless the operator started the Edge with `-inspect-ipv6`.

## Check that it works

1. On a connected device that trusts the inspection root, open an HTTPS site not in **Never decrypt**.
2. Inspect the site certificate in the browser. Expect the issuer to be `OpenSASE web inspection <tenant> (edge <edge-id>)`.
3. Open a domain listed in **Never decrypt** and confirm its certificate is issued by the site's original CA.

## If something goes wrong

- **Browsers show a certificate error on every HTTPS site:** The device does not trust `opensase-inspect-ca.crt`. Install it in the system or browser trust store.
- **Connections reset with `web:inspection-unavailable`:** The Edge could not obtain a valid inspection intermediate from the Control Plane. Inspection fails closed; check Edge connectivity to the Control Plane.
- **A site returns HTTP `502` (`web:upstream-certificate`):** The upstream server certificate failed verification. If it is a private server with an internal CA, ask the operator to pass `-inspect-upstream-ca` on the Edge.
- **An Android or mobile app fails to connect:** Many apps pin certificates or ignore user-installed CAs on Android. Add the app's domains to **Never decrypt** (`web.bypass`).

## Related

- [How to block URL paths and HTTP methods and inject headers](block-urls-and-uploads.md)
- [How to prevent data leaks with DLP](prevent-data-leaks-with-dlp.md)
- [How to scan uploads and downloads for malware](scan-files-for-malware.md)
- [Web and SaaS security](../admin/web-security.md)
- [ADR-0018: TLS inspection](../adr/0018-tls-inspection.md)
