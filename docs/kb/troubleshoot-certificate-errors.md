# Certificate errors in the browser with TLS inspection

Fix HTTPS certificate warnings or broken apps when your organization uses OpenSASE TLS inspection.

**Who:** Tenant admin (role: `admin` or `policy-editor`) or Operator
**Before you start:**

- Confirm **Web inspection > Inspect TLS** is enabled for the tenant.
- Check whether the error happens on **all** HTTPS websites (missing inspection root CA) or only on **one specific app or site** (certificate pinning or custom upstream CA).

## Steps

### Cause 1: Every HTTPS site shows an untrusted certificate error

When TLS inspection is enabled, the Edge terminates HTTPS and signs dynamic leaf certificates with a 7-day intermediate issued by the tenant's **Inspection root** (`CN=OpenSASE web inspection <tenant>`). Every device in the tenant must trust that root CA.

1. Download the tenant's inspection root CA certificate:

=== "Portal"

    1. Open **Web inspection**.
    2. Click **Inspection root** and download the PEM certificate.

=== "CLI"

    ```sh
    opensasectl inspection-ca -tenant <tenant> -o <tenant>-inspection.crt
    ```

2. Install `<tenant>-inspection.crt` as a trusted root CA on every device of the tenant (via MDM or the OS/browser certificate store).
3. Restart the browser and reload the page.

### Cause 2: One app, banking site, or health site fails to connect

Apps that pin their own TLS certificates (for example mobile banking apps, desktop updaters, or CLI tools with bundled roots) reject inspected certificates even when the OS trusts the inspection root.

1. In the admin portal, open **Web inspection**.
2. In **Never decrypt** (`web.bypass`), add one domain per line (for example `*.bank.example`).
3. Click **Save**. The Edge splices matching connections untouched without decrypting them.

### Cause 3: An internal HTTPS server uses a private CA

When inspecting HTTPS, the Edge verifies the upstream server's certificate against the system root store. If an internal web server uses a company CA, the Edge rejects the upstream connection.

1. Ask the **Operator** to pass the company CA PEM file to the Edge with `-inspect-upstream-ca /path/to/company-ca.pem` (or environment variable `OPENSASE_INSPECT_UPSTREAM_CA`).
2. Restart the Edge.

### Cause 4: All inspected HTTPS connections are reset or refused

If an Edge cannot fetch or renew its 7-day inspection intermediate from the Control Plane (`POST /v1/edge/inspection-ca`), it fails closed and refuses inspected connections.

1. Check Edge-to-Control-Plane connectivity and logs on the Edge host.
2. Confirm the Edge is registered and serves this tenant (`opensasectl edge list`).

## Check that it works

1. Open an inspected HTTPS website in the browser and view its certificate details.
2. Confirm the page loads with no warning and the certificate issuer is `OpenSASE web inspection <tenant> (edge <edge-id>)`.
3. Open a domain listed in **Never decrypt** and confirm its original public certificate is shown unchanged.

## If something goes wrong

- **Firefox still shows a certificate error after OS install:** Firefox can use its own certificate store unless configured to trust OS enterprise roots (or import the inspection root into Firefox directly).
- **QUIC / HTTP/3 or IPv6 web traffic fails:** This is expected when TLS inspection is on: the Edge refuses QUIC so browsers fall back to inspected TCP, and refuses IPv6 web traffic unless the Edge runs with `-inspect-ipv6`.
- **Users see a block page instead of a certificate warning:** The site was blocked by a **URL rule**, **DLP**, or **Malware** policy, not a certificate error. Check **Security events** ([A website is blocked](troubleshoot-website-blocked.md)).

## Related

- [A website is blocked](troubleshoot-website-blocked.md)
- [Web and SaaS security — Web inspection](../admin/web-security.md#web-inspection)
- [Certificates and PKI — Web inspection CAs](../operations/certificates.md#web-inspection-cas)
- [ADR-0018: TLS inspection](../adr/0018-tls-inspection.md)
