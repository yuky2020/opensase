# How to prevent data leaks with DLP

Detect and block sensitive data in web uploads and file downloads on the inspected path. The Edge scans text inside forms, Office files (`.docx`, `.xlsx`, `.pptx`, `.doc`, `.xls`, `.ppt`, `.msg`), PDFs, RTF, ZIP/gzip archives, and images (when OCR is configured). Matches are logged without ever storing the matched data.

**Who:** Tenant admin (role: `admin` or `policy-editor`)
**Before you start:**

- Turn on TLS inspection (see [How to turn on TLS inspection](turn-on-tls-inspection.md)).
- To scan text inside images (PNG, JPEG, GIF, TIFF, BMP, WebP), confirm that the operator runs `ocrd` and started the Edge with `-ocr URL`.

## Steps

=== "Portal"

    1. Open **Web inspection** in the navigation menu.
    2. Under **Data loss prevention**, click **Add DLP rule**.
    3. Fill in the rule fields:
       - **ID:** Stable rule identifier with no spaces (for example `pci`).
       - **Detectors (comma-separated):** Built-in detectors: `credit-card`, `iban`, `private-key`, `it-tax-code`, `email`. Card numbers, IBANs, and tax codes are checksum-validated.
       - **Datasets (comma-separated):** Optional exact data match dataset names (see [How to protect specific records with exact data match](protect-records-with-exact-data-match.md)).
       - **Custom patterns (regular expressions, one per line):** Up to 20 RE2 regular expressions, matched case-insensitively.
       - **Domains (empty = every inspected host):** Optional target domains.
       - **Matches needed:** Minimum matches required to trigger the rule (at least `1`).
       - **Action (allow or block):** Use `block` to block matching transfers, or `allow` to log without blocking.
    4. Click **Save** in the dialog.
    5. On the rule row, toggle the download icon (**Also scan file downloads**) to scan downloads as well as uploads, and toggle the switch (**Block bodies that cannot be scanned**) to block content over 8 MiB, encrypted/damaged archives, partial (`206`) downloads, or OCR errors.
    6. Click **Save** in the top action bar.

=== "CLI"

    1. Download the current tenant policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Add `dlp` rules inside `web` in `policy.json`:

        ```json
        {
          "web": {
            "inspect": true,
            "dlp": [
              {
                "id": "pci",
                "detectors": ["credit-card", "iban"],
                "patterns": ["project\\s+falcon"],
                "minMatches": 1,
                "action": "block",
                "downloads": true,
                "blockUnscanned": true
              }
            ]
          }
        }
        ```

    3. Upload the updated policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

## What a blocked upload looks like

When a blocking DLP rule matches an upload or download, the Edge stops the transfer and returns an HTTP `403` block page. In **Security events** and **Activity**, the flow is recorded in layer `web` with rule `dlp:<id>` (or `dlp:<id>:unscanned` when triggered by **Block bodies that cannot be scanned**). The sensitive content itself is never recorded.

## Check that it works

1. On a connected device, upload a test file containing a test credit card number (Luhn-valid) or a string matching a custom pattern to an inspected site. Expect an HTTP `403` response.
2. Open **Security events** in the portal and select the **DLP** chip. Expect a **Blocked** (or **Logged** for `allow` rules) entry with rule `dlp:<id>`.

## If something goes wrong

- **A regular expression is rejected:** Custom patterns use RE2 syntax, are limited to 20 per rule, and cannot match the empty string.
- **Images are not scanned:** Ask the operator to run `ocrd` and pass `-ocr URL` to the Edge. Without `-ocr`, images are treated as having no text; with `-ocr`, an OCR failure counts as unscanned.
- **Large files pass or fail unexpectedly:** The Edge scans up to 8 MiB per body (and extracts up to 32 MiB of text, up to 3 nesting levels). Files over the limit pass unless **Block bodies that cannot be scanned** (`blockUnscanned: true`) is enabled.
- **Web pages are not scanned as downloads:** Download scanning applies to attachments (`Content-Disposition: attachment`) and file types such as documents, archives, and executables, not HTML pages or streamed media.

## Related

- [How to protect specific records with exact data match](protect-records-with-exact-data-match.md)
- [How to turn on TLS inspection](turn-on-tls-inspection.md)
- [Web and SaaS security](../admin/web-security.md)
- [ADR-0019: DLP on uploads](../adr/0019-dlp-request-bodies.md)
- [ADR-0024: DLP on legacy Office and OCR](../adr/0024-dlp-legacy-office-ocr.md)
