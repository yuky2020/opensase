# How to protect specific records with exact data match

Upload exact values, structured CSV records, or protected documents as DLP datasets so the Edge blocks leaks of your organisation's specific data. The Control Plane hashes the data with a random per-dataset key (truncated HMAC-SHA-256) and discards the raw content; only hashes are stored and sent to Edges.

**Who:** Tenant admin (role: `admin` to upload or delete datasets; `admin` or `policy-editor` to reference datasets in DLP rules)
**Before you start:**

- Turn on TLS inspection (see [How to turn on TLS inspection](turn-on-tls-inspection.md)).
- Configure `opensasectl` with a tenant `admin` token. Dataset upload is CLI-only; you can reference uploaded datasets in the portal or CLI.
- Prepare your source files (maximum 32 MiB per upload, up to 500,000 entries per dataset):
  - `values`: plain text, one value per line (1 to 4 tokens per value, for example `ACCT-1234` or `mario.rossi@acme.example`).
  - `records`: CSV file with structured rows (requires at least 2 usable fields per row; fields beyond the 16th are ignored). Matches only when two fields from the same row appear together.
  - `document`: text, Office, PDF, or archive files. Cut into 8-token shingles to detect copied passages.

## Steps

### 1. Upload the dataset with `opensasectl`

Run `opensasectl dlp-dataset put` with `-kind values`, `-kind records`, or `-kind document`. Repeat `-file` to include multiple files in one dataset.

```sh
# Exact values (one per line)
opensasectl dlp-dataset put -tenant <tenant> -name account-ids -kind values -file accounts.txt

# Structured CSV rows
opensasectl dlp-dataset put -tenant <tenant> -name customers -kind records -file customers.csv

# Protected documents
opensasectl dlp-dataset put -tenant <tenant> -name board-pack -kind document -file board-pack.pdf
```

### 2. Attach the dataset to a DLP rule

=== "Portal"

    1. Open **Web inspection** in the navigation menu.
    2. Under **Data loss prevention**, click **Add DLP rule**.
    3. Enter an **ID**, clear **Detectors** if you only want dataset matching, and enter the dataset name (for example `customers`) in **Datasets (comma-separated)**.
    4. Set **Matches needed** (for example `3` for a `document` dataset so a few sentences trigger it, or `1` for `records`/`values`) and set **Action** to `block` or `allow`.
    5. Click **Save** in the dialog, then click **Save** in the top action bar.

=== "CLI"

    1. Download the tenant policy with `opensasectl policy get -tenant <tenant> > policy.json`.
    2. Add a rule referencing the dataset in `web.dlp`:

        ```json
        {
          "id": "customer-records",
          "datasets": ["customers"],
          "minMatches": 1,
          "action": "block",
          "blockUnscanned": true
        }
        ```

    3. Apply the policy with `opensasectl policy set -tenant <tenant> -f policy.json`.

## Check that it works

1. Verify the uploaded datasets and entry counts:

    ```sh
    opensasectl dlp-dataset list -tenant <tenant>
    ```

2. Wait up to 5 minutes (or until the policy snapshot updates) for Edges to fetch the dataset hashes.
3. Upload a test file containing two fields from one CSV row (for `records`), a listed value (for `values`), or an 8-word excerpt (for `document`) to an inspected site. Expect an HTTP `403` block and a **DLP** entry in **Security events**.

## If something goes wrong

- **HTTP `403` when running `dlp-dataset put`:** Uploading or deleting datasets requires the tenant `admin` role (not `policy-editor`).
- **A `records` dataset does not match a single field:** By design, `records` matches only when at least two fields from the same row appear in the scanned text. This prevents false positives on common first names or cities.
- **Too many false positives on a `values` dataset:** Remove short or common words from the source file and re-upload the dataset with `opensasectl dlp-dataset put` (which replaces it).
- **A dataset is not yet loaded on the Edge:** If **Block bodies that cannot be scanned** (`blockUnscanned`) is on, the Edge blocks until the dataset loads; otherwise the rule passes.

## Related

- [How to prevent data leaks with DLP](prevent-data-leaks-with-dlp.md)
- [How to turn on TLS inspection](turn-on-tls-inspection.md)
- [ADR-0029: DLP exact data match](../adr/0029-dlp-exact-data-match.md)
- [CLI reference](../reference/cli.md)
