# ADR-0061: Downloads from isolated sites

Status: Proposed (2026-12-20). Extends ADR-0059.

## Context

ADR-0059 turned downloads off in isolated sessions: the remote Chromium runs with
`DownloadRestrictions: 3` and the user can only look at the page. That is the safest default, but
it makes isolation useless for a common case: a user on an unknown or newly registered site who
needs the invoice, the datasheet or the driver it offers. Today the admin's only choices are
"isolate and lose the file" or "allow the site and run its code on the device".

What we already have:

- The remote Chromium's egress goes through the Edge web path as the device's traffic, so every
  file it fetches already passes the ClamAV scan of ADR-0020 when `web.malware.downloads` is on.
- The viewer is an Edge page with a single-use ticket bound to the device (ADR-0059), and the
  node talks to the session over a Unix socket only.

A signature scan alone is weak for this use: the sites we isolate are exactly the ones whose
files are too new for signatures. So the design must let the admin choose how much of the file
reaches the device.

## Decision

### Policy

A new `web.isolation.downloads` setting, per tenant:

| Value | Effect |
|---|---|
| `off` (default) | as today: Chromium refuses every download. |
| `scanned` | the original file reaches the device after it was scanned and found clean. |
| `pdf` | only a re-rendered PDF reaches the device: documents and images are printed to PDF inside the session; any other type is refused. |

`scanned` and `pdf` force `blockUnscanned` for files fetched by an isolation session, whatever
the tenant's `web.malware.blockUnscanned` says: a file larger than the scan limit, a partial
response or a scanner outage means no download. `scanned` is refused by the Control Plane while
`web.malware.downloads` is off.

### Flow

1. Chromium saves the file in the session's download directory (tmpfs, 50 MiB cap, one file at a
   time). On the way in the Edge scanned it like any other download (ADR-0020); a malware verdict
   already stops it there, and the user sees the block page inside the remote browser.
2. The session helper tells the node over the existing socket: name, size, SHA-256 and the
   type Chromium detected. In `pdf` mode it first prints the file to PDF with headless Chromium in
   the same container (documents Chromium can open: PDF, images, plain text; Office files are
   refused in this version) and offers only the PDF.
3. The node streams the file to the Edge on the node link. The Edge scans it again with clamd
   (the PDF is a new file; the original may have been unpacked on the way in) and keeps it in
   memory, at most 50 MiB per session and 200 MiB per Edge.
4. The viewer shows a "Download <name>" bar. The click fetches it from the Edge with a new
   single-use ticket bound to the device and the session, valid 60 s, served with
   `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` and the scanned
   SHA-256 in a header.
5. The file is dropped from the Edge when it is fetched, when the ticket expires or when the
   session ends.

Each download writes a flow record with `where: "isolation"`, the file name, size, SHA-256,
the mode and the scan verdict, so the admin can search for a hash later.

### Not in this version

- Releasing a refused file: excluded by decision, not postponed (see the end).
- Uploads, copy-out of text and audio stay off.
- Office files in `pdf` mode (they need LibreOffice in the image, about 400 MB more).
- Sandbox detonation of the file.

## Alternatives

- **Let Chromium download straight to the device:** impossible by design, the device only
  receives video.
- **Scan only on the way in:** cheaper, but a file unpacked by the site's JavaScript (a blob URL)
  never crosses the Edge as a download. The second scan on the node link covers that.
- **Content disarm with a third-party CDR engine:** better for Office files, but closed source
  or heavy; the PDF re-render covers the common cases with what the image already contains.

## Consequences

- An admin who turns on `scanned` accepts that a file unknown to ClamAV reaches the device; the
  portal says so next to the setting and suggests `pdf`.
- The Edge needs memory for pending downloads (capped as above).
- Contract changes (`pkg/policy/types.go`, `pkg/api/types.go`): the `web.isolation.downloads`
  field, its value in the snapshot sent to the Edge, and the download offer on the node link
  (`api.IsolationDownload`).
- Threat model: a hostile file in `scanned` mode is the residual risk; the PDF re-render moves it
  to the PDF reader on the device.

## Decisions by the lead (2026-12-21)

1. New tenants start with `off`; an admin can change it.
2. A refused file is never released: no request, no review queue, no exception. What is isolated
   stays isolated. The Edge deletes a refused file at once.
