# ADR-0073: Safe copy of downloads from isolated sites

Status: Accepted (2026-12-24). Extends [ADR-0059](0059-pixel-streaming-browser-isolation.md) and
replaces the proposal in [#149](https://github.com/yuky2020/opensase/pull/149). Built in the steps
of the rollout section.

## Context

Downloads are off in isolated sessions, because the device must receive nothing from the site but
video. A user who needs an invoice or a data sheet from an unknown site then has no good answer:
the admin can only allow the whole site, and its code, on the device.

The proposal in #149 offered the original file after a malware scan. The sites that get isolated
are exactly those whose files are too new for signatures, so that option is dropped. The decisions
already taken stay: new tenants start with `off`, and a refused file is never released.

A trial with the session image (Chromium 159, `DownloadRestrictions: 3`) showed that the design
below needs no change to the remote browser:

- For a link, a new tab, a form or a `download` attribute, Chromium still sends the request through
  the Edge, and drops the answer afterwards. The page that held the link stays open.
- A PDF opened in the page is asked for once, whole, without `Range`.
- Chromium stops reading a large file early, so the Edge must read the file on its own.

`TestSessionDownloadRequests` (`make isolation-smoke`) keeps checking this with each new image.

## Decision

The user can get a **safe copy**: a PDF that the Edge builds from pictures of the pages. The
original file never reaches the device. The first version accepts PDF, PNG, JPEG, GIF (first
frame) and WebP.

### Flow

1. **Capture.** On the inspected path of a session, the Edge recognises an answer that opens a
   file: a navigation (`Sec-Fetch-Mode: navigate`) answered with an attachment, a PDF or an image.
   It reads the whole file into memory before it answers the browser, and applies the tenant's
   malware and DLP download rules. The file type comes from the content, not from its headers.
2. **Offer.** The viewer's own bar, which the site cannot draw on, shows the file name, the host
   it came from and **Get a safe copy**. The viewer asks the Edge for the list, so neither the site
   nor the node can add to it. Nothing is converted without a click.
3. **Conversion.** The Edge sends the file to an isolation node that has the converter. The node
   starts one container for this file, without network and without any mount: the file goes in on
   standard input, pictures come out on standard output.
4. **Rebuild.** The Edge reads raw pixels, checks every size, encodes each page as JPEG and writes
   a new PDF with a fixed structure: pages and pictures, nothing else.
5. **Delivery.** The viewer fetches the PDF with a single-use ticket, valid 60 seconds and bound to
   the device and the session. The Edge then forgets the file.

### Policy

`web.isolation.downloads`: `off` (default) or `safe-copy`. An older Edge ignores the field and
delivers nothing.

With `safe-copy` and malware scanning of downloads on, a file that could not be scanned is not
offered, whatever `blockUnscanned` says. DLP rules keep their own `blockUnscanned`. A host on which
the user is read-only (ADR-0057) gives no files, so no copies either.

### Limits

| Limit | Value |
|---|---|
| Original file, after content decoding | 20 MiB |
| Pages | 100, else refused (never cut short) |
| Resolution | 150 dpi, at most 3508 pixels on the long side |
| Conversion | 60 s; one at a time per device, two per node |
| Files waiting per session | 3; a new one replaces the oldest |
| Memory for files on one Edge | 200 MiB, originals and copies together |
| Copy | 64 MiB |

### Node link

`IsolationHello.convert` says that the node has a converter. The Edge then may send the command
`convert` with a conversion ID. The node answers with `POST /v1/isolation/conversions/{id}`, whose
response is the file and whose request body carries the result:

```text
page    = width uint32, height uint32 (big endian), then width*height*3 bytes RGB
stream  = deflate(page* , 0 uint32, status uint8)
```

The node agent compresses the stream, because a white page is 6 MB of pixels. The Edge decodes it
with Go's `compress/flate` and never reads more than the sizes it accepted. Any other status than
0, a missing end or an extra byte fails the conversion as a whole. An older node never declares
`convert` and never receives the command.

### Logging

A flow record with `where: "isolation"` gets a `file` object: SHA-256 and size of the original,
type and outcome. The file name is not stored: it is often personal data.

## Alternatives

- **The original after a scan:** see Context.
- **Printing to PDF inside the session:** the container that ran the hostile page would produce the
  file the device opens.
- **Letting the node build the PDF:** a compromised node could then send any PDF to the device.
  With pixels it can only send wrong pictures.
- **Rendering on the Edge:** PDF parsers are a common target, and the Edge holds the keys of the
  tunnels.
- **Office files:** wanted, in a later version with a LibreOffice image of its own.

## Consequences

- The copy has no selectable text, no links and does not work with a screen reader.
- Programs, archives, password-protected files and signed invoices (`.xml`, `.p7m`) are refused
  with an explanation in the bar. Files that page code creates (`blob:`) never cross the network
  and are not offered.
- Uploads and copying text out stay off.
- The node operator builds one more image and rebuilds it with the session image.
- Threat model: T27 extended, T32 and T33 added.

## Rollout

1. This ADR and the check of the remote browser.
2. Converter image, one-shot container and the node's side of the link.
3. Edge: policy field, capture, conversion, PDF and delivery, viewer bar, flow records.
4. Portal and guides.

The setting can be stored only from step 3 on, so nothing changes for users before that.
