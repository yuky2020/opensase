# Data loss prevention (DLP)

DLP looks for sensitive data in uploads, and if you want in downloads, and blocks or records the
transfer. It needs [TLS inspection](../kb/turn-on-tls-inspection.md). Step by step:
[Prevent data leaks](../kb/prevent-data-leaks-with-dlp.md) and
[Protect specific records](../kb/protect-records-with-exact-data-match.md).


## What it finds

| Method | Finds |
|---|---|
| Built-in detectors | Credit card numbers, IBANs, Italian tax codes (each with its check digits), private keys, email addresses |
| Your patterns | Regular expressions (RE2) |
| Your data ([ADR-0029](../adr/0029-dlp-exact-data-match.md)) | Exact values, records or parts of documents that you upload. OpenSASE keeps only keyed hashes. |

## What it can read

- Text and forms, also compressed with gzip or deflate.
- ZIP files, Office documents (current and legacy), RTF and PDF
  ([ADR-0021](../adr/0021-dlp-documents-downloads.md),
  [ADR-0024](../adr/0024-dlp-legacy-office-ocr.md),
  [ADR-0026](../adr/0026-pdf-structure-cid-images.md)).
- Text in images, also inside PDFs, with the optional OCR service.

## Rules

A rule (`web.dlp`) has domains, detectors, a number of matches, and the action `block` or `allow`
(only record). Turn on **Block bodies that cannot be scanned** (`blockUnscanned`) to also stop
content that the Edge cannot read: larger than 8 MiB, encrypted, or damaged. Without it such content
passes.

## Privacy

Records name the rule and the number of matches, never the data found.
