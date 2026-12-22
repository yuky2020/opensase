# SaaS control (CASB)

A *cloud access security broker* (CASB) controls which cloud apps people use and how. OpenSASE does
this in the traffic that passes the Edge. Step by step:
[Control SaaS apps](../kb/control-saas-apps.md).

## What it does

- **See which apps are used.** Every activity record carries the SaaS app and web category. The
  **SaaS apps** page of the portal shows them.
- **Block apps or whole categories,** with exceptions. This works without decrypting traffic: on
  DNS names, on the device and at the Edge, and on the server name of each connection
  ([ADR-0017](../adr/0017-web-saas-control-sni.md)).
- **Allow only the company account.** With [TLS inspection](../kb/turn-on-tls-inspection.md), the
  Edge adds the header with which many SaaS apps limit sign-in to your own organisation.
- **Block activities** that have their own address or method, such as uploads
  ([guide](../kb/block-urls-and-uploads.md)).
- **Look for sensitive data** in uploads and downloads, with [DLP](dlp.md).

The app catalogue is in `pkg/saas`: a list of well-known apps with their domains and categories.

## Limits

- Files already stored in SaaS apps are not scanned. That would need access to each app through its
  API; it is [deferred](../project-map.md).
- Actions such as sharing a file can be blocked only where the app uses its own path or method for
  them.
