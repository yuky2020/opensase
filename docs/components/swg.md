# Secure web gateway (SWG)

The secure web gateway controls web traffic at the Edge: which sites open, what may be uploaded, and
which files are safe. Step by step: [Web and SaaS security](../admin/web-security.md).

## What it does

**Without decryption**, for every tenant:

- Block [web categories](../kb/filter-dns-and-web-categories.md), also
  [new and unknown sites](../kb/block-newly-registered-domains.md)
  ([ADR-0022](../adr/0022-web-categories-ut1.md)).
- Check the server name of every connection, so a block also works when a device uses another DNS
  ([ADR-0017](../adr/0017-web-saas-control-sni.md)).
- Force [SafeSearch](../kb/enforce-safesearch.md) for Google, YouTube, Bing and DuckDuckGo.

**With [TLS inspection](../kb/turn-on-tls-inspection.md)**, which a tenant turns on and which needs a
certificate on the devices ([ADR-0018](../adr/0018-tls-inspection.md)):

- [Rules for addresses, methods and uploads](../kb/block-urls-and-uploads.md) and added request
  headers.
- [Malware scanning](../kb/scan-files-for-malware.md) with ClamAV or an ICAP server.
- [Data loss prevention](dlp.md).
- [Read-only browsing](../kb/browse-risky-sites-read-only.md): people can read a site but not send
  data to it ([ADR-0057](../adr/0057-remote-browser-isolation.md)).
- [Isolated browser](../kb/isolate-risky-sites.md): the site runs in a disposable browser on your
  server ([ADR-0059](../adr/0059-pixel-streaming-browser-isolation.md)).


## How inspection works

```mermaid
flowchart LR
    Dev["Device<br/>(inspection on)"] --> QUIC{"HTTP/3?"}
    QUIC -- Yes --> Refuse["Refused, so the browser<br/>uses HTTP/2"]
    QUIC -- No --> Bypass{"Site on the<br/>never-decrypt list?"}
    Bypass -- Yes --> Splice["Passed on<br/>untouched"]
    Bypass -- No --> Term["Decrypted with the<br/>tenant's certificate"]
    Term --> Rules["Address rules<br/>and headers"]
    Rules --> Scan["DLP and malware scan"]
    Scan --> Up["Encrypted again,<br/>server certificate checked"]
    Splice --> Origin(("Website"))
    Up --> Origin
```

- HTTP/1.1 and HTTP/2 are inspected ([ADR-0023](../adr/0023-http2-inspected-path.md)). HTTP/3 is refused,
  and browsers then use HTTP/2 ([ADR-0030](../adr/0030-ech-and-http3.md)).
- The Edge signs with an intermediate certificate that is valid for 7 days. Its key never leaves the
  Edge. Without a valid one, inspected connections are blocked.
- IPv6 web traffic is refused, so browsers use IPv4, unless the Edge runs with `-inspect-ipv6`.
- Put sites that must not be decrypted, such as banks, health services and apps with pinned
  certificates, on the **Never decrypt** list.

## Limits

- There is no explicit proxy mode and no PAC file: traffic arrives through the tunnel.
- There is no bandwidth limit for each user or site.

## When something fails

- **The malware scanner does not answer:** files pass, unless **Block what cannot be scanned**
  (`malware.blockUnscanned`) is on.
- **The website's certificate is not valid:** the connection is refused.
