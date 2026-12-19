# Isolation node

## Purpose

The isolation node runs web pages in a disposable Chromium on a server and shows them in the
user's own browser as a picture. The page's code, including any browser exploit, never runs on
the user's device. Design and measurements: [ADR-0059](../adr/0059-isolation-node.md); background
and alternatives: [ADR-0057](../adr/0057-remote-browser-isolation.md).

The node is optional. Without it, read-only browsing works as before.

## How a session starts

1. A user opens a site that the tenant's policy makes read-only and tries to send something (a
   form, an upload, a download). The Edge shows the read-only page.
2. With an isolation node configured, that page has a link: **Open this site in an isolated
   browser**. The link stays on the site's own host (`/.well-known/opensase-isolate`), where the
   Edge answers it.
3. The Edge checks that the user clicked it (browser fetch metadata), that the site is read-only
   for this device, and that the device has not asked for more than six sessions in the last
   minute. It then redirects the browser to the node with a ticket: signed, valid for one
   minute, usable once, naming the tenant, the device and the page.
4. The node checks the ticket, starts a browser for the page and sends the user to the viewer.

The isolated tab stays on the ticket's site and is read-only too: no form posts, uploads,
beacons or WebSockets leave it, and nothing downloads. Copy and paste between the device and the
isolated page are off.

## Deploy

### Keys and certificates

```sh
# On the Edge host: the ticket key. Keep it 0600; give the node the printed public key.
isolation keygen -out /etc/opensase/isolation-ticket.key > ticket.pub
```

The node needs a TLS certificate that users' browsers trust (a public certificate for its name,
or one from the company's own CA). Several Edges can share one node: put each Edge's public key on
its own line in the `-ticket-keys` file.

### The node (production)

Run it on its own host, with Docker and gVisor (`runsc`) installed, and give the session
containers a network that reaches the internet only:

```sh
# Session containers must not reach each other: the node refuses to start otherwise.
docker network create -o com.docker.network.bridge.enable_icc=false isolation-egress
# Then firewall that network so it reaches the internet only.
isolation serve \
  -listen :8445 -tls-cert node.crt -tls-key node.key -ticket-keys ticket.pub \
  -launcher docker -image chromedp/headless-shell:stable -runtime runsc \
  -network isolation-egress -memory 768m -cpus 1 -max-sessions 10
```

| Flag | Default | Meaning |
|---|---|---|
| `-listen` | `:8445` | HTTPS address of the viewer (post-quantum TLS only, like every OpenSASE listener) |
| `-tls-cert`, `-tls-key` | | Node certificate and key |
| `-ticket-keys` | | Public keys allowed to sign tickets, one per line |
| `-launcher` | `docker` | `docker`: one container per session; `local`: Chromium processes on the node (development only) |
| `-image` | `chromedp/headless-shell:stable` | Image with Chromium DevTools on port 9222 |
| `-runtime` | | Container runtime; `runsc` (gVisor) is recommended |
| `-network` | `bridge` | Docker network of the session containers; it must have inter-container traffic off (`enable_icc=false`), or the node refuses to start (`-allow-shared-network` overrides, for tests) |
| `-memory`, `-cpus` | `768m`, `1` | Limits per session container |
| `-proxy` | | Chromium `--proxy-server`, for an egress proxy |
| `-max-sessions` | `8` | Concurrent sessions; size from memory (about 250 MiB each, measured) |
| `-idle`, `-max-lifetime` | `5m`, `30m` | Session ends without a viewer for this long, or after this long |
| `-jpeg-quality` | `60` | Frame quality: lower saves bandwidth (about 9 Mbit/s while scrolling at 60) |

Rebuild or pull the Chromium image at least every two weeks: Chromium's security releases come
that often.

### The node (development)

```sh
mkdir -p deploy/dev/pki/isolation
isolation keygen -out deploy/dev/pki/isolation/ticket.key > deploy/dev/pki/isolation/ticket.pub
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -keyout deploy/dev/pki/isolation/node.key -out deploy/dev/pki/isolation/node.crt \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost
docker compose -f deploy/dev/docker-compose.yml --profile isolation up -d isolation
```

The dev service runs Chromium inside the node's container without Chromium's own sandbox.

### The Edge

```sh
edge ... -isolation-url https://isolation.example.com:8445 \
         -isolation-ticket-key /etc/opensase/isolation-ticket.key
```

In the dev Compose file, set `EDGE_ISOLATION_URL` (and `EDGE_ISOLATION_KEY` if the key is not at
`/pki/isolation/ticket.key`). The Edge needs TLS inspection on for the tenant, as read-only
browsing does.

### An admin opening a suspicious link

```sh
isolation ticket -key ticket.key -node https://isolation.example.com:8445 -url 'https://suspicious.example/'
```

prints a one-minute link. `-read-only=false` lets the isolated tab post forms (still locked to the
site).

## Check it works

- `curl https://isolation.example.com:8445/healthz` answers `ok`.
- The node logs `isolation session opened` and `isolation session closed` with tenant, device and
  host (never the full URL).
- In **Activity**, flows with rule `isolate:ticket` show tickets the Edge issued; `isolate:refused`
  shows refused requests (a script, another host, a site that is not read-only, too many).

## Limits

- The Edge does not filter what the isolated browser fetches yet: confine the node's network.
- Sessions start from the read-only page or an admin's ticket; there is no `isolate` policy
  outcome yet.
- JPEG frames use more bandwidth than video would (ADR-0059 Measurements).
- Text typed into an isolated page reaches that page; isolation protects the device, not what the
  user types.
