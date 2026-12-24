# Isolation nodes

An isolation node runs the remote browsers behind the **isolate** web outcome
([ADR-0059](../adr/0059-pixel-streaming-browser-isolation.md)). When a user opens an isolated
site, the Edge shows a viewer page instead of the site. The page itself loads in a disposable
Chromium on an isolation node, and the user sees a video of it. The site's code never runs on
the device.

Isolation nodes are optional. Without one, the Control Plane refuses `isolate` in policies.
The deployment owns the nodes and all tenants share them. Only the super-admin enrols or
revokes a node.

This page covers running the nodes. To choose which sites are isolated, see
[Web security](../admin/web-security.md#browser-isolation).

## How it works

```text
device browser ──viewer page, video (WebRTC)──▶ Edge ◀──node link (PQ TLS, outbound)── isolation node
                                                 ▲                                       │
                                                 └──── session egress (CONNECT) ─────────┘
                                                        through the Edge web path
```

- The node connects **out** to its Edges, with the same post-quantum TLS as Connectors
  (ALPN `opensase-isolation/1` on the Edge's Connector listener, `-broker-listen`, default
  `:8444`). It accepts no inbound connections.
- Each session is one container. A session ends when the viewer closes, after 5 minutes
  without input, after 60 minutes, or when the device disconnects. Its container is then
  removed.
- Session containers have no network. The page's traffic goes back to the Edge over the node
  link and through the same web path as the device: the tenant's policy, DNS filtering,
  categories and DLP all apply. Private addresses, tenant names and private apps are refused.
- The video travels from the node to the Edge and then to the device inside the WireGuard
  tunnel. The Edge relays it on UDP ports 40000–40999 of its tunnel address (`-isolation-ports`).
  These ports are reached only through the tunnel; nothing needs opening on the Internet.

## Requirements

| | |
|---|---|
| **Host** | Linux x86-64 with cgroup v2. A VM is fine. |
| **Container runtime** | Docker or podman. Docker, with or without gVisor, is the tested runtime in this release; `-container-cli` defaults to podman. Access to the Docker socket is equivalent to root on the host: use rootless Docker or podman, and keep the node on a host of its own. |
| **gVisor** | Recommended. Install it as a Docker runtime that allows host Unix sockets (see [Install gVisor](#install-gvisor)) and start the node with `-runtime runsc`. |
| **CPU and memory** | About 1 vCPU and 1 GB per concurrent session, plus the agent. The default of 2 sessions needs 2 vCPU and 4 GB. |
| **Disk** | About 1 GB for the session image. Sessions write only to memory. |
| **Network** | Outbound TCP to the Control Plane (enrolment, renewal, configuration) and to each Edge's Connector listener (`8444`). |
| **Edge** | TLS inspection on (`-inspect-listen`). Isolation needs it, and the Control Plane refuses `isolate` for a tenant without inspection. |
| **Edge firewall** | Tunnel UDP to the Edge's tunnel address on the relay ports (`40000-40999`) must be accepted. The Edge container image does this; set `EDGE_ISOLATION_PORTS` to change the range. A host with its own `INPUT` rules for the tunnel needs the same rule. |

Raise `-sessions` only when the host has another vCPU and 1 GB for each extra session. Beyond
that, add nodes. The Edge sends each new session to the node with the most free slots. When slots run short, it keeps one tenant from taking all of
them.

## Install gVisor

gVisor runs each session under its own user-space kernel, so a browser exploit that escapes
Chromium's sandbox still does not reach the host kernel. gVisor releases ship as an archive:
`runsc` needs the `gvisor-bin` folder next to it.

```sh
ARCH=$(uname -m)
URL=https://storage.googleapis.com/gvisor/releases/release/latest/$ARCH
curl -fsSLO "$URL/gvisor.tar.bz2" -O "$URL/gvisor.tar.bz2.sha512"
sha512sum -c gvisor.tar.bz2.sha512
sudo mkdir -p /opt/gvisor
sudo tar -xjf gvisor.tar.bz2 -C /opt/gvisor
sudo /opt/gvisor/runsc install -- --host-uds=open
sudo systemctl restart docker
```

`--host-uds=open` lets a session connect to the Unix socket the node opens for it; without it
every session stops as soon as it starts. It allows connecting to existing sockets only, not
creating them. Check the runtime with `docker run --rm --runtime=runsc alpine uname -r`: the
kernel version ends in `gvisor`.

## Build the session image

The image runs Chromium with its own sandbox, Xvfb and the session helper (VP8 video, WebRTC).
Build it from the repository:

```sh
make isolation-image                       # opensase/isolation-session:dev
make isolation-image ISOLATION_IMAGE=registry.example.com/opensase/isolation-session:2026-12-19
```

The build labels the image with its Chromium version and when Chromium was installed. The
node reports both, and the **Isolation nodes** page warns when the image is older than
21 days.

!!! warning "Rebuild every two weeks"
    Isolated sites are untrusted by design, and the session's Chromium is what they attack.
    Rebuild the image about every two weeks, and whenever a Chromium security fix ships.
    `make isolation-image` rebuilds without the cache so the newest Chromium package is
    installed. Push the new tag and restart the node with `-image` pointing to it. Open sessions
    keep the old image until they end.

Check an image with the smoke test before you deploy it. The test starts a session from the
image, loads a page over HTTPS through a test inspection root, receives the video, checks that
the Chromium sandbox is on and that input arrives:

```sh
make isolation-smoke ISOLATION_IMAGE=registry.example.com/opensase/isolation-session:2026-12-19
```

## Converter image for safe copies

!!! note "Not usable yet"
    The node can already convert files, but the Edge and the policy setting that use it come in a
    later step ([ADR-0073](../adr/0073-safe-copy-of-isolated-downloads.md)).

A safe copy is a PDF rebuilt from pictures of a file's pages. The pictures come from a second
image, which reads PDF, PNG, JPEG, GIF and WebP files:

```sh
make isolation-converter-image CONVERTER_IMAGE=registry.example.com/opensase/isolation-converter:2026-12-24
make isolation-converter-smoke CONVERTER_IMAGE=registry.example.com/opensase/isolation-converter:2026-12-24
```

The smoke test also gives it hostile files. Rebuild this image whenever you rebuild the session
image: the PDF reader in it handles untrusted files too. Pull or load it on the node host, then
start the node with `-converter-image`. The node does not pull it, and without it logs
*no safe copies of downloads* and serves sessions as before.

Each file gets a container of its own, with the runtime set by `-runtime`: no network, no mounts,
a read-only root, no capabilities, 768 MB of memory, 1 CPU, 64 processes and 60 seconds. At most
two run at the same time. They do not use session slots, so plan for another 1.5 GB and 2 vCPU on
a node that makes safe copies.

## Enrol a node

1. In the admin portal (super-admin), open **Isolation nodes** and select **New isolation node**.
2. Enter a name and the IDs of the Edges the node serves. The key is shown once: copy it.
   From a shell: `opensasectl isolation-nodes add -name iso-1 -edges edge-1,edge-2`.
3. On the node host, install `isolation-node` from the Linux release archive (or
   `go build ./cmd/isolation-node`). Run it as a user that may use the container runtime.
4. Save the key to a file readable only by that user. Then start the node:

```sh
isolation-node \
  -control-url 'https://cp.example.com:9443#sha256=<root CA fingerprint>' \
  -provisioning-key-file /etc/opensase-isolation/key \
  -state-dir /var/lib/opensase-isolation \
  -image registry.example.com/opensase/isolation-session:2026-12-19 \
  -container-cli docker \
  -runtime runsc \
  -seccomp /etc/opensase-isolation/seccomp-chromium.json
```

The key is used once. After enrolment the node keeps its certificate in `-state-dir` and renews
it on its own. You can then delete the key file. Once its Edges report it, the node shows as
**Online** on the **Isolation nodes** page, with the Edges it is connected to.

| Flag | Default | |
|---|---|---|
| `-sessions` | `2` | Concurrent sessions. |
| `-image` | | Session image. Required. |
| `-converter-image` | | Converter image for [safe copies of downloads](#converter-image-for-safe-copies). Without it the node makes none. |
| `-container-cli` | `podman` | `podman` or `docker`. |
| `-runtime` | | `runsc` for gVisor. |
| `-seccomp` | runtime default | Use `deploy/isolation/seccomp-chromium.json`. Docker's default profile blocks the user namespaces that Chromium's sandbox needs. |
| `-inspection-roots` | | Directory of `<tenant>.pem` files, used only with Edges that do not send the root. See below. |
| `-state-dir` | `/var/lib/opensase-isolation` | Node key, certificate and session sockets. Keep the path short, because Unix socket paths are limited to about 100 bytes. |

### Inspection roots

Each session's traffic goes through the Edge's TLS inspection, so the remote Chromium must
trust the tenant's inspection root. The Edge sends the root with each session, and the node
installs it after checking that it contains CA certificates and nothing else. You have nothing
to set up, and a root the tenant creates again reaches new sessions on its own.

Edges older than this release send no root. For those, the node falls back to one file per
tenant in the `-inspection-roots` directory:

```sh
opensasectl inspection-ca -tenant acme -o /etc/opensase-isolation/roots/acme.pem
```

A session that gets no root at all still starts, and the node logs `HTTPS will fail in this
session`: HTTPS sites then show a certificate error inside the remote browser.

## Limits

| Limit | Value |
|---|---|
| Session memory, CPU and processes | 1 GB, 1 CPU, 512 processes per container |
| Session time | 5 minutes without input, 60 minutes in all |
| Per device | One session waiting to start and two open at most. Beyond that the viewer says *Too many isolated pages are open on this device*. |
| Node admission | The node refuses a session while the host has less than 1 GB of memory available. |
| No capacity | The viewer says *No isolation capacity right now*. The flow is recorded with rule `isolate:no-capacity`. |

Session containers have a read-only root, no capabilities, no network and `no-new-privileges`.
They are never reused. Downloads, uploads, printing, extensions, the clipboard and audio are off
in the remote browser.

## Sizing

Measured with `scripts/bench-isolation.sh` (one session, 1280×720, Chromium 159, Docker
without gVisor, 2026-12-19):

| Page | Memory (peak) | CPU | Video to the device |
|---|---|---|---|
| Static page with a blinking text cursor | 255–268 MiB | 9% of one core | about 0.2 Mbit/s |
| Page scrolling without pause | 281–291 MiB | 54% of one core | about 2.3 Mbit/s |

A still screen costs almost nothing: the session encodes a frame only when the picture changes,
plus one frame a second. Plan for the scrolling figure on a busy node, and for about 2.5 Mbit/s
per active user between the Edge and its isolation nodes. gVisor adds CPU overhead. Measure
your own pages with the script on the node host.

## Monitor and troubleshoot

The **Isolation nodes** page (or `opensasectl isolation-nodes list`) shows each node's status, the Edges it is connected to, sessions in
use out of its slots, and its node and Chromium versions. It warns about an old image, and about
an Edge assigned to nodes where none is connected.

On the tenant's **Web inspection** page, the **Browser isolation** card shows whether isolation
is available, how many sessions are open, and how many devices run a client too old for
isolation. Those clients get a block instead.

| Symptom | Check |
|---|---|
| Node stays **Not enrolled** | The key was used already or expired: create a new node. Check that `-control-url` is reachable and its fingerprint is right. |
| Node **Offline** | The node cannot reach the Edges on `8444`, or its certificate was revoked. Read the node's log. |
| Viewer says *No isolation capacity right now* | All slots are in use, or no node is connected to the user's Edge. Add a node or raise `-sessions` if the host has room. |
| The remote page shows a certificate error | The node logged `HTTPS will fail in this session`: the Edge sent no root (an older Edge, or it could not get the tenant's inspection intermediate) and `-inspection-roots` has no current file for the tenant. Update the Edge, or download the root again. |
| The session stops when it starts | With gVisor, the node logs *session container exited before it reached the node*: add `--host-uds=open` to the `runsc` runtime (see [Install gVisor](#install-gvisor)). Otherwise run `make isolation-smoke` with the node's image. With Docker, pass `-seccomp`. |
| The viewer opens but the page stays black | The device's video reaches the Edge on UDP `40000-40999` of its tunnel address. On an Edge host with its own `INPUT` rules for the tunnel, accept those ports (the Edge container image does). The metric `opensase_isolation_relay_dropped_total` counts datagrams the relay dropped because they came from another device. |
| An isolated site is blocked, not isolated | The device's client is older than 1.1.0, or the Edge could not inspect the connection. Look for flows with rule `isolate:uninspected`. |

Flows record a device's visit to an isolated site with rule `isolate:<rule>`. They record the
remote browser's own requests with `where: "isolation"`.

To try isolation end to end on one machine, the dev stack runs a node and checks a session:
`ISOLATION=1 deploy/dev/bootstrap.sh`, then `deploy/dev/e2e.sh` (section 17).

## Revoke a node

On **Isolation nodes**, select **Revoke** (or run `opensasectl isolation-nodes revoke -id <node>`). The node's certificate stops working at once and its
sessions end. To replace a node, enrol a new one; a revoked node cannot come back.
