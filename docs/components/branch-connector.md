# Branch Connector

## What it is

The Branch Connector connects a branch office, lab, store, or small site to an OpenSASE Edge. It sends traffic from your LAN subnets through the post-quantum tunnel so SWG, FWaaS, DNS filtering, and ZTNA apply to devices that cannot run a client, such as printers, IoT devices, guest networks, and local servers.

It runs the same gateway engine as the [Workload Gateway](workload-gateway.md) ([ADR-0015](../adr/0015-workload-gateway-mvp.md), [ADR-0040](../adr/0040-branch-connector-packaging.md), [ADR-0041](../adr/0041-branch-sites-ha-per-host-policy.md), [ADR-0052](../adr/0052-branch-multi-wan.md)).

```mermaid
flowchart LR
    subgraph LAN["Branch LAN"]
        H1["Workstations &<br/>servers"]
        H2["Printers &<br/>IoT hosts"]
    end

    BC["Branch Connector<br/>NAT or routed mode<br/>fail-closed kill switch"]

    subgraph Edge["OpenSASE Edge"]
        Policy["Firewall & DNS<br/>per-host srcCidrs rules<br/>(routed mode)"]
        SWG["SWG / TLS inspection"]
        Broker["ZTNA broker<br/>TCP & UDP"]
    end

    CP["Control Plane<br/>enrol · snapshots · routes"]
    Conn["Connector<br/>outbound PQ mTLS"] -- "TCP & UDP" --> Apps[("Private apps")]

    H1 --> BC
    H2 --> BC
    BC -- "PQ WireGuard<br/>(UDP 51820)" --> Policy
    BC -. "mTLS · snapshots" .-> CP
    Policy --> SWG --> Net(("Internet / SaaS"))
    Policy --> Broker
    Broker <-- "HTTP/2 broker" --> Conn
```

## Two ways to run it

!!! note
    The `opensase-branch` image is published from release 1.0.3 (`linux/amd64` and `linux/arm64`). To build it yourself: `docker build -t opensase-branch -f deploy/release/Dockerfile.branch .`

Both methods run the same `opensase-client` binary and flags underneath and are equally supported:

1. **Container image (`ghcr.io/yuky2020/opensase-branch`, amd64 and arm64)**: recommended for a dedicated Linux box or VM. Environment variables configure the gateway and the entrypoint validates forwarding before starting.
2. **Direct binary (`opensase-client -gateway ...`)**: from the Linux packages or standalone binaries ([Download](../download.md)). Use this when you prefer systemd or have no container runtime.

Container example:

```bash
docker run -d --name opensase-branch --restart unless-stopped \
  --network host \
  --cap-add NET_ADMIN \
  --device /dev/net/tun \
  -e OPENSASE_CONTROL_URL="https://control.example.com:9443#sha256=<root-ca-sha256>" \
  -e OPENSASE_SUBNETS="192.168.10.0/24" \
  -v ./provisioning.key:/run/secrets/provisioning_key:ro \
  -v opensase-branch-state:/var/lib/opensase-branch \
  ghcr.io/yuky2020/opensase-branch:latest
```

Direct binary example:

```bash
sudo opensase-client \
  -control "https://control.example.com:9443#sha256=<root-ca-sha256>" \
  -enroll -key-file /run/secrets/provisioning_key \
  -state /var/lib/opensase-branch \
  -name branch-office-1 \
  -gateway 192.168.10.0/24 \
  -health-listen 127.0.0.1:8080 \
  -network ethernet
```

## Before you start

- Create a service user and a device provisioning key in the Control Plane using `opensasectl` or the admin portal. Save the key to a file with mode `0600`.
- Prepare a Linux host with kernel TUN support (`/dev/net/tun`).
- Use a dedicated host: gateway mode sets the default route into the tunnel, so the host's own traffic goes through the Edge too.
- Make the host the default gateway for the branch LAN (via DHCP router option or static routes), or route LAN traffic through it.
- Enable kernel IP forwarding: `net.ipv4.ip_forward=1` (and `net.ipv6.conf.all.forwarding=1` if you forward IPv6 subnets).

## Quick start with Compose

Use the example file at `deploy/branch/compose.yaml` in the repository:

1. Place the provisioning key at `./provisioning.key` (`chmod 0600 ./provisioning.key`).
2. Edit `OPENSASE_SUBNETS` (and `OPENSASE_ROUTED` if you want routed mode) in `compose.yaml`.
3. Export `OPENSASE_CONTROL_URL` (or add it to `.env`) and start the service:

```bash
export OPENSASE_CONTROL_URL="https://control.example.com:9443#sha256=<root-ca-sha256>"
docker compose -f deploy/branch/compose.yaml up -d
```

Compose with host networking cannot set kernel sysctls, so enable forwarding on the host:

```bash
sudo sysctl -w net.ipv4.ip_forward=1
```

### Quick start with `docker run`

```bash
docker run -d --name opensase-branch --restart unless-stopped \
  --network host \
  --cap-add NET_ADMIN \
  --device /dev/net/tun \
  -e OPENSASE_CONTROL_URL="https://control.example.com:9443#sha256=<root-ca-sha256>" \
  -e OPENSASE_SUBNETS="192.168.10.0/24" \
  -e OPENSASE_ROUTED="false" \
  -e OPENSASE_NAME="branch-paris" \
  -v "$PWD/provisioning.key:/run/secrets/provisioning_key:ro" \
  -v opensase-branch-state:/var/lib/opensase-branch \
  ghcr.io/yuky2020/opensase-branch:latest
```

With `--network host`, Docker cannot set `net.*` sysctls: enable `net.ipv4.ip_forward=1` on the host (and `net.ipv6.conf.all.forwarding=1` when `OPENSASE_SUBNETS` includes IPv6 ULA prefixes), and persist it in `/etc/sysctl.d/`.

Once enrolled, the connector stores its identity in `/var/lib/opensase-branch`. The provisioning key is used only for the first enrolment; the entrypoint passes `-enroll -key-file` only when the key file exists.

## Configuration

| Environment variable | Default | `opensase-client` flag | Notes |
|---|---|---|---|
| `OPENSASE_CONTROL_URL` | *(required)* | `-control` | Control Plane URL (pin the CA with `#sha256=...` or pass `OPENSASE_CA_FILE`). |
| `OPENSASE_SUBNETS` | *(required)* | `-gateway` | Comma-separated IPv4 or IPv6 ULA CIDRs to forward into the tunnel. |
| `OPENSASE_KEY_FILE` | `/run/secrets/provisioning_key` | `-enroll -key-file` | Passed only when the file exists. Never logged. |
| `OPENSASE_CA_FILE` | *(unset)* | `-ca` | Optional custom root CA bundle file. |
| `OPENSASE_NAME` | `branch-<hostname>` | `-name` | Device name registered in the Control Plane. |
| `OPENSASE_ROUTED` | `false` | `-gateway-routed` | Set to `true` to disable gateway NAT. Any value other than `true` or `false` exits with an error. |
| `OPENSASE_MAP` | *(unset)* | `-gateway-map` | Comma-separated `LAN=MAPPED` CIDRs for 1:1 `NETMAP` translation (e.g. `192.168.1.0/24=10.201.1.0/24`; [ADR-0051](../adr/0051-site-address-mapping.md)). Requires `OPENSASE_ROUTED=true`. |
| `OPENSASE_WAN` | *(unset)* | `-wan` | Up to 2 uplinks in priority order (`iface[=ipv4-gw]`, e.g. `eth0=192.0.2.1,wwan0=198.51.100.1`; omit `=gw` for point-to-point links). IPv4 only ([ADR-0052](../adr/0052-branch-multi-wan.md)). |
| `OPENSASE_STATE` | `/var/lib/opensase-branch` | `-state` | Persistent state directory for device keys and enrollment state. |
| `OPENSASE_HEALTH_LISTEN` | `127.0.0.1:8080` | `-health-listen` | Address for the HTTP `/healthz` and `/uplinks` endpoints. |
| `OPENSASE_KILL_SWITCH` | `true` | `-kill-switch` | Passed as `-kill-switch=<value>`. Keeps blocking LAN egress if the connector stops. |
| `OPENSASE_STATUS_EVERY` | `30s` | `-status-every` | Interval for periodic status logs. |
| `OPENSASE_SITE` | *(unset)* | `-site` | Branch site ID or name joined at enrolment. Required when `OPENSASE_VRRP_VIP` is set. |
| `OPENSASE_VRRP_VIP` | *(unset)* | `-site-claim` + keepalived | VRRP virtual IP in CIDR form on the LAN interface (e.g. `192.168.10.1/24`). Enables keepalived and `-site-claim`. |
| `OPENSASE_VRRP_INTERFACE` | *(unset)* | keepalived | LAN interface carrying the VRRP VIP (required when `OPENSASE_VRRP_VIP` is set). |
| `OPENSASE_VRRP_ROUTER_ID` | `51` | keepalived | VRRP virtual router ID (`1`–`255`). Must match on both connectors of the pair. |
| `OPENSASE_VRRP_PRIORITY` | `100` | keepalived | VRRP priority (`1`–`254`). Use a higher priority on the primary (e.g. `150`) and a lower one on the backup (`100`). |
| `OPENSASE_VRRP_PEER` | *(unset)* | keepalived | Optional unicast peer LAN IP. When unset, keepalived uses VRRP multicast (`224.0.0.18`). |
| `OPENSASE_VRRP_PASSWORD_FILE` | *(unset)* | keepalived | Optional file holding the VRRP authentication password (mode `0600`). Never logged. |

The entrypoint always passes `-network ethernet`. Any extra arguments appended after the image name are forwarded verbatim to `opensase-client`.

## NAT or routed mode

Choose between NAT mode and routed mode based on your visibility and reachability needs:

- **NAT mode (`OPENSASE_ROUTED=false`, default)**: the connector masquerades all LAN traffic behind its own tunnel address. No extra Control Plane configuration is needed. Flow logs show the connector's tunnel address as the source, and hosts on the LAN stay unreachable from outside.
- **Routed mode (`OPENSASE_ROUTED=true` / `-gateway-routed`)**: the connector forwards packets with their real LAN source addresses. Use this for per-host flow visibility and when other sites or users need to reach hosts in the branch; inbound access is denied by default until a mesh rule selects the site (see [How to allow device-to-device traffic](../kb/allow-device-to-device-traffic.md)).

Routed mode requires authorizing the branch CIDRs on the connector's device record in the Control Plane:

```bash
opensasectl device-routes set -tenant <tenant> -device <device-id> -cidr 10.40.0.0/24
```

Repeat `-cidr` for multiple subnets. Check the authorized routes with:

```bash
opensasectl device-routes get -device <device-id>
```

For IPv6 ULA prefix requirements and Edge settings, see [IPv6 subnets](workload-gateway.md#ipv6-subnets-issue-92).

## Sites

A **site** groups a branch office's LAN subnets, forwarding mode (`nat` or `routed`), and up to two Branch Connectors in the Control Plane ([ADR-0041](../adr/0041-branch-sites-ha-per-host-policy.md)):

- Manage sites from the admin portal (**Sites** page; all tenant roles can read, tenant admins can create, edit, and delete) or with `opensasectl`:

```bash
opensasectl site add -tenant acme -name milan -subnets 10.40.0.0/24,10.41.0.0/24 -mode routed
opensasectl site list -tenant acme
opensasectl site get -tenant acme -id <site-id>
opensasectl site set -tenant acme -id <site-id> -connectors <dev-1>,<dev-2>
opensasectl site rm -tenant acme -id <site-id>
```

- A connector joins a site automatically at enrolment when started with `OPENSASE_SITE=<name-or-id>` (or `opensase-client -site <name-or-id>`). The first connector to join a site without an active connector becomes active.
- For **routed** sites, the Control Plane gives the site's subnets directly to the active connector in the Edge peer feed; you do not need to run `opensasectl device-routes set` by hand. Routed site subnets cannot overlap with another routed site or any device's authorized routes (HTTP 409).
- Deleting a site removes its route ownership; its connectors remain enrolled as devices.

## High availability (VRRP)

Deploy an active/standby pair of Branch Connectors on **two separate Linux hosts** sharing a single VRRP virtual IP (`OPENSASE_VRRP_VIP`). Configure that virtual IP as the default gateway for LAN clients (via DHCP router option or static routes) so branch hosts always send traffic to one stable next hop.

An example Compose file is provided at `deploy/branch/compose.ha.yaml` (primary priority `150`, backup priority `100`). Run one service per host:

```bash
# On host A (primary):
docker compose -f deploy/branch/compose.ha.yaml up -d branch-primary

# On host B (backup):
docker compose -f deploy/branch/compose.ha.yaml up -d branch-backup
```

When `OPENSASE_VRRP_VIP` is set, the container image enables `-health-listen` and `-site-claim`, writes `/etc/keepalived/keepalived.conf`, and runs `keepalived` alongside `opensase-client`:

- **Tunnel health tracking:** keepalived runs `/usr/local/bin/branch-vrrp.sh check http://127.0.0.1:<port>/healthz` as a `track_script`. While the tunnel is down (`/healthz` does not return 200), keepalived enters `FAULT` and yields the VIP to the peer.
- **Route takeover:** when a connector transitions to VRRP `MASTER`, `notify_master` runs `/usr/local/bin/branch-vrrp.sh master <state-dir>`, which invokes `opensase-client site-active` (`POST /v1/site/active` over device mTLS) to move the routed site's routes to the new master.
- **Unicast vs multicast:** leave `OPENSASE_VRRP_PEER` unset to use standard VRRP multicast (`224.0.0.18`) on a flat LAN. Set `OPENSASE_VRRP_PEER` to the other host's LAN IP to use VRRP unicast on networks where multicast is blocked (such as cloud VPCs or segmented switches).
- **Failover time and open flows:** VRRP failover takes about **3 seconds** (for NAT sites, new flows succeed immediately after VIP takeover). For routed sites, route propagation adds up to the Edge peer refresh interval (**10 seconds** by default). Open TCP/UDP flows reset on failover and reconnect through the new active connector.
- **Split brain:** the Control Plane allows only one active connector per site (**last claim wins**, tracked by a monotonic epoch with a 5-second anti-flap window while the current active connector still has a live Edge session). Because the Edge drops traffic from any connector that does not hold the site's routes, a split brain fails closed and cannot leak uninspected traffic.
- **Direct binary:** when running `opensase-client` directly without the container image, pass `-site <name> -site-claim -health-listen 127.0.0.1:8080` and configure the host's `keepalived` to run `opensase-client site-active -state <state-dir>` from `notify_master`.

## Per-host rules

In **routed** mode, packets keep their real LAN source IP addresses (`Flow.SrcIP`) through the tunnel to the Edge. Firewall rules can match individual hosts or LAN subnets using `match.srcCidrs` (IPv4 or IPv6 prefixes, e.g. `10.40.0.10/32` or `10.40.20.0/24`):

- **Edge-only:** rules with `srcCidrs` are evaluated at the Edge only; devices skip them during local evaluation (just as the Edge skips device-only attributes like `apps` and `networks`).
- **Admin portal:** in the firewall rule editor, fill in the optional **Source subnets** field (comma-separated CIDRs). The tenant's site subnets appear as suggestion chips.

## Health and monitoring

- The connector serves `GET /healthz` on `127.0.0.1:8080` (configurable via `OPENSASE_HEALTH_LISTEN`). It responds with HTTP 200 `ok` while the tunnel is up.
- When multi-WAN is configured (`OPENSASE_WAN` / `-wan`, [ADR-0052](../adr/0052-branch-multi-wan.md)), the health server also serves `GET /uplinks` returning JSON with the active interface and each uplink's health (`{"active":"eth0","uplinks":[{"dev":"eth0","up":true},{"dev":"wwan0","up":false}]}`), and returns `404` when `-wan` is not set. Uplinks are probed every 2 seconds (1-second TCP connect to the active Edge session port); 3 failures mark an uplink down, 5 successes bring it back, and switches send an immediate WireGuard keepalive so flows continue. See [How to use two Internet lines at a branch](../kb/use-two-internet-lines-at-a-branch.md).
- The container image includes a built-in `HEALTHCHECK` that probes `http://127.0.0.1:8080/healthz` every 30 seconds.
- Once enrolled, the connector appears in the admin portal under **Devices** like any other enrolled device.

## Fail closed

Gateway mode installs dedicated firewall rules so forwarded traffic from `OPENSASE_SUBNETS` can leave only through the OpenSASE tunnel. When the connector stops, the kill switch (`OPENSASE_KILL_SWITCH=true`) leaves the blocking filter rules in place so LAN devices never fall back to uninspected direct internet egress.

## Limits today

- HA failover drops open TCP/UDP flows; clients reconnect through the new active connector.
- VRRP requires either multicast (`224.0.0.18`) or unicast peer reachability (`OPENSASE_VRRP_PEER`) between the two hosts on the LAN.
- Multi-WAN (`-wan` / `OPENSASE_WAN`) is IPv4 only, supports at most 2 uplinks, and runs active/standby without load balancing or per-application steering.
- Per-host rules (`match.srcCidrs`) apply at the Edge only and require routed mode so real LAN source addresses reach the Edge.

## Troubleshooting

- **`IPv4 forwarding is disabled` / `IPv6 forwarding is disabled`**: the entrypoint checks `/proc/sys/net/ipv4/ip_forward` (and `/proc/sys/net/ipv6/conf/all/forwarding` when any CIDR contains `:`) before starting. Enable it on the host with `sudo sysctl -w net.ipv4.ip_forward=1` (and persist it in `/etc/sysctl.d/`).
- **Missing `/dev/net/tun`**: pass `--device /dev/net/tun` and `--cap-add NET_ADMIN`. On minimal Linux VMs, ensure the `tun` kernel module is loaded (`sudo modprobe tun`).
- **Routed mode drops all LAN traffic**: the Edge drops packets from source subnets that are not authorized for the device. Run `opensasectl device-routes get -device <device-id>` and authorize the exact subnets with `opensasectl device-routes set -tenant <tenant> -device <device-id> -cidr ...`.
- **MTU issues**: gateway mode clamps TCP MSS to the tunnel path MTU automatically. If non-TCP traffic (such as large UDP datagrams) stalls, lower the MTU on LAN clients or verify that ICMP fragmentation-needed messages are not blocked on the LAN.
