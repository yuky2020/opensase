# Branch Connector

## What it is

The Branch Connector connects a branch office, lab, store, or small site to an OpenSASE Edge. It sends traffic from your LAN subnets through the post-quantum tunnel so SWG, FWaaS, DNS filtering, and ZTNA apply to devices that cannot run a client, such as printers, IoT devices, guest networks, and local servers.

It runs the same gateway engine as the [Workload Gateway](workload-gateway.md) ([ADR-0015](../adr/0015-workload-gateway-mvp.md), [ADR-0040](../adr/0040-branch-connector-packaging.md)).

## Two ways to run it

!!! note
    The `opensase-branch` image is published from the first release after 1.0.2. Until then, run the binary or build the image yourself: `docker build -t opensase-branch -f deploy/release/Dockerfile.branch .`

Both methods run the same `opensase-client` binary and flags underneath and are equally supported:

1. **Container image (`ghcr.io/yuky2020/opensase-branch`)**: recommended for a dedicated Linux box or VM. Environment variables configure the gateway and the entrypoint validates forwarding before starting.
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
| `OPENSASE_STATE` | `/var/lib/opensase-branch` | `-state` | Persistent state directory for device keys and enrollment state. |
| `OPENSASE_HEALTH_LISTEN` | `127.0.0.1:8080` | `-health-listen` | Address for the HTTP `/healthz` endpoint. |
| `OPENSASE_KILL_SWITCH` | `true` | `-kill-switch` | Passed as `-kill-switch=<value>`. Keeps blocking LAN egress if the connector stops. |
| `OPENSASE_STATUS_EVERY` | `30s` | `-status-every` | Interval for periodic status logs. |

The entrypoint always passes `-network ethernet`. Any extra arguments appended after the image name are forwarded verbatim to `opensase-client`.

## NAT or routed mode

Choose between NAT mode and routed mode based on your visibility and reachability needs:

- **NAT mode (`OPENSASE_ROUTED=false`, default)**: the connector masquerades all LAN traffic behind its own tunnel address. No extra Control Plane configuration is needed. Flow logs show the connector's tunnel address as the source.
- **Routed mode (`OPENSASE_ROUTED=true` / `-gateway-routed`)**: the connector forwards packets with their real LAN source addresses. Use this for per-host flow visibility and when other sites or users need to reach hosts in the branch.

Routed mode requires authorizing the branch CIDRs on the connector's device record in the Control Plane:

```bash
opensasectl device-routes set -tenant <tenant> -device <device-id> -cidr 10.40.0.0/24
```

Repeat `-cidr` for multiple subnets. Check the authorized routes with:

```bash
opensasectl device-routes get -device <device-id>
```

For IPv6 ULA prefix requirements and Edge settings, see [IPv6 subnets](workload-gateway.md#ipv6-subnets-issue-92).

## Health and monitoring

- The connector serves `GET /healthz` on `127.0.0.1:8080` (configurable via `OPENSASE_HEALTH_LISTEN`). It responds with HTTP 200 `ok` while the tunnel is up.
- The container image includes a built-in `HEALTHCHECK` that probes `http://127.0.0.1:8080/healthz` every 30 seconds.
- Once enrolled, the connector appears in the admin portal under **Devices** like any other enrolled device.

## Fail closed

Gateway mode installs dedicated firewall rules so forwarded traffic from `OPENSASE_SUBNETS` can leave only through the OpenSASE tunnel. When the connector stops, the kill switch (`OPENSASE_KILL_SWITCH=true`) leaves the blocking filter rules in place so LAN devices never fall back to uninspected direct internet egress.

## Limits today

The following items are tracked for 1.x:

- One connector per site (no active/passive HA pair yet).
- All LAN traffic carries the connector's device identity.
- No site object or per-site view in the admin portal yet.
- Container image is published for Linux `amd64` only (use the standalone `linux/arm64` binary if you run on ARM64 hardware).

## Troubleshooting

- **`IPv4 forwarding is disabled` / `IPv6 forwarding is disabled`**: the entrypoint checks `/proc/sys/net/ipv4/ip_forward` (and `/proc/sys/net/ipv6/conf/all/forwarding` when any CIDR contains `:`) before starting. Enable it on the host with `sudo sysctl -w net.ipv4.ip_forward=1` (and persist it in `/etc/sysctl.d/`).
- **Missing `/dev/net/tun`**: pass `--device /dev/net/tun` and `--cap-add NET_ADMIN`. On minimal Linux VMs, ensure the `tun` kernel module is loaded (`sudo modprobe tun`).
- **Routed mode drops all LAN traffic**: the Edge drops packets from source subnets that are not authorized for the device. Run `opensasectl device-routes get -device <device-id>` and authorize the exact subnets with `opensasectl device-routes set -tenant <tenant> -device <device-id> -cidr ...`.
- **MTU issues**: gateway mode clamps TCP MSS to the tunnel path MTU automatically. If non-TCP traffic (such as large UDP datagrams) stalls, lower the MTU on LAN clients or verify that ICMP fragmentation-needed messages are not blocked on the LAN.
