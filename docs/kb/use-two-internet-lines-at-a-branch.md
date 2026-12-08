# How to use two Internet lines at a branch

Connect a Branch Connector to two Internet lines (such as fibre and LTE, or two ISPs) with automatic active/standby failover and fail-back. When the primary line drops, the connector moves its tunnel and Control Plane traffic to the backup line in under 10 seconds while flows inside the tunnel keep running.

```mermaid
flowchart LR
    LAN["Branch LAN"] --> BC["Branch Connector<br/>-wan / OPENSASE_WAN"]
    BC -- "eth0 (primary · fibre)" --> Edge["OpenSASE Edge"]
    BC -. "wwan0 (backup · LTE)" .-> Edge
```

**When you need this:** A [VRRP HA pair](run-a-branch-ha-pair.md) protects a branch from the failure of one connector box, but not from an outage on its only Internet link. Use two uplinks on a connector when a branch has a backup ISP or cellular link and must stay online if the primary line goes down — without needing a second connector box.

**Who:** Branch network operator (and tenant admin if creating the provisioning key or site)
**Before you start:**

- Complete the branch host setup from [How to connect a branch office](connect-a-branch-office.md) (dedicated Linux host with Docker, `/dev/net/tun`, `net.ipv4.ip_forward=1`, and `./provisioning.key`).
- Connect both Internet lines to the connector host so both network interfaces (for example `eth0` for fibre and `wwan0` for LTE) are present in the host network namespace.
- Run the container with `--network host` and `--cap-add NET_ADMIN` so it can manage routing tables, policy rules, and interface-bound probes.
- Note the IPv4 next-hop gateway address of each uplink (for example `192.0.2.1` on `eth0` and `198.51.100.1` on `wwan0`). Point-to-point interfaces (such as PPP or some cellular modems) do not need a next hop.
- Set the reverse path filter of both uplinks to loose mode, so the health check of the standby line gets its replies:

    ```sh
    sudo sysctl -w net.ipv4.conf.all.rp_filter=2 net.ipv4.conf.eth0.rp_filter=2 net.ipv4.conf.wwan0.rp_filter=2
    ```

    Make it permanent in `/etc/sysctl.d/`. With strict mode (`1`, the default on some distributions) the connector logs `strict reverse path filter on uplinks` and never sees the standby line as up.

## Steps

### 1. Set `OPENSASE_WAN` on the Branch Connector

Pass `OPENSASE_WAN` with your uplinks in priority order (primary first, backup second), formatted as `iface=gw` or `iface` alone for a point-to-point link:

```sh
docker run -d --name opensase-branch --restart unless-stopped \
  --network host \
  --cap-add NET_ADMIN \
  --device /dev/net/tun \
  -e OPENSASE_CONTROL_URL="https://control.example.com:9443#sha256=<root-ca-sha256>" \
  -e OPENSASE_SUBNETS="192.168.10.0/24" \
  -e OPENSASE_WAN="eth0=192.0.2.1,wwan0=198.51.100.1" \
  -e OPENSASE_NAME="branch-paris" \
  -v "$PWD/provisioning.key:/run/secrets/provisioning_key:ro" \
  -v opensase-branch-state:/var/lib/opensase-branch \
  ghcr.io/yuky2020/opensase-branch:latest
```

If the backup line is a point-to-point interface without a next hop, omit `=<gw>` (for example `OPENSASE_WAN="eth0=192.0.2.1,wwan0"`). When running the standalone binary directly instead of the container, pass `-wan eth0=192.0.2.1,wwan0=198.51.100.1` alongside `-gateway`.

LAN traffic always enters the tunnel; `OPENSASE_WAN` only steers the connector's own outer WireGuard, Edge session, and Control Plane traffic.

### 2. (Optional) Combine with a VRRP HA pair

You can combine two Internet lines with a [VRRP HA pair](run-a-branch-ha-pair.md) to protect against both line outages and hardware failures. Give each host its own two uplinks and set `OPENSASE_WAN` in each service with that host's interface names and next hops.

When the primary line on the active box fails, `OPENSASE_WAN` moves the tunnel to that box's backup line in under 10 seconds without dropping flows. VRRP only fails over to the standby box if the active host goes down or loses both lines.

## How failover and fail-back work

The connector installs a separate routing table and firewall mark per uplink so probes for the standby line leave over the standby interface while active traffic stays on the primary line.

- **Health checks:** Every **2 seconds**, the connector opens a TCP connection (1-second timeout) to the active Edge's session port over each configured uplink.
- **Failover:** After **3 consecutive failed checks** (~6 seconds), the uplink is marked down. The connector replaces its IPv4 bypass host routes and mesh table default route to point at the next healthy uplink and sends a WireGuard keepalive at once. Because WireGuard roams on authenticated packets, the Edge learns the new outer address without a new session and open TCP/UDP flows inside the tunnel continue. Expected cut: **under 10 seconds**.
- **Fail-back:** While on the backup line, the connector keeps probing the primary every 2 seconds. After **5 consecutive successful checks** (~10 seconds), the primary is marked up again and traffic returns to it. Hysteresis prevents flapping on an unstable line.
- **Both lines down:** If neither uplink is healthy, the connector keeps its current uplink until one recovers.

## Check that it works

1. Query the `/uplinks` endpoint on the health server (default port `8080`, configured via `OPENSASE_HEALTH_LISTEN`):

    ```sh
    curl http://127.0.0.1:8080/uplinks
    ```

    Expect HTTP `200` with JSON showing both uplinks up and the primary active:

    ```json
    {"active":"eth0","uplinks":[{"dev":"eth0","up":true},{"dev":"wwan0","up":true}]}
    ```

2. Simulate a primary line failure by unplugging the primary cable or bringing the interface down (`sudo ip link set eth0 down`).
3. Within 10 seconds, check container logs (`docker logs opensase-branch`) for `uplink switched`, and re-run `curl http://127.0.0.1:8080/uplinks`:

    ```json
    {"active":"wwan0","uplinks":[{"dev":"eth0","up":false},{"dev":"wwan0","up":true}]}
    ```

4. Confirm ongoing connections from a LAN host continue through the tunnel.
5. Reconnect the primary (`sudo ip link set eth0 up`). After 5 successful checks (~10 seconds), confirm `/uplinks` reports `"active":"eth0"` and `"up":true` for both lines.

## Limits

- **IPv4 only:** In this version, uplink next hops, bypass route switching, and health probes are IPv4 only.
- **No load balancing:** Active/standby only; the highest-priority healthy uplink carries all tunnel traffic.
- **No per-application choice:** You cannot pin specific applications or subnets to a particular uplink.
- **At most 2 uplinks:** Up to two interfaces can be configured in `OPENSASE_WAN` / `-wan`.

## If something goes wrong

- **`GET /uplinks` returns `404`:** `OPENSASE_WAN` (or `-wan`) is not set. The endpoint is only enabled when multi-WAN is configured.
- **`-wan requires -gateway` or `next hop must be an IPv4 address`:** Multi-WAN is only supported in Linux gateway mode and only accepts IPv4 next hops (or no next hop for point-to-point links).
- **Backup uplink stays `"up":false`:** Verify the backup interface is up, has an IPv4 address, can reach the Edge session port directly (not blocked by a local firewall or NAT gateway), and uses the right next hop. If the log shows `strict reverse path filter on uplinks`, set `rp_filter` to `2` as in **Before you start**.
- **Container cannot update routes or bind probes:** Confirm `--network host` and `--cap-add NET_ADMIN` are set on the container.

## Related

- [How to connect a branch office](connect-a-branch-office.md)
- [How to run a Branch Connector HA pair](run-a-branch-ha-pair.md)
- [Branch Connector](../components/branch-connector.md)
- [ADR-0052: Two uplinks on the Branch Connector](../adr/0052-branch-multi-wan.md)
