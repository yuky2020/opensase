# How to connect a branch office

Connect a branch office, store, or lab LAN to an OpenSASE Edge using the Branch Connector container. LAN devices that cannot run a client (such as printers, IoT devices, and local servers) receive OpenSASE DNS filtering, firewall, web security, and ZTNA private app access.

**Who:** Tenant admin (role: `admin` to create the service user, provisioning key, and routed-mode CIDRs) and branch network operator
**Before you start:**

- Create a service user in **Users** and generate a single-use provisioning key. Save it on the branch host as `./provisioning.key` with mode `0600`.
- Prepare a dedicated Linux host or VM on the branch LAN with Docker and `/dev/net/tun`. Gateway mode routes the host's own traffic through the tunnel as well.
- Enable IP forwarding on the host (Docker with `--network host` cannot set kernel sysctls):

  ```sh
  sudo sysctl -w net.ipv4.ip_forward=1
  # Also enable if OPENSASE_SUBNETS includes IPv6 ULA prefixes:
  sudo sysctl -w net.ipv6.conf.all.forwarding=1
  ```

  Persist these settings in `/etc/sysctl.d/`.
- Note your Control Plane URL with its `#sha256=<root-ca-sha256>` pin.

## Steps

### 1. Start the Branch Connector container

Run the `ghcr.io/yuky2020/opensase-branch` container on the branch Linux host:

```sh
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

You can also start it with `deploy/branch/compose.yaml` (`docker compose -f deploy/branch/compose.yaml up -d`). The provisioning key is used only on first start; identity is stored in `/var/lib/opensase-branch`.

### 2. Choose NAT mode or routed mode

- **NAT mode (`OPENSASE_ROUTED=false`, default):** The container masquerades LAN traffic behind its own tunnel address. No Control Plane route setup is required.
- **Routed mode (`OPENSASE_ROUTED=true`):** The container preserves real LAN source IP addresses for flow visibility and reachability. Authorize the branch subnets on the enrolled device record (requires tenant `admin` role):

  ```sh
  opensasectl devices -tenant <tenant>
  opensasectl device-routes set -tenant <tenant> -device <device-id> -cidr 192.168.10.0/24
  ```

  To let remote users or other sites reach hosts inside a routed site, add a mesh rule naming the site in `to.sites` (for example `"to": {"sites": ["paris"]}`); see [How to allow device-to-device traffic](allow-device-to-device-traffic.md). NAT sites stay unreachable from outside.

### 3. Point the branch LAN to the gateway host

Configure your branch DHCP server (router option) or static routes so LAN clients use the Branch Connector host as their default gateway. Port 53 DNS traffic from the LAN is diverted to the Edge resolver automatically.

## Check that it works

1. Check the container health endpoint on the host: `curl http://127.0.0.1:8080/healthz` (expect `200 ok`).
2. Open **Devices** in the portal and confirm `branch-paris` is enrolled.
3. From a LAN host, open a website or resolve a private app name. Expect flows to appear in **Activity**.

## If something goes wrong

- **`IPv4 forwarding is disabled`:** Run `sudo sysctl -w net.ipv4.ip_forward=1` on the host and persist it under `/etc/sysctl.d/`.
- **Missing `/dev/net/tun`:** Confirm `--device /dev/net/tun` and `--cap-add NET_ADMIN` are passed, and load the module on minimal VMs with `sudo modprobe tun`.
- **Routed mode drops all LAN traffic:** Check authorized subnets with `opensasectl device-routes get -tenant <tenant> -device <device-id>` and set the exact CIDRs with `opensasectl device-routes set`.
- **LAN loses Internet when the container stops:** `OPENSASE_KILL_SWITCH` defaults to `true` (fail closed) to prevent uninspected direct egress. Restart the container to restore connectivity.

## Related

- [How to connect sites with the same subnet](connect-sites-with-the-same-subnet.md)
- [How to run a Branch Connector HA pair](run-a-branch-ha-pair.md)
- [How to use two Internet lines at a branch](use-two-internet-lines-at-a-branch.md)
- [How to connect a server subnet with the Workload Gateway](connect-a-workload-subnet.md)
- [Branch Connector](../components/branch-connector.md)
- [ADR-0040: Branch Connector packaging](../adr/0040-branch-connector-packaging.md)
