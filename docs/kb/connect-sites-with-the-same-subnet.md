# How to connect sites with the same subnet

Connect two or more routed branch offices that use the same LAN subnet (such as `192.168.1.0/24`) without renumbering their LANs. Each site's Branch Connector translates addresses 1:1 with `NETMAP`, so remote devices and other sites reach every branch on its own unique mapped subnet while LAN hosts keep their existing addresses.

```mermaid
flowchart LR
    Dev["Remote device"] --> Edge["OpenSASE Edge"]
    Edge -- "10.201.1.0/24" --> BCRome["Rome connector<br/>NETMAP"]
    BCRome -- "192.168.1.0/24" --> Rome["Site Rome LAN<br/>192.168.1.0/24"]
    Edge -- "10.202.1.0/24" --> BCMilan["Milan connector<br/>NETMAP"]
    BCMilan -- "192.168.1.0/24" --> Milan["Site Milan LAN<br/>192.168.1.0/24"]
```

**When you need this:** Routed sites advertise their subnets across OpenSASE, and routes must be unique across all tenants. Use site address mapping when several offices share a LAN range (common with default ISP routers) and you need routed-mode reachability or per-host rules without renumbering every office. If remote devices do not need to reach LAN hosts and you do not need per-host rules, NAT mode (`OPENSASE_ROUTED=false`) is simpler and needs no mapping.

**Who:** Tenant admin (role: `admin` to edit sites and internal DNS) and branch network operator
**Before you start:**

- Complete the branch host setup from [How to connect a branch office](connect-a-branch-office.md) (Docker, `/dev/net/tun`, IP forwarding enabled, and a provisioning key).
- Create the routed sites in **Sites** (or with `opensasectl site add`), listing each site's real LAN subnet in **Subnets**.

## Steps

### 1. Choose a free mapped subnet

Pick one unused private prefix for each overlapping LAN subnet. Each mapped subnet must:

- Have the **same address family and prefix length** as the LAN subnet (for example, a `/24` maps to a `/24`; an IPv6 `/64` maps to an IPv6 `/64`).
- Not overlap any other routed site's mapped subnets, unmapped routed subnets, device routes, or the site's own LAN subnets.

For example, if both site **Rome** and site **Milan** use `192.168.1.0/24`, assign `10.201.1.0/24` to Rome and `10.202.1.0/24` to Milan.

### 2. Set the mapping on the site

=== "Portal"

    1. Open **Sites** in the navigation menu and click **Edit** on the site (for example **Rome**).
    2. Ensure **Mode** is **Routed** and the real LAN subnet (`192.168.1.0/24`) is in **Subnets**.
    3. In **Mapped to (optional)** next to `192.168.1.0/24`, enter `10.201.1.0/24`.
    4. Click **Save**. The site card shows `192.168.1.0/24 → 10.201.1.0/24`.

=== "CLI"

    ```sh
    opensasectl site set <site> -map 192.168.1.0/24=10.201.1.0/24
    ```

Repeat for the second site (for example, map Milan's `192.168.1.0/24` to `10.202.1.0/24`). Subnets without a mapping continue to be routed as is.

### 3. Start the Branch Connector with `OPENSASE_MAP`

Run the Branch Connector container with `OPENSASE_ROUTED="true"` and `OPENSASE_MAP` set to the **exact same mapping** configured on the site:

```sh
docker run -d --name opensase-branch --restart unless-stopped \
  --network host \
  --cap-add NET_ADMIN \
  --device /dev/net/tun \
  -e OPENSASE_CONTROL_URL="https://control.example.com:9443#sha256=<root-ca-sha256>" \
  -e OPENSASE_SITE="rome" \
  -e OPENSASE_SUBNETS="192.168.1.0/24" \
  -e OPENSASE_ROUTED="true" \
  -e OPENSASE_MAP="192.168.1.0/24=10.201.1.0/24" \
  -e OPENSASE_NAME="branch-rome" \
  -v "$PWD/provisioning.key:/run/secrets/provisioning_key:ro" \
  -v opensase-branch-state:/var/lib/opensase-branch \
  ghcr.io/yuky2020/opensase-branch:latest
```

If you run the standalone binary directly instead of the container, pass `-gateway-routed -gateway-map 192.168.1.0/24=10.201.1.0/24`. For multiple mapped subnets, separate pairs with commas (`192.168.1.0/24=10.201.1.0/24,fd00:1::/64=fd00:201::/64`).

In a [VRRP HA pair](run-a-branch-ha-pair.md), set the same `OPENSASE_MAP` on both connectors. When the standby takes over, `opensase-client site-active` sends its mappings to the Control Plane; if they differ from the site's mappings, the Control Plane refuses the claim (`409`) so a misconfigured connector never holds the site's routes.

### 4. Reach hosts on the mapped addresses and update internal DNS

`NETMAP` keeps the host part of every address unchanged:

- Host `192.168.1.20` in site **Rome** (`10.201.1.0/24`) is reached at **`10.201.1.20`**.
- Host `192.168.1.20` in site **Milan** (`10.202.1.0/24`) is reached at **`10.202.1.20`**.

Point internal DNS records for site hosts to their **mapped** addresses (for example `nas.rome.corp.internal -> 10.201.1.20` and `nas.milan.corp.internal -> 10.202.1.20`); see [How to set up internal DNS](set-up-internal-dns.md). Per-host firewall rules (`srcCidrs`) and flow records also use the mapped addresses.

Inbound access to hosts in a routed site from remote devices or other sites is denied by default: add a mesh rule with `to: {"sites": ["rome"]}` (and the allowed ports) to permit it — see [How to allow device-to-device traffic](allow-device-to-device-traffic.md).

## Limits

- **Protocols carrying IP addresses in the payload:** `NETMAP` translates IP headers only. Protocols that embed IP addresses inside application payloads — such as **FTP active mode** and **SIP without an ALG** — carry the real LAN address and may not work across mapped sites. Prefer FTP passive mode or protocols that do not embed client/server IPs.
- **Same prefix length required:** Every mapping is 1:1; a `/24` cannot map to a `/25` or `/16`.

## Check that it works

1. Open **Sites** in the portal and confirm each site lists its mapping (for example `192.168.1.0/24 → 10.201.1.0/24`) and its active connector is **Online**.
2. From a connected remote device, reach a host in Rome using its mapped address (for example `10.201.1.20` for `192.168.1.20`) and a host in Milan using `10.202.1.20`.
3. Open **Activity** and confirm flows from LAN hosts show their mapped source addresses (`10.201.1.x`).

## If something goes wrong

- **`OPENSASE_MAP requires OPENSASE_ROUTED=true` (or `-gateway-map requires -gateway-routed`):** Address mapping applies only to routed mode. Set `OPENSASE_ROUTED=true`.
- **HTTP 409 when saving the site:** The mapped subnet overlaps another routed site's mapped subnet or an authorized device route. Pick an unused prefix.
- **HTTP 409 during VRRP failover (`site-active`):** The connector's `OPENSASE_MAP` / `-gateway-map` does not match the site's mappings in the Control Plane. Update both connectors to match the site and restart them.
- **Cannot reach a host by its real LAN IP from outside:** Remote devices and other sites must always use the mapped address (`10.201.1.20`), not the LAN address (`192.168.1.20`).

## Related

- [How to connect a branch office](connect-a-branch-office.md)
- [How to run a Branch Connector HA pair](run-a-branch-ha-pair.md)
- [How to set up internal DNS](set-up-internal-dns.md)
- [Branch Connector](../components/branch-connector.md)
- [ADR-0051: Address mapping for overlapping site subnets](../adr/0051-site-address-mapping.md)
