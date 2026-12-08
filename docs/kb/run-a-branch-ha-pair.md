# How to run a Branch Connector HA pair

Run two Branch Connectors on separate Linux hosts as an active/standby pair sharing one VRRP virtual gateway address. When the active connector or its tunnel fails, the standby takes over the virtual IP and routes automatically.

**Who:** Tenant admin (role: `admin` to create and edit sites) and branch network operator
**Before you start:**

- Prepare two dedicated Linux hosts on the branch LAN with Docker and `/dev/net/tun`. Never run both containers on the same host with `--network host`.
- Enable IP forwarding on both hosts (`sudo sysctl -w net.ipv4.ip_forward=1`, plus `net.ipv6.conf.all.forwarding=1` for IPv6 ULA subnets) and persist it in `/etc/sysctl.d/`.
- Create a service user in **Users** and generate a [provisioning key](create-a-provisioning-key.md) with **Max uses** set to at least `2`. Save it on each host as `./provisioning.key` (`chmod 0600`).
- Pick one unused virtual IP (VIP) in the branch subnet (for example `192.168.10.1/24`) to use as the LAN default gateway.

## Steps

### 1. Create the site

=== "Portal"

    1. Open **Sites** in the navigation menu and click **Add site**.
    2. Enter a **Name** (for example `milan`).
    3. Select **Mode**: **Routed** (preserves real LAN source IPs for per-host rules and logs) or **NAT**.
    4. Enter the branch CIDRs in **Subnets** (for example `192.168.10.0/24`).
    5. Click **Save**.

=== "CLI"

    ```sh
    opensasectl site add -tenant <tenant> -name milan -subnets 192.168.10.0/24 -mode routed
    ```

For routed sites, the Control Plane assigns the site's subnets to the active connector automatically; you do not need `opensasectl device-routes set`.

### 2. Start the primary and backup connectors

Copy `deploy/branch/compose.ha.yaml` to both hosts, set `OPENSASE_CONTROL_URL` (with `#sha256=<root-ca-sha256>`), `OPENSASE_SITE=milan`, `OPENSASE_SUBNETS`, `OPENSASE_ROUTED`, and the VRRP variables:

| Variable | Default | Purpose |
|---|---|---|
| `OPENSASE_VRRP_VIP` | *(unset)* | Shared gateway VIP in CIDR form (e.g. `192.168.10.1/24`). Enables `keepalived` and `-site-claim`. |
| `OPENSASE_VRRP_INTERFACE` | *(unset)* | LAN interface carrying the VIP (e.g. `eth0`). Required with `OPENSASE_VRRP_VIP`. |
| `OPENSASE_VRRP_ROUTER_ID` | `51` | Virtual router ID (`1`–`255`). Must match on both hosts. |
| `OPENSASE_VRRP_PRIORITY` | `100` | Priority (`1`–`254`). Set higher on primary (e.g. `150`) and lower on backup (`100`). |
| `OPENSASE_VRRP_PEER` | *(unset)* | Optional peer LAN IP for unicast VRRP when multicast (`224.0.0.18`) is blocked. |
| `OPENSASE_VRRP_PASSWORD_FILE` | *(unset)* | Optional `0600` file holding a shared VRRP password. |

Start one service on each host:

```sh
# On Host A (primary):
docker compose -f deploy/branch/compose.ha.yaml up -d branch-primary

# On Host B (backup):
docker compose -f deploy/branch/compose.ha.yaml up -d branch-backup
```

Each connector joins the site on first start because `OPENSASE_SITE` is set. To attach already enrolled devices instead, edit the site in **Sites** or run `opensasectl site set -tenant <tenant> -id <site-id> -connectors <dev-1>,<dev-2>`.

### 3. Point the LAN to the virtual IP

Configure your branch DHCP server (router option) or static routes so LAN hosts use the VRRP VIP (for example `192.168.10.1`) as their default gateway.

### 4. (Optional) Add per-host firewall rules

In routed mode, you can match individual LAN hosts or subnets with `srcCidrs` (enforced at the Edge only):

=== "Portal"

    1. Open **Policy** -> **Tenant rules** and click **Add**.
    2. Fill **Source subnets** with comma-separated CIDRs (for example `192.168.10.50/32`), or click a site subnet suggestion chip.
    3. Set the action and remaining match fields, click **Save** in the dialog, then click **Save** on the **Policy** page.

=== "CLI"

    Add `"srcCidrs": ["192.168.10.50/32"]` inside a rule's `match` object and upload with `opensasectl policy set -tenant <tenant> -f policy.json`.

## How failover works

`keepalived` checks `http://127.0.0.1:8080/healthz` every 2 seconds. If two checks fail, it enters `FAULT` and yields the VIP. When the standby becomes VRRP `MASTER`, its `notify_master` hook runs `opensase-client site-active -state /var/lib/opensase-branch` (`POST /v1/site/active` over device mTLS) to move the site's routes. VIP takeover takes about 3 seconds (NAT sites work immediately; routed sites add up to the 10-second Edge peer refresh). Open TCP and UDP flows reset and reconnect through the new active connector.

## Check that it works

1. In the portal, open **Sites**. Confirm both connectors appear as **Online**, one as **Active** and one as **Standby**.
2. Or check from the CLI:

    ```sh
    opensasectl site get -tenant <tenant> -id <site-id>
    ```

3. On the active host, run `ip addr show dev eth0` and confirm the VRRP VIP is assigned.
4. Stop `branch-primary` (`docker compose -f deploy/branch/compose.ha.yaml stop branch-primary`). Confirm the VIP moves to Host B, **Sites** marks `branch-backup` as **Active**, and new LAN traffic passes.

## If something goes wrong

- **HTTP 409 when creating a routed site:** The subnets overlap with another routed site or a device's authorized routes. Remove overlapping routes or use non-overlapping CIDRs.
- **Both hosts claim the VIP (split brain):** VRRP multicast (`224.0.0.18`) is blocked on the switch or VPC. Set `OPENSASE_VRRP_PEER` on each host to the other host's LAN IP. Split brain fails closed: the Control Plane allows one active connector per site (last claim wins with a 5-second anti-flap window) and the Edge drops traffic from the non-active connector.
- **`OPENSASE_SITE is required when OPENSASE_VRRP_VIP is set`:** Set `OPENSASE_SITE` to the site name or ID in both services.
- **Backup takes the VIP but routed LAN traffic drops:** Check container logs for `site claim FAILED` and verify the backup host can reach the Control Plane to call `POST /v1/site/active`.

## Related

- [How to connect a branch office](connect-a-branch-office.md)
- [How to use two Internet lines at a branch](use-two-internet-lines-at-a-branch.md)
- [How to write firewall rules](write-firewall-rules.md)
- [Branch Connector](../components/branch-connector.md)
- [ADR-0041: Branch sites, connector HA and per-host policy](../adr/0041-branch-sites-ha-per-host-policy.md)
