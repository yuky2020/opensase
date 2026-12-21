# How to reach printers and file shares while connected

Allow connected devices to reach printers, NAS devices, file shares, and home routers on their own local network directly outside the tunnel, or lock down local access with a full tunnel.

**Who:** Tenant admin (role: `admin` or `policy-editor`) or Operator (super-admin)
**Before you start:**

- Devices must run a client release that supports ADR-0054; older clients ignore `excludedNetworks` and keep blocking local networks while connected.
- Know any extra subnets you want to exclude (or whether your policy requires a full tunnel with no local access).
- Note that by default, OpenSASE already excludes `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and `fe80::/10` while keeping company sites and Workload Gateway subnets inside the tunnel.

!!! warning "Excluded networks bypass inspection and logging"
    Traffic to excluded networks leaves the device directly and never reaches the Edge. It is not inspected, logged, or filtered by OpenSASE. Avoid adding public IP ranges unless you explicitly accept that traffic to them leaves without protection.

## Steps

### 1. Review or customize excluded local networks

=== "Portal"

    1. Open **Policy** in the navigation menu and stay on the **Form** tab.
    2. Find the **Local networks** card (below **General**).
    3. Make sure **Enforce full tunnel** is turned **off**.
        - When no custom list is saved, the card shows **Default list** with `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and `fe80::/10`.
    4. To restrict or expand the list, enter a canonical CIDR (for example `192.168.1.0/24` or `169.254.0.0/16`) in **CIDR network** and click **Add**.
        - Click the delete icon on a chip to remove an entry.
        - Click **Restore defaults** to clear the custom list and return to the four default ranges.
    5. Click **Save** at the top of the **Policy** page.

=== "CLI"

    1. Download the current tenant policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Edit `policy.json`:
        - Leave `excludedNetworks` absent or `[]` (and `enforceFullTunnel` false/absent) to use the default list (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fe80::/10`).
        - Or set a custom list of up to 64 canonical CIDRs (IPv4 `/8` or longer, IPv6 `/7` or longer, no IPv4-mapped IPv6, not inside `100.64.0.0/10` or `fd7a:5a5e::/32`):

        ```json
        "excludedNetworks": [
          "192.168.0.0/16",
          "fe80::/10"
        ],
        "enforceFullTunnel": false
        ```

    3. Upload the updated policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

### 2. Optional: enforce a full tunnel

If your organisation forbids any local network access while connected (the pre-ADR-0054 behaviour):

=== "Portal"

    1. Open **Policy** and find the **Local networks** card.
    2. Turn on **Enforce full tunnel**.
    3. Click **Save**.

=== "CLI"

    Set `"enforceFullTunnel": true` in `policy.json` and apply it with `opensasectl policy set -tenant <tenant> -f policy.json`.

### How company sites and DNS behave

- **Company sites stay in the tunnel:** Subnets behind routed Branch Connectors (or their mapped subnets) and Workload Gateways are subtracted automatically from the excluded list, so excluding `10.0.0.0/8` does not cut users off a company subnet like `10.30.0.0/24`. If a user's own LAN uses the exact same subnet as a company site, the device's on-link route wins.
- **Local names:** On Windows and Linux, names under the local suffixes (by default `lan`, `home`, `home.arpa`, and `localdomain`) resolve through the local router when its DNS address is inside `excludedNetworks`. Every other name still resolves through the tunnel. The local router sees those queries, and OpenSASE does not filter or log them. `.local` names work only when an admin turns on mDNS (`localMdns`). Android does not support local names: use IP addresses there.
- **Live policy updates:** Desktop daemons apply changes in place within milliseconds; Android briefly reconnects the tunnel to install the updated routes.

## Resolve local names

By default, Windows and Linux clients resolve `lan`, `home`, `home.arpa`, and `localdomain` names through the local network's resolver (Linux requires `systemd-resolved`). To add custom suffixes such as `fritz.box`, turn local names off, or allow `.local` (mDNS) names:

=== "Portal"

    1. Open **Policy** in the navigation menu and find the **Local networks** card.
    2. Make sure **Enforce full tunnel** is turned **off**.
    3. Under **Local names**, keep the defaults or enter a suffix (such as `fritz.box`) and click **Add**.
        - Click **Restore defaults** to return to the default suffixes, or **Turn off** to resolve every name in the tunnel.
    4. Optionally turn on **Resolve .local names (mDNS)** to allow `.local` names on Windows and Linux.
    5. Click **Save** at the top of the **Policy** page.

=== "CLI"

    Set `"localDomains": ["lan", "fritz.box"]` and `"localMdns": true` in `policy.json` (or `"localDomains": ["-"]` to turn local names off) and apply it with `opensasectl policy set -tenant <tenant> -f policy.json`.

## Check that it works

1. Connect a Windows, Linux, or Android device on a local network with a printer, NAS, or router (for example `192.168.1.1`).
2. Reach the local device by IP (for example open the printer or router web page, mount an SMB share, or ping its LAN address) while the OpenSASE tunnel is connected.
3. Confirm that Internet traffic and company sites still route through OpenSASE (`opensase status` shows **Connected**, and Internet flows appear in **Activity**).

## If something goes wrong

- **Local devices are still unreachable:** Check that **Enforce full tunnel** is off on the **Policy** page, that the device's LAN subnet is covered by `excludedNetworks` (or the default list), and that the client is updated to a release supporting ADR-0054.
- **Cannot reach a printer by hostname:** Check that the hostname's suffix is in **Local names** (`localDomains`), that the local router's DNS address is inside `excludedNetworks`, and that **Enforce full tunnel** is off. On Linux, check that `systemd-resolved` is in use (otherwise local names stay in the tunnel). For `.local` names, turn on **Resolve .local names (mDNS)** (`localMdns`). On Android, local names do not resolve: connect using the IP address (for example `192.168.1.20`).
- **Policy save fails with a CIDR error:** Entries must be canonical CIDRs (for example `10.1.0.0/16`, not `10.1.2.3/16`), at least `/8` for IPv4 or `/7` for IPv6, not IPv4-mapped IPv6, and not inside `100.64.0.0/10` or `fd7a:5a5e::/32`.
- **A company site becomes unreachable from one user's home network:** The user's home LAN likely uses the exact same subnet as the routed site. Use [site address mapping](connect-sites-with-the-same-subnet.md) to avoid overlapping common home subnets such as `192.168.1.0/24`.

## Related

- [Policy editor — Local networks](../admin/policy.md#local-networks)
- [Windows client — Local network](../user/windows.md#local-network)
- [Linux client — Local network](../user/linux.md#local-network)
- [Android client — Local network](../user/android.md#local-network)
- [ADR-0054: Local networks outside the tunnel](../adr/0054-local-networks-outside-the-tunnel.md)
- [ADR-0058: Local names while connected](../adr/0058-local-names-while-connected.md)
