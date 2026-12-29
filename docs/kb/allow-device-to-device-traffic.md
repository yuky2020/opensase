# How to allow device-to-device traffic

Allow enrolled devices in your tenant to connect to each other over the device mesh, and optionally enable direct peer-to-peer WireGuard links.

**Who:** Tenant admin (role: `admin` or `policy-editor`) or Operator (super-admin)
**Before you start:**

- Collect the user IDs (from **Users**) or device IDs (from **Devices**) you want to connect.
- Optional: configure an **Internal zone name** on the **DNS** page so devices can reach each other by `<device>.<user>.<zone>` instead of tunnel IP addresses.
- Note that without mesh rules, all device-to-device traffic is blocked.

## Steps

=== "Portal"

    1. Open **Policy** in the navigation menu and switch to the **JSON** tab.
    2. Add a `mesh` section with one or more `rules`:

        ```json
        "mesh": {
          "directLinks": false,
          "rules": [
            {
              "id": "it-ssh",
              "from": {"users": ["it-admin"]},
              "to": {"all": true},
              "protocol": "tcp",
              "ports": [{"from": 22, "to": 22}]
            }
          ]
        }
        ```

    3. Click **Save** at the top of the **Policy** page.

=== "CLI"

    1. Export the current policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Add the `mesh` object shown above to `policy.json`.
    3. Apply the policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

### Rule fields and direct links

- **`from` and `to` selectors:** Match `{"all": true}`, `{"users": ["<user-id>"]}`, `{"devices": ["<device-id>"]}`, or `{"sites": ["<site-name-or-id>"]}` (routed sites only). `{"all": true}` selects devices only and never selects sites.
- **`protocol` and `ports`:** `protocol` is `tcp`, `udp`, `icmp`, `icmpv6`, or empty for any (`icmp` matches both ICMPv4 and ICMPv6). Empty `ports` allows any port.
- **One-way rules:** A rule from A to B allows replies back to A, but does not let B open new connections to A.
- **Direct links (`"directLinks": true`):** Off by default. When enabled, devices with a mesh rule between them try a direct post-quantum WireGuard link (default UDP `51821`, TCP `51822` for mTLS handshake) and fall back to the Edge if the handshake does not finish within 5 seconds. Posture-restricted devices never use direct links, and site traffic always goes through the Edge.

!!! warning "Edge inspection does not apply to direct links"
    The Edge does not see direct-link traffic. TLS inspection, DLP, malware scanning, and Edge flow logs do not apply to it. Only the mesh rules enforced by the receiving device apply. Leave `directLinks` set to `false` where Edge inspection is required.

## Reach hosts in a site

To let remote users or other routed sites reach hosts behind a routed [Branch Connector](../components/branch-connector.md) site, add a mesh rule naming the site (by name or ID) in `to.sites` (or `from.sites` for flows started from a site). Only **routed** sites can be selected; NAT sites stay unreachable from outside, and `{"all": true}` never selects sites, so existing `all` to `all` rules never open a LAN.

Edit the `mesh` section the same way as device rules — in the portal under **Policy** → **JSON** (then click **Save**), or with `opensasectl policy get` / `opensasectl policy set`:

```json
"mesh": {
  "rules": [
    {
      "id": "to-vpc",
      "from": {"all": true},
      "to": {"sites": ["vpc"]},
      "protocol": "tcp",
      "ports": [{"from": 8081}]
    }
  ]
}
```

When a site uses [address mapping](connect-sites-with-the-same-subnet.md), reach hosts on their mapped addresses; the connector translates traffic before forwarding into the LAN. Site traffic always flows through the Edge (`Where: edge` in **Activity**) and never uses direct links.

## Check that it works

1. Connect both devices and open a connection from the source device to the target's tunnel IP (`100.64.x.y` or `fd7a:5a5e::...`) or internal DNS name `<device>.<user>.<zone>`.
2. Open **Activity** in the portal and confirm the flow is allowed by your mesh rule:
    - **Where** `edge` means the flow went through the Edge.
    - **Where** `device-mesh` means the flow used a direct link (reported by both devices).
3. On a desktop client, run `opensase -json status` and check `meshDirectPeers` to see active direct-link peers.

## If something goes wrong

- **Edge-relayed mesh traffic fails:** Both devices must be connected to the same Edge, and the rule must match the initiating direction (`from` -> `to`), protocol, and port.
- **Activity shows a block by a firewall rule or the default action:** The firewall policy of the source device must allow the flow too. If the default action is `block`, add a firewall rule that allows the target's tunnel address or site subnet. The Edge ignores rules with `apps` or `networks`.
- **Direct link falls back to the Edge:** Public direct links require NATs that preserve ports; Windows uses LAN candidates only. Both devices also wait up to 60 seconds to discover each other via `GET /v1/mesh/peers`.
- **Target device refuses traffic after posture failure:** Posture-restricted devices have all mesh grants removed until they become compliant again.

## Related

- [How to write firewall rules](write-firewall-rules.md)
- [How to check device posture](check-device-posture.md)
- [Device mesh admin guide](../admin/mesh.md)
- [Device mesh operations](../operations/mesh.md)
