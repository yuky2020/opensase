# How to send traffic out through a site

Send allowed TCP and UDP traffic to public destinations out through a branch site instead of
leaving from the Edge. The destination sees the public address of the site's internet line.

Unlike an App Connector, a site target supports every match condition: domains, destination CIDRs,
countries, ASNs, source CIDRs, protocols, and ports.

Forwarding never allows a flow that the firewall or web policy blocks.

**Who:** Tenant admin (role: `admin` to edit sites; `admin` or `policy-editor` to edit policy)
**Before you start:**

- Have a site with at least one online Branch Connector (`opensase-client` in gateway mode on
  Linux) running version 1.1.0 or later. See [How to connect a branch
  office](connect-a-branch-office.md) and [How to run a Branch Connector HA
  pair](run-a-branch-ha-pair.md).
- Confirm the connector host has outbound internet access. No inbound firewall rule is needed.
- Confirm your firewall and web policies allow the traffic.
- If you changed the Edge `-mtu` flag from the default 1280, keep it at 1380 or less. Packets
  between the Edge and the connector are 36 bytes larger.

## Steps

### 1. Turn on internet exit on the site

=== "Portal"

    1. Open **Sites** in the navigation menu and open the target site for editing.
    2. Turn on **Internet exit for forwarding rules**.
    3. Save the site.

=== "CLI"

    1. Enable internet exit on an existing site:

        ```sh
        opensasectl site set -tenant <tenant> -id <site-id> -egress
        ```

    2. You can also pass `-egress` when creating a site with `opensasectl site add`. To turn the
       setting off later, run:

        ```sh
        opensasectl site set -tenant <tenant> -id <site-id> -egress=false
        ```

    Turning the setting off also stops running traffic because the connector checks the signed
    policy itself.

### 2. Add a forwarding rule

=== "Portal"

    1. Open **Policy** in the navigation menu and select the **Forwarding** tab.
    2. Add a rule with a unique **ID** (for example `partner-via-milan`), a **Priority** (for
       example `20`; lower numbers run first), and an optional **Description**.
    3. Set any combination of match conditions: **Domains**, **CIDRs**, **Countries**, **ASNs**,
       **Source CIDRs**, **Protocols**, and **Ports**.
    4. Choose the exit **Site** and select the target site.
    5. Choose a **Fallback** for when no compatible connector is online: **block** (default) or
       **edge**.
    6. Save the rule, then save the policy.

=== "CLI"

    1. Export the current policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Add a rule to the `forwarding` array in `policy.json` (optional `users`, `groups`, and
       `posture` fields scope the rule to matching users or devices):

        ```json
        "forwarding": [
          {
            "id": "partner-via-milan",
            "priority": 20,
            "description": "Send traffic to partner network out through the Milan site",
            "match": {
              "cidrs": ["198.51.100.0/24"],
              "protocols": ["tcp"],
              "ports": [{"from": 443, "to": 443}]
            },
            "via": {
              "kind": "site",
              "site": "<site ID>"
            },
            "fallback": "block"
          }
        ]
        ```

    3. Apply the updated policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

### 3. Add an exception with `edge` (optional)

Forwarding rules run by lowest `priority` first, and the first match wins. To send a narrower
destination out through the Edge instead of the site, add a rule with a lower priority number and
`via.kind` set to `edge`.

=== "Portal"

    1. On the **Forwarding** tab of the **Policy** page, add a rule with a lower **Priority** (for
       example `10`).
    2. Set the narrower match condition (for example a single domain or CIDR).
    3. Choose **Edge** as the exit.
    4. Save the rule, then save the policy.

=== "CLI"

    Add the exception rule to the `forwarding` array in `policy.json` and apply it with
    `opensasectl policy set -tenant <tenant> -f policy.json`:

    ```json
    {
      "id": "partner-status-edge",
      "priority": 10,
      "description": "Send one host out through the Edge",
      "match": {
        "cidrs": ["198.51.100.10/32"]
      },
      "via": {
        "kind": "edge"
      }
    }
    ```

## Check that it works

1. On the **Forwarding** tab of **Policy**, click **Test a destination**, pick a device, and test a
   matching destination on TCP or UDP. Confirm [Policy test](test-a-policy.md) shows the forwarding
   rule and the target site.
2. Confirm the site's active Branch Connector is online and running version 1.1.0 or later.
3. From a connected device, open a matching TCP or UDP connection to a public destination.
4. Open **Activity** in the portal and check the **Exit** column. Expect `site:<site ID>` for the
   forwarded flow and `edge` for an exception rule.
5. In exported flow records, confirm `egress` is `site:<site ID>` and `forwardRule` holds the
   matching rule ID.

## Troubleshooting

| Problem | Cause | Fix |
|---|---|---|
| Policy is refused on save | The site ID does not exist, or internet exit is off on the site. | Check the site ID and turn on **Internet exit for forwarding rules** (or run `opensasectl site set -tenant <tenant> -id <site-id> -egress`). |
| Flow is blocked with rule `forward-unavailable:<rule id>` | No connector is online at the site, the active connector is older than 1.1.0, or the flow is ping (ICMP) with `fallback` set to `block`. | Bring a Branch Connector (1.1.0 or later) online, or set `fallback` to `edge` if leaving from the Edge is acceptable. |
| Traffic to a private address does not use the site | Forwarding is only for public destinations. The rule is ignored for private addresses, and the connector refuses public addresses that belong to the site or to itself. | Use mesh rules to hosts in the site or a private app for internal destinations. |
| Open connections drop during failover or setting change | After a failover, new connections use the new active connector and open connections are cut. Turning `egress` off also stops running traffic. | Reconnect the client application, or re-enable `egress` on the site if it was turned off. |
| IPv6 connection fails through the site | The site has no IPv6 internet line, so it refuses IPv6 connections. | Applications retry with IPv4 automatically. |
| Flow is blocked even though a forwarding rule matches | Forwarding never overrides the firewall or web policy. | Check the firewall and web rules that allow or block the destination. |

## Limits

- Only TCP and UDP are carried. Ping applies the rule's fallback.
- Traffic leaves from the site's active connector ([ADR-0041](../adr/0041-branch-sites-ha-per-host-policy.md)).
  After a failover, new connections use the new active connector and open connections are cut.
- The connector connects only to public addresses: never to the site's subnets, private ranges, or
  its own addresses. It checks the signed policy itself, so turning the setting off also stops
  running traffic.
- DNS is still answered by the Edge resolver. A site without IPv6 refuses IPv6 connections and
  applications retry with IPv4.
- Web inspection works: the Edge inspects the traffic, then opens its connection through the site.
- Intrusion prevention (Suricata, [ADR-0046](../adr/0046-edge-ips.md)) does not see traffic that
  leaves through a site or a connector.
- Packets between the Edge and the connector are 36 bytes larger. With the default tunnel MTU
  (1280) nothing changes; keep the Edge's `-mtu` at 1380 or less.
- The connector needs no inbound firewall rule, only outbound internet access.

## Related

- [ADR-0060: Forwarding control](../adr/0060-forwarding-control.md)
- [How to send traffic out through a Connector](send-traffic-out-through-a-connector.md)
- [How to connect a branch office](connect-a-branch-office.md)
- [Tenant policy reference](../reference/policy.md)
