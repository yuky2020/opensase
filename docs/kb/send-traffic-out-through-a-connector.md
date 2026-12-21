# How to send traffic out through a Connector

Send allowed traffic to public destinations out through an App Connector instead of leaving from
the Edge. The destination sees the public address of the Connector's network, and the Connector's
own DNS resolver resolves the name.

Use a forwarding rule when:

- A partner or SaaS allows only your company's public addresses.
- A public name has different addresses when resolved from your network.

Forwarding never allows a flow that the firewall or web policy blocks. For internal destinations,
publish a private app instead. To choose traffic by IP address, country, ASN, or source subnet,
see [How to send traffic out through a site](send-traffic-out-through-a-site.md).

**Who:** Tenant admin (role: `admin` or `policy-editor`)
**Before you start:**

- Have at least one active (not revoked) App Connector running in the target Connector group (for
  example `datacenter`). See [How to publish a private app through a
  Connector](publish-a-private-app.md) to deploy a Connector.
- Confirm the Connector host can resolve the destination name with its own DNS resolver and reach
  it over the network.
- Confirm your firewall and web policies allow the traffic.
- Confirm the name also resolves on public DNS: the Edge resolves it first, to apply the rules on
  addresses and countries. A name that exists only in your internal DNS is a private app.
- Update the Connectors of the group: one that does not support forwarding counts as not connected.

## Steps

### 1. Add a forwarding rule

=== "Portal"

    1. Open **Policy** in the navigation menu and select the **Forwarding** tab.
    2. Add a rule with a unique **ID** (for example `partner-via-dc`), a **Priority** (for example
       `20`; lower numbers run first), and an optional **Description**.
    3. Set **Domains** to `*.partner.example` (matches `partner.example` and every name below it),
       **Protocols** to `tcp`, and **Ports** to `443`.
    4. Choose the exit **Connector** and select the Connector group `datacenter`.
    5. Choose a **Fallback** for when no Connector in the group is connected: **block** (default)
       or **edge**.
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
            "id": "partner-via-dc",
            "priority": 20,
            "description": "Send partner HTTPS traffic out through the datacenter group",
            "match": {
              "domains": ["*.partner.example"],
              "protocols": ["tcp"],
              "ports": [{"from": 443, "to": 443}]
            },
            "via": {
              "kind": "connector",
              "connectorGroup": "datacenter"
            },
            "fallback": "block"
          }
        ]
        ```

    3. Apply the updated policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

### 2. Add an exception with `edge` (optional)

Forwarding rules run by lowest `priority` first, and the first match wins. To send a narrower name
out through the Edge instead of the Connector, add a rule with a lower priority number and
`via.kind` set to `edge`.

=== "Portal"

    1. On the **Forwarding** tab of the **Policy** page, add a rule with a lower **Priority** (for
       example `10`).
    2. Set **Domains** to `status.partner.example`.
    3. Choose **Edge** as the exit.
    4. Save the rule, then save the policy.

=== "CLI"

    Add the exception rule to the `forwarding` array in `policy.json` and apply it with
    `opensasectl policy set -tenant <tenant> -f policy.json`:

    ```json
    {
      "id": "partner-status-edge",
      "priority": 10,
      "description": "Send partner status page out through the Edge",
      "match": {
        "domains": ["status.partner.example"]
      },
      "via": {
        "kind": "edge"
      }
    }
    ```

## Check that it works

1. On the **Forwarding** tab of **Policy**, click **Test a destination**, pick a device, and test
   `api.partner.example` on TCP 443. Confirm [Policy test](test-a-policy.md) shows the
   `partner-via-dc` rule and the `datacenter` Connector group.
2. Confirm at least one Connector in the `datacenter` group is online.
3. From a connected device, open `https://api.partner.example` (or another name under
   `*.partner.example` on TCP 443).
4. Open **Activity** in the portal and check the **Exit** column. Expect `connector:<id>` for the
   forwarded flow and `edge` for an exception rule.
5. In exported flow records, confirm `egress` is `connector:<id>` (or `edge`) and `forwardRule`
   holds the matching rule ID.

## Limits

- The Edge applies address and country rules to the address it resolves itself. The Connector may
  resolve the same name to another public address.
- Intrusion prevention does not see traffic that leaves through a Connector. Web inspection,
  categories, malware scanning and data loss prevention still apply.
- A browser isolation session always leaves from the Edge.
- A device that cached the name's address before the rule existed is treated as if no Connector were
  connected, until the cached answer expires. The same applies to names that SafeSearch rewrites.

## If something goes wrong

- **Policy is refused on save:**
  - Every rule must have a unique `id`.
  - A `connector` rule needs at least one entry in `match.domains`, and its Connector group must
    have at least one Connector that is not revoked.
  - Addresses, countries, ASNs, and source addresses are refused on `connector` rules because the
    Connector receives a name, not an address.
- **Flow is blocked with rule `forward-unavailable:<rule id>`:** No Connector in the group is
  connected and `fallback` is `block` (or empty). Bring a Connector in the group online, or set
  `fallback` to `edge` if leaving from the Edge is acceptable during an outage.
- **Connection fails for an internal address:** The Connector dials only names in its rules and
  refuses a forwarded name that resolves to a private, loopback, or link-local address. Publish a
  private app for internal destinations instead.
- **Flow is blocked even though a forwarding rule matches:** Forwarding never overrides the
  firewall or web policy. Check the rules that allow or block the destination.

## Related

- [ADR-0060: Forwarding control](../adr/0060-forwarding-control.md)
- [How to publish a private app through a Connector](publish-a-private-app.md)
- [Tenant policy reference](../reference/policy.md)
