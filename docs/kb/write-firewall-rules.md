# How to write firewall rules

Create tenant firewall rules to allow, block, or defer (`ask`) network flows by domain, CIDR, port, protocol, network, or app.

**Who:** Tenant admin (role: `admin` or `policy-editor`) or Operator (super-admin)
**Before you start:**

- Understand the evaluation order:
    1. Tenant rules (`source: "tenant"`), ordered by **Priority** ascending (lowest number wins; first match decides).
    2. User rules (if **Allow user rules** is enabled).
    3. Per-app policies (Android).
    4. Private apps (ZTNA).
    5. **Default action** (`allow`, `block`, or `ask`).
- Inside one rule, all filled match fields must match (AND); multiple values inside one field are alternatives (OR).

## Steps

=== "Portal"

    1. Open **Policy** in the navigation menu and stay on the **Form** tab.
    2. In the **Tenant rules** section, click **Add**.
    3. Enter a unique **ID** and a numeric **Priority** (lower numbers run first).
    4. Choose an **Action**: **Allow**, **Block**, or **Ask cloud** (defers the decision to `POST /v1/decide` using the **Cloud decisions (ask)** lists).
    5. Optionally select **Posture**, add a **Description**, and check **Log matching flows** to record matching flows in **Activity**.
    6. Fill one or more **Match** conditions:
        - **Domains:** one per line (`example.com` exact; `*.example.com` matches subdomains and the apex).
        - **Destination ports:** comma-separated ports or ranges, for example `443, 8000-8080`.
        - **Destination CIDRs:** one IPv4 or IPv6 prefix per line, for example `10.0.0.0/8`.
        - **Protocols:** select **TCP**, **UDP**, **ICMP**, or **ICMPV6** (`icmp` matches both ICMPv4 and ICMPv6).
        - **Networks** and **Apps (package names):** device-only attributes (ignored on the Edge).
    7. Click **Save** in the dialog. Use **Move up** and **Move down** to reorder rules (reordering renumbers priorities by 10).
    8. Click **Save** at the top of the **Policy** page to recompile and sign device snapshots.

=== "CLI"

    1. Export the current policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Add a rule with `"source": "tenant"` to the `rules` array (optional `users` and `groups` fields scope a rule to matching users only):

        ```json
        {
          "id": "block-quic",
          "source": "tenant",
          "priority": 100,
          "action": "block",
          "match": {
            "protocols": ["udp"],
            "ports": [{"from": 443, "to": 443}]
          },
          "log": true,
          "description": "Block QUIC"
        }
        ```

    3. Apply the updated policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

## Check that it works

1. Open [Policy test](test-a-policy.md), select a device, enter a flow matching your rule, and click **Test**. Confirm **Action**, **Layer** (`tenant`), and **Rule ID** match.
2. If **Log matching flows** is enabled, generate matching traffic and check **Activity**.

## If something goes wrong

- **HTTP 412 Precondition Failed on Save:** Another admin updated the policy while you were editing. Click **Discard changes** to reload the latest version, re-apply your edit, and save again.
- **Form tab is locked:** Fix the syntax error on the **JSON** tab to unlock the **Form** tab.
- **Wrong rule matches:** Rules run by lowest **Priority** first, and tenant rules always run before user rules and per-app policies. Check higher-priority rules with **Policy test**.
- **User/group scoping fields not in the form:** Add `"users"` or `"groups"` on the **JSON** tab or with `opensasectl policy set`.

## Related

- [How to test a policy](test-a-policy.md)
- [How to block or allow traffic by country or ASN](block-countries-and-networks.md)
- [How to require a recent sign-in for sensitive apps](require-a-recent-sign-in.md)
- [Policy editor](../admin/policy.md)
- [Tenant policy reference](../reference/policy.md)
