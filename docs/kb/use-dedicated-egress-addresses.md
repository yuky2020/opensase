# How to use dedicated egress addresses

Give a tenant fixed, dedicated source IP addresses on each Edge so external SaaS apps and partners can allowlist your tenant's Internet traffic without sharing an IP with other tenants.

**Who:** Operator (super-admin) to assign addresses per Edge; Tenant admin (role: `admin`, `policy-editor`, or `viewer`) to view assigned addresses
**Before you start:**

- The operator must configure and bind the extra public IPv4 or IPv6 addresses on each Edge host's network interface before assigning them.
- Without an assignment on an Edge, the tenant continues to use that Edge's shared address.

## Steps

### 1. Assign dedicated egress addresses on each Edge (Operator, super-admin)

1. Assign one or more host IP addresses to the tenant on an Edge:

    ```sh
    opensasectl egress set -edge <edge-id> -tenant <tenant> -addresses 198.51.100.10
    ```

    Pass comma-separated addresses to assign both IPv4 and IPv6 (or multiple addresses):

    ```sh
    opensasectl egress set -edge <edge-id> -tenant <tenant> -addresses 198.51.100.10,2001:db8::10
    ```

2. Repeat `opensasectl egress set` for every Edge the tenant uses.
3. To remove a tenant's assignment on an Edge and return it to the shared address:

    ```sh
    opensasectl egress rm -edge <edge-id> -tenant <tenant>
    ```

### 2. View your tenant's egress addresses and update SaaS allowlists (Tenant admin)

=== "Portal"

    1. Open **Settings** in the navigation menu.
    2. Scroll to the **Egress addresses** card.
    3. For each Edge, click the **Copy** icon next to each assigned IP address. Edges without a dedicated assignment show **Shared address**.
    4. Add the addresses of **every** Edge listed to your external SaaS or firewall allowlists.

=== "CLI"

    ```sh
    opensasectl egress tenant -tenant <tenant>
    ```

    Add `-json` for machine-readable output.

!!! warning "Allowlist every Edge's address"
    When a client fails over to another Edge, its source IP changes to that Edge's assigned egress address. Add the addresses of every Edge available to your tenant to external allowlists so access continues across failover.

## Check that it works

1. As super-admin, verify assignments and confirm no addresses are missing on the Edge host:

    ```sh
    opensasectl egress get -edge <edge-id>
    ```

    If an assigned IP is not bound on the Edge host, the output prints `Missing on host: ...`.
2. From a connected device in the tenant, check its public IP (both forwarded traffic and inspected HTTPS/DNS traffic use the dedicated egress address). Expect the address assigned for the connected Edge.

## If something goes wrong

- **`Missing on host` shown by `opensasectl egress get`:** The IP address is not configured on any interface of that Edge host. Bind the address on the Edge host; the Edge checks host addresses automatically and clears the warning.
- **SaaS access breaks during Edge failover:** One of the tenant's Edges is missing from the SaaS allowlist or still shows **Shared address**. Assign a dedicated address on every Edge and list all of them in the SaaS allowlist.
- **HTTP `403` when running `opensasectl egress set`:** Assigning or removing egress addresses requires the super-admin token. Tenant admins can only read their own addresses via **Settings** or `opensasectl egress tenant`.

## Related

- [ADR-0045: Dedicated egress IP per tenant](../adr/0045-tenant-egress-ip.md)
- [CLI reference](../reference/cli.md)
