# Device mesh

This page is for tenant admins and policy editors configuring device-to-device connectivity.
The device mesh lets enrolled devices of the tenant reach each other, for example an IT laptop
opening SSH to a workstation, or every device reaching a file server
([ADR-0034](../adr/0034-device-mesh.md)). Without mesh rules, device-to-device traffic is
blocked. How traffic flows and the names devices get are in
[Device mesh operations](../operations/mesh.md).

## Configure the rules

Mesh rules are part of the tenant policy. Edit them in the [Policy editor](policy.md) on the
**JSON** tab, under `mesh`, or with `PUT /v1/admin/tenants/{tenant}/policy`:

```json
"mesh": {
  "rules": [
    {"id": "it-ssh", "from": {"users": ["it-admin"]}, "to": {"all": true},
     "protocol": "tcp", "ports": [{"from": 22}]},
    {"id": "nas", "from": {"all": true}, "to": {"devices": ["<nas device id>"]},
     "protocol": "tcp", "ports": [{"from": 445}]}
  ]
}
```

- Each rule allows flows **from** some devices **to** others. A selector picks `all` devices,
  the devices of some `users`, or some `devices` by ID (from the **Devices** screen).
- `protocol` is `tcp`, `udp`, `icmp` or `icmpv6`; empty means any. `ports` empty means any port.
- The firewall rules of the source device must allow the flow too. The client and the Edge both
  check them. The Edge does not know apps or networks: a flow that only an app rule allows is
  blocked, as for Internet traffic.
- Rules are one-way: a rule from A to B does not let B open flows to A. Replies always pass.
- Keep rules narrow: name the users or devices and the ports, rather than `all` to `all`.

## Check that it works

1. Connect both devices.
2. From the source device, reach the target by its tunnel address or its internal DNS name
   `<device>.<user>.<zone>`.
3. In [Activity](activity.md), the flow shows the mesh rule that allowed it, or the block. A
   flow over the Edge shows **Where** `edge`.

## Direct links

By default (`"directLinks": false`), all mesh traffic goes through the Edge. To let devices
with a mesh rule between them try a direct WireGuard link, set `"directLinks": true` under
`mesh` on the **JSON** tab of the [Policy editor](policy.md):

```json
"mesh": {
  "directLinks": true,
  "rules": [
    ...
  ]
}
```

Traffic stays on the Edge path until the direct link is up and falls back to the Edge when the
link is down. Posture-restricted devices never use direct links. Direct-link flows appear in
[Activity](activity.md) with **Where** `device-mesh`, from both devices.

!!! warning "Edge inspection does not apply to direct links"
    The Edge does not see direct-link traffic. Edge-only controls (TLS inspection, DLP,
    malware scanning, and Edge flow logs) do not apply to it. Only the mesh rules, enforced
    by the devices, apply. Leave `directLinks` off where Edge inspection matters.

See [Device mesh operations](../operations/mesh.md#direct-links) for discovery, ports,
platform notes, and revocation timing.

**See also:** [Policy editor](policy.md), [Activity, events and audit](activity.md), and [Device mesh operations](../operations/mesh.md).
