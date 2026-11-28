# Device mesh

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
- Rules are one-way: a rule from A to B does not let B open flows to A. Replies always pass.
- Keep rules narrow: name the users or devices and the ports, rather than `all` to `all`.

## Check that it works

1. Connect both devices.
2. From the source device, reach the target by its tunnel address or its internal DNS name
   `<device>.<user>.<zone>`.
3. In [Activity](activity.md), the flow shows the mesh rule that allowed it, or the block. A
   flow over the Edge shows **Where** `edge`.

## Direct links

`mesh.directLinks` (default `false`) will let two devices that can reach each other connect
directly instead of through the Edge. The receiving device then enforces the rules itself, and
the Edge no longer sees or inspects that traffic. This is being built in
[issue #61](https://github.com/yuky2020/opensase/issues/61); until the clients support it,
the setting has no effect and all mesh traffic goes through the Edge. Posture-restricted
devices never use direct links.
