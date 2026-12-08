# How to connect a server subnet with the Workload Gateway

Route outbound and ZTNA traffic from cloud or server subnets through OpenSASE without installing a client on each server. The Workload Gateway runs `opensase-client` in gateway mode on a Linux host or VM that workloads use as their next hop or behind a GENEVE load balancer.

**Who:** Tenant admin (role: `admin` to create the service user, provisioning key, and authorized routes) and server operator
**Before you start:**

- Create a service user in **Users** and generate a single-use device provisioning key saved to `/run/secrets/pk` (`chmod 0600`).
- Prepare a dedicated Linux host with `/dev/net/tun`, `iptables` (and `ip6tables` for IPv6 subnets), and IP forwarding enabled:

  ```sh
  sudo sysctl -w net.ipv4.ip_forward=1
  # Add if forwarding IPv6 ULA subnets:
  sudo sysctl -w net.ipv6.conf.all.forwarding=1
  ```

- Note your Control Plane URL with its `#sha256=<root-ca-sha256>` pin.

## Steps

### 1. Choose NAT mode or routed mode

- **NAT mode (default):** The gateway masquerades all workload traffic behind its own tunnel IP. No extra Control Plane route setup is needed.
- **Routed mode (`-gateway-routed`):** The gateway preserves each workload's real source IP for flow logs and reachability from other devices or sites. You must authorize the subnets on the gateway's device record in step 3.

### 2. Start `opensase-client` in gateway mode

Run `opensase-client` on the gateway host (add `-gateway-routed` for routed mode):

```sh
sudo opensase-client \
  -gateway 10.30.0.0/24 \
  -enroll \
  -control "https://cp.example.com:9443#sha256=<root-ca-sha256>" \
  -key-file /run/secrets/pk \
  -state /var/lib/opensase-gw \
  -name gw-vpc-prod \
  -health-listen 127.0.0.1:8080
```

- **IPv6 subnets:** Pass comma-separated IPv4 and IPv6 ULA prefixes (for example `-gateway 10.30.0.0/24,fd00:1::/64`). IPv6 routed prefixes must be inside `fc00::/7` (prefix length `/48` to `/128`) and must not overlap `fd7a:5a5e::/32`.
- **GENEVE ingress:** To accept GENEVE-encapsulated packets (UDP port `6081`), add `-geneve-listen :6081 -geneve-cidrs 10.30.0.0/24`. Every prefix in `-geneve-cidrs` must be within `-gateway`.

### 3. Authorize subnets for routed mode only

Find the gateway's device ID with `opensasectl devices -tenant <tenant>`, then authorize its subnets (requires tenant `admin` role):

```sh
opensasectl device-routes set -tenant <tenant> -device <device-id> -cidr 10.30.0.0/24
```

Repeat `-cidr` for additional IPv4 or IPv6 ULA subnets. Point the workload subnet route tables to the gateway host.

## Check that it works

1. Check gateway health on the host: `curl http://127.0.0.1:8080/healthz` (expect HTTP `200`).
2. In routed mode, verify authorized prefixes: `opensasectl device-routes get -tenant <tenant> -device <device-id>`.
3. From a server in the connected subnet, resolve a public or private app domain and open an outbound connection. Expect the flow to appear under **Activity** in the portal.

## If something goes wrong

- **Routed mode drops all workload traffic:** The Edge drops packets from source CIDRs not authorized on the device record. Run `opensasectl device-routes set` with the exact subnets.
- **Gateway fails to start with `-geneve-listen`:** `-geneve-listen` requires both `-gateway` and `-geneve-cidrs`, and every GENEVE CIDR must fall inside `-gateway`.
- **Workloads lose Internet access when the gateway stops:** Gateway mode fails closed by default (`-kill-switch=true`) so traffic never leaks outside the tunnel. Restart the gateway service to restore access.
- **Workloads cannot resolve DNS:** The gateway diverts workload port 53 DNS to the Edge resolver. Confirm workloads send plain DNS to a routed address (or the gateway).

## Related

- [How to connect a branch office](connect-a-branch-office.md)
- [Workload Gateway](../components/workload-gateway.md)
- [ADR-0015: Workload Gateway](../adr/0015-workload-gateway-mvp.md)
