# OpenSASE Branch Connector (Docker Compose)

Run the Branch Connector on a Linux host that serves as the default gateway (or route next hop) for your branch office LAN.

## Usage

1. Create a service user and a device provisioning key in the Control Plane (`opensasectl` or the admin portal), then save the key to `./provisioning.key` with mode `0600`.
2. Enable IPv4 forwarding on the host (`sudo sysctl -w net.ipv4.ip_forward=1`; add `net.ipv6.conf.all.forwarding=1` for IPv6 subnets).
3. Edit `OPENSASE_SUBNETS` (and `OPENSASE_ROUTED` if needed) in `compose.yaml`, then export `OPENSASE_CONTROL_URL` (or put it in `.env`).
4. Start the connector and check health:

```bash
export OPENSASE_CONTROL_URL="https://control.example.com:9443#sha256=<root-ca-sha256>"
docker compose up -d
curl -fsS http://127.0.0.1:8080/healthz
```

The key is used only for the first enrolment; the device identity stays in the `branch_state` volume.

See the full guide in [docs/components/branch-connector.md](../../docs/components/branch-connector.md).
