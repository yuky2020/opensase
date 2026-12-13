# How to deploy OpenSASE with Docker Compose

Run the OpenSASE Control Plane and Edge with Docker Compose, including PKI setup, the super-admin token, and the first start.

**Who:** Operator (super-admin)
**Before you start:**

- Install Docker with Docker Compose on a Linux host that has `/dev/net/tun`.
- Decide the DNS names or IP addresses that clients use to reach the Control Plane (`<control-host>`) and the Edge (`<edge-host>`).
- Open TCP port `9443` on the Control Plane host, and TCP `8443`, TCP `8444`, and UDP `51820` on the Edge host.
  For clients on networks that allow only TCP 443 (hotels, guest Wi-Fi), publish the Control
  Plane and the Edge session port on 443 instead, for example `443:9443` and `443:8443`, and use
  `https://<edge-host>` as the session URL: the client then falls back to WireGuard over TLS on
  that port when UDP is blocked (ADR-0056).

## Steps

1. Create directories for the PKI and Control Plane data:

    ```sh
    mkdir -p pki data edge-state
    chmod 700 data edge-state
    ```

2. Generate the PKI once with `opensasectl` from the Control Plane image:

    ```sh
    docker run --rm --user "$(id -u):$(id -g)" --entrypoint /opensasectl \
      -v "$PWD/pki:/pki" \
      ghcr.io/yuky2020/opensase-controlplane:<version> \
      pki init -dir /pki \
      -session-url https://<edge-host>:8443 \
      -wg-endpoint <edge-host>:51820 \
      -broker-addr <edge-host>:8444 \
      -cp-san <control-host> \
      -edge-san <edge-host>
    ```

3. Create a `.env` file with mode `0600` containing a random super-admin token (at least 16 characters):

    ```sh
    (umask 077 && printf 'OPENSASE_ADMIN_TOKEN=%s\n' "$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')" > .env)
    ```

4. Configure your Compose file (see `deploy/dev/docker-compose.yml` for a full reference). Keep the PKI material separate:
   - Mount only `pki/root.crt`, `pki/root.key`, `pki/controlplane.crt`, `pki/controlplane.key`, `pki/snapshot.key`, `pki/ca-kek.key`, `pki/edges.json`, and `pki/tenants/` into the `controlplane` service. Never mount `pki/edge/`.
   - Mount only `pki/edge/` (read-only) into the `edge` service. Never mount `root.key` or `ca-kek.key`.
   - Give the `edge` service capabilities `NET_ADMIN`, `NET_BIND_SERVICE`, `SETUID`, and `SETGID`, device `/dev/net/tun`, and sysctl `net.ipv4.ip_forward=1`.

5. Start the Control Plane and Edge:

    ```sh
    docker compose up -d controlplane edge
    ```

6. Register the initial Edge, create a tenant and user, and generate a first provisioning key:

    ```sh
    docker run --rm --entrypoint /opensasectl \
      -v "$PWD/pki/root.crt:/pki/root.crt:ro" \
      -e OPENSASE_URL=https://<control-host>:9443 \
      -e OPENSASE_CA=/pki/root.crt \
      -e OPENSASE_ADMIN_TOKEN="<admin-token>" \
      ghcr.io/yuky2020/opensase-controlplane:<version> \
      bootstrap -tenant <tenant> -user-id <user-id> -email <email> \
      -control-url https://<control-host>:9443
    ```

!!! note "Development stack shortcut"
    For a local development stack, run `deploy/dev/bootstrap.sh`. It creates `deploy/dev/.env`, generates the PKI, builds images, and starts `deploy/dev/docker-compose.yml`.

## Check that it works

1. Verify the post-quantum TLS handshake to the Control Plane:

    ```sh
    opensasectl -url https://<control-host>:9443 -ca pki/root.crt pq-check
    ```

    The output shows `TLS 1.3, key exchange X25519MLKEM768`.

2. Open `https://<control-host>:9443/admin/` in a browser and sign in with the token from `.env`.
3. Open **Status** in the admin portal and confirm `edge-1` shows **Reporting: Yes**.

## If something goes wrong

- **`OPENSASE_ADMIN_TOKEN must be set`:** Check that `.env` is in the same directory as the Compose file and contains `OPENSASE_ADMIN_TOKEN` with at least 16 characters.
- **`edge: create TUN wg0: operation not permitted`:** Confirm the `edge` service has `cap_add: [NET_ADMIN]` and `devices: ["/dev/net/tun:/dev/net/tun"]`.
- **`IPv4 forwarding is disabled`:** Add `sysctls: { net.ipv4.ip_forward: 1 }` to the `edge` service.
- **Permission denied on `/data` or `/pki`:** Run the `controlplane` container with `--user` matching the owner of `./pki` and `./data`.

## Related

- [How to create a tenant](create-a-tenant.md)
- [How to add an Edge](add-an-edge.md)
- [How to back up and restore the Control Plane](back-up-and-restore.md)
- [Run the container images](../containers.md)
- [Getting started](../getting-started.md)
