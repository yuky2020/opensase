# Get started

This page takes you from nothing to a first device connected through your own OpenSASE, in about
15 minutes. It uses one container that holds everything: good for a trial, not for production.

If you first want to know what the parts are, read [How it works](how-it-works.md).

## What you need

- A Linux host with Docker, reachable from the device you want to connect.
- Open ports on that host: TCP `9443` (portal and API), TCP `8443` (Edge sessions), UDP `51820`
  (tunnel) and TCP `8444` (only for Connectors).
- A device with Android, Windows or Linux.
- An up-to-date browser: the portal accepts only post-quantum TLS.

## 1. Start the server

Replace `<host-or-ip>` with the name or address that your device uses to reach the host.

```bash
docker run -d --name opensase --restart unless-stopped \
  --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID \
  --device /dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 \
  -p 9443:9443 -p 8443:8443 -p 8444:8444 -p 51820:51820/udp \
  -e OPENSASE_PUBLIC_HOST=<host-or-ip> \
  -v opensase-data:/data \
  ghcr.io/yuky2020/opensase-quickstart:1.0.4
```

At the first start it creates its certificates, a tenant named `demo`, a user, and a key to add
your first device.

## 2. Open the admin portal

```bash
docker exec opensase cat /data/admin-token
```

Open `https://<host-or-ip>:9443/admin/` and sign in with that token. The browser warns about the
certificate, because your installation made its own. Treat the token like a root password.

## 3. Connect a device

Install the client from [Download](download.md), then enrol the device. *Enrolling* gives it its
own certificate and connects it to your tenant.

=== "Android"

    Show the enrolment link, then paste it into the app or scan it as a QR code:

    ```bash
    docker exec opensase sed -n 's/^ENROLL_URI=//p' /data/quickstart.env
    ```

    The app then asks for permission to set up a VPN. More: [Android guide](user/android.md).

=== "Linux"

    On the server, read the values `CONTROL_URL` and `PROVISIONING_KEY`:

    ```bash
    docker exec opensase cat /data/quickstart.env
    ```

    On the Linux computer, save the key in a file named `provisioning.key` that only you can read,
    then:

    ```bash
    sudo opensase enroll -control "<CONTROL_URL>" -key-file provisioning.key
    opensase connect
    ```

    More: [Linux guide](user/linux.md).

=== "Windows"

    Read the values `CONTROL_URL` and `PROVISIONING_KEY` on the server, then enter them in the app:

    ```bash
    docker exec opensase cat /data/quickstart.env
    ```

    More: [Windows guide](user/windows.md).

The key works for a limited time. If it has expired,
[create a new one](kb/create-a-provisioning-key.md) in the portal.

## 4. Check that it works

- The client shows **Connected**.
- In the portal, **Devices** lists the device and **Activity** shows its traffic.

If not, see [The client does not connect](kb/troubleshoot-cannot-connect.md).

## 5. Try your first rules

| Goal | Guide |
|---|---|
| Block a category of websites | [Filter DNS and block web categories](kb/filter-dns-and-web-categories.md) |
| Reach an internal app without opening a port | [Publish a private app](kb/publish-a-private-app.md) |
| Allow or block traffic by user, app or destination | [Write firewall rules](kb/write-firewall-rules.md) |
| See what a rule would do before you save it | [Test a policy](kb/test-a-policy.md) |

## Go to production

The trial container keeps all keys in one place. For real use, run the Control Plane and the Edges
separately:

1. Choose an installation: [Docker Compose](kb/deploy-with-docker-compose.md) or
   [Kubernetes](kb/deploy-on-kubernetes.md). [Sizing](operations/sizing.md) helps you choose the
   hosts.
2. [Create a tenant and its first admin](kb/create-a-tenant.md).
3. Connect your directory: [OpenID Connect](kb/set-up-oidc-sign-in.md),
   [SAML](kb/set-up-saml-sign-in.md) or [local users](kb/create-local-users.md).
4. Set up [backups](operations/backup.md) and [monitoring](operations/monitoring.md).

To remove the trial and all its data: `docker rm -f opensase && docker volume rm opensase-data`.
