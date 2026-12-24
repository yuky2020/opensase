# How to install the Linux client

Install the OpenSASE Linux package, enable the `opensased` systemd service, and grant your user access to control the tunnel.

**Who:** End user (or workstation administrator)
**Before you start:**

- Use a Linux workstation with `/dev/net/tun`, `systemd`, `nftables` (`nft`, required for the kill switch), and `systemd-resolved` (recommended for automatic DNS via `resolvectl`).
- Have `sudo` privileges to install the package and enroll the machine.
- Download the package for your distribution from the release page and verify it ([How to verify a release download](verify-a-download.md)).

## Steps

1. Install the package for your distribution:

    - **Debian / Ubuntu (`.deb`):**

        ```sh
        sudo apt install ./opensase_<version>_amd64.deb
        ```

    - **Fedora (`.rpm`):**

        ```sh
        sudo dnf install ./opensase-<version>-1.x86_64.rpm
        ```

    - **openSUSE Tumbleweed (`.rpm`):** the package has no RPM signature, so
      [check the download](verify-a-download.md) first.

        ```sh
        sudo zypper install --allow-unsigned-rpm ./opensase-<version>-1.x86_64.rpm
        ```

    - **Arch Linux (`.pkg.tar.zst`):**

        ```sh
        sudo pacman -U ./opensase-<version>-1-x86_64.pkg.tar.zst
        ```

    - **Alpine Linux (`.apk`, from 1.1.0):** install the project's signing key once, then the
      package:

        ```sh
        sudo wget -P /etc/apk/keys https://raw.githubusercontent.com/yuky2020/opensase/v1.3.0/deploy/desktop/alpine/opensase-release.rsa.pub
        sudo apk add ./opensase-<version>-r0.apk
        ```

        The Alpine package holds the daemon and the `opensase` CLI only: the desktop app is built
        for glibc and does not run on musl. The service uses OpenRC instead of systemd: start it
        with `sudo rc-service opensased start` and enable it at boot with
        `sudo rc-update add opensased default`.
        In the next steps, use `sudo addgroup "$USER" opensase` instead of `usermod`, and the
        OpenRC commands above instead of `systemctl`.

    Each package except Alpine's installs the `opensased` systemd service, the `opensase` system group, the `opensase` CLI, and the desktop app (`opensase-app`).

2. Add your desktop user to the `opensase` group so you can connect and disconnect without `sudo`:

    ```sh
    sudo usermod -aG opensase "$USER"
    ```

    Log out and log back in so the new group membership takes effect.

3. Ensure the `opensased` service is enabled and running:

    ```sh
    sudo systemctl enable --now opensased
    ```

4. Enroll your device (requires `sudo` when using the CLI, because keys are stored in `/var/lib/opensase`):
   - [How to enroll with your company account](enroll-with-your-company-account.md)
   - [How to enroll with a QR code or a provisioning key](enroll-with-a-qr-code-or-key.md)

5. Connect the tunnel from `opensase-app` or the CLI:

    ```sh
    opensase connect
    ```

## Check that it works

1. Confirm the daemon socket exists and is owned by the `opensase` group:

    ```sh
    ls -l /run/opensase/opensased.sock
    ```

2. Check tunnel status:

    ```sh
    opensase status
    ```

    Expected output: `State: connected  Enrolled: yes  Edge: <edge-id>  PQ: X25519MLKEM768  Policy: v<N>`.

## If something goes wrong

- **`The OpenSASE service is not running` or permission denied on `/run/opensase/opensased.sock`:** Start the service (`sudo systemctl start opensased`), confirm you are in the `opensase` group (`id`), and log out and back in.
- **No internet access after the daemon crashed:** The Linux `nftables` kill switch (`table inet opensase_killswitch`) fails closed. Restart `opensased` or delete the table manually:

    ```sh
    sudo nft delete table inet opensase_killswitch
    ```

- **DNS does not resolve over the tunnel:** Check that `systemd-resolved` is running (`resolvectl status osase0` should show DNS `100.64.0.1` and domain `~.`).

## Related

- [How to enroll with your company account](enroll-with-your-company-account.md)
- [How to enroll with a QR code or a provisioning key](enroll-with-a-qr-code-or-key.md)
- [The client does not connect](troubleshoot-cannot-connect.md)
- [Linux client guide](../user/linux.md)
