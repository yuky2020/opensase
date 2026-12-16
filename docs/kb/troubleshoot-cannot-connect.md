# The client does not connect

Diagnose and fix an OpenSASE client that stays in **Connecting…**, shows **Error**, or connects without passing traffic.

**Who:** End user, Tenant admin, or Operator
**Before you start:**

- Check your normal internet connection (Wi-Fi, Ethernet, or mobile data) works before connecting.
- Note the exact status message shown on the **Home** tab or by `opensase status`.

## Steps

1. **Check the local service (Windows and Linux):**
   - **Linux:** Run `sudo systemctl status opensased`. If stopped, start it with `sudo systemctl start opensased`. Confirm your user is in the `opensase` group (`id`).
   - **Windows:** Check the `OpenSASE` service in Services (or run `net start OpenSASE` in an elevated prompt).

2. **Check if the device certificate expired or the device was revoked:**
   - Device certificates live for 24 hours and renew automatically at 12 hours while the client runs.
   - If the client reports **`certificate expired, re-enrollment required`**, unenroll and enroll again:
     - **Android:** **Settings > Unenroll device**, then enroll again.
     - **Desktop CLI:** `sudo opensase unenroll -yes` (or `opensase-cli.exe unenroll -yes` as Administrator), then enroll again.
   - **Admin check:** Run `opensasectl devices -tenant <tenant>` and verify `REVOKED` is not `true`.

3. **Check Edge reachability (Operator / Admin):**
   - Test the post-quantum TLS handshake to the Edge session port (`8443/tcp`):

        ```sh
        opensasectl -url https://<edge-host>:8443 -ca /path/to/root.crt pq-check -edge-id <edge-id>
        ```

   - Confirm UDP port `51820` is open on firewalls between the client and the Edge (`-wg-endpoint`).
     If it cannot be opened, the client uses TCP on the session port after about 5 seconds
     (ADR-0056; the app shows **Transport: TCP 443**). To skip UDP altogether, turn on
     **Settings > Always use TCP 443** (Linux CLI: `-transport tcp`).
   - Check Edge readiness (`curl -i http://<edge-ops-listen>/readyz`) and confirm the Edge is registered (`opensasectl edge list`).
   - On the Edge host, verify `sysctl net.ipv4.ip_forward` is `1` and `/dev/net/tun` is available.

4. **Check if the kill switch is blocking traffic:**
   - Disconnect cleanly with **Home** power toggle or `opensase disconnect`.
   - **Linux emergency recovery** (if `opensased` crashed and left its nftables table behind):

        ```sh
        sudo nft delete table inet opensase_killswitch
        ```

   - **Windows emergency recovery** (flushes the dynamic WFP session):

        ```powershell
        sc stop OpenSASE
        ```

5. **Collect logs if the problem continues:**
   - **Android:** **Settings > Export connection log** (JSON).
   - **Desktop CLI:** `opensase status` and `opensase events -f`.
   - **Linux service logs:** `journalctl -u opensased -n 100`.

## Check that it works

Run `opensase status` (or open the **Home** tab) and confirm:

- State is **Connected** (`State: connected`).
- Key exchange is **Quantum-safe: X25519MLKEM768**.
- DNS resolves over the tunnel (`dig @100.64.0.1 example.com`).

## If something goes wrong

- **`post-quantum TLS required` (HTTP 426):** A proxy or older client is stripping `X25519MLKEM768`. OpenSASE requires post-quantum TLS 1.3 with no fallback.
- **Connected, but only a few websites open:** Check the **Home** tab for a **Device needs attention** card. Non-compliant devices are restricted to remediation domains when `posture.restrict` is enabled.
- **`VPN permission was denied` on Android:** Tap the connect button again and approve the Android VPN prompt.

## Related

- [A private app does not open](troubleshoot-private-app-unreachable.md)
- [A website is blocked](troubleshoot-website-blocked.md)
- [Troubleshooting reference](../operations/troubleshooting.md)
