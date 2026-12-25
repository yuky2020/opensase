# How to renew and rotate certificates

Understand which OpenSASE certificates renew automatically, monitor expiry dates, and rotate server certificates by hand before they expire.

**Who:** Operator (super-admin)
**Before you start:**

- Have access to the Control Plane PKI directory (`pki/root.crt` and `pki/root.key`) for manual server certificate rotation.
- Know the certificate lifetimes:
  - **Device and Connector certificates:** 24 hours (renew automatically at 12 hours via `POST /v1/renew` and `POST /v1/connector/renew`).
  - **Edge web inspection intermediates:** 7 days (renew automatically via `POST /v1/edge/inspection-ca`).
  - **Control Plane and Edge server certificates:** 1 year (rotated by hand).
  - **Tenant intermediate CAs and web inspection roots:** 5 years.
  - **Provider Root CA:** 10 years.

## Steps

### Check certificate expiry

=== "Portal"

    1. Sign in as super-admin and open **Status**.
    2. Scroll to the **Certificates** table.
    3. Check **Days until expiry**: green means 14 or more days left, amber means under 14 days, and red means expired.

=== "CLI"

    Check the Prometheus metrics on the Control Plane (`-ops-listen`) and each Edge:

    ```sh
    curl -s http://127.0.0.1:9090/metrics | grep opensase_cp_certificate_expiry_seconds
    curl -s http://127.0.0.1:9091/metrics | grep opensase_edge_certificate_expiry_seconds
    ```

    The alert `OpenSASECertificateExpiring` in `deploy/observability/alerts.yml` fires when any certificate has under 14 days remaining.

### Rotate a Control Plane or Edge server certificate

1. Back up the current PKI directory ([How to back up and restore the Control Plane](back-up-and-restore.md)).
2. Issue a new ECDSA P-256 server certificate signed by your existing `pki/root.crt` and `pki/root.key` (keeping the root CA unchanged so enrolled devices continue to trust the servers):
   - For the **Control Plane**, keep the SPIFFE URI SAN `spiffe://opensase/controlplane`, the host DNS/IP SANs, and Extended Key Usage `ServerAuth`.
   - For an **Edge**, keep the SPIFFE URI SAN `spiffe://opensase/edge/<edge-id>`, the host DNS/IP SANs, and Extended Key Usage `ServerAuth` and `ClientAuth`.
3. Replace `pki/controlplane.crt` and `pki/controlplane.key` on the Control Plane (or `pki/edge/edge.crt` and `pki/edge/edge.key` on the Edge). Ensure private keys have mode `0600`.
4. Restart the Control Plane or Edge process (in Kubernetes, update the PKI Secret and restart the Deployment).

!!! warning "Never expose `root.key` to Edges"
    Sign new Edge certificates on the Control Plane host or an offline machine. Copy only `edge.crt` and `edge.key` to the Edge.

!!! warning "The old Edge certificate stays valid"
    Replacing an Edge certificate does not disable the old one: the Control Plane checks the Edge ID, not the serial number. If an Edge key may have been stolen, do not reuse the ID. Follow the next section.

### Replace an Edge whose key was stolen

1. Revoke the Edge ID. This is permanent, and the Control Plane, the other Edges and the devices stop using it:

    ```sh
    opensasectl edge revoke -id <edge-id>
    ```

2. Remove its entry from `pki/edges.json` and restart the Control Plane.
3. Create the Edge again with a **new ID**, a new certificate and a new WireGuard key ([How to add an Edge](add-an-edge.md)).

## Check that it works

Verify the new certificate and post-quantum TLS handshake:

```sh
opensasectl -url https://<control-host>:9443 -ca pki/root.crt pq-check
opensasectl -url https://<edge-host>:8443 -ca pki/root.crt pq-check -edge-id <edge-id>
```

Check **Status > Certificates** in the portal or `/metrics` to confirm the expiry time increased.

## If something goes wrong

- **Clients reject the rotated server certificate:** Confirm the new certificate chains to the same `root.crt` and includes the exact SPIFFE URI SAN (`spiffe://opensase/controlplane` or `spiffe://opensase/edge/<edge-id>`).
- **Device reports `certificate expired, re-enrollment required`:** The device was offline past its 24-hour certificate lifetime and could not renew. Unenroll the device and enroll it again.
- **Control Plane fails to start with permission error:** Verify `controlplane.key` and `root.key` are readable by the process user with mode `0600`.

## Related

- [How to monitor OpenSASE with Prometheus and Grafana](monitor-with-prometheus.md)
- [How to back up and restore the Control Plane](back-up-and-restore.md)
- [Certificates and PKI reference](../operations/certificates.md)
