# How to deploy OpenSASE on Kubernetes

Install the OpenSASE Control Plane and Edge on Kubernetes 1.33 or later with the two Helm charts.

**Who:** Operator (super-admin)
**Before you start:**

- Have a Kubernetes 1.33+ cluster with `kubectl` and `helm` installed.
- Have `opensasectl` available to generate the PKI offline.
- Decide the public DNS names for the Control Plane (`<control-host>`) and the Edge (`<edge-host>`).

## Steps

1. Generate the PKI offline with the public DNS names of the Control Plane and Edge:

    ```sh
    opensasectl pki init -dir pki \
      -cp-san <control-host> \
      -edge-san <edge-host> \
      -session-url https://<edge-host>:8443 \
      -wg-endpoint <edge-host>:51820 \
      -broker-addr <edge-host>:8444
    ```

2. Create the `opensase` namespace with the `restricted` Pod Security level and load the Control Plane secrets (never include `pki/edge/`):

    ```sh
    kubectl create namespace opensase
    kubectl label namespace opensase pod-security.kubernetes.io/enforce=restricted
    kubectl -n opensase create secret generic opensase-pki \
      --from-file=pki/root.crt --from-file=pki/root.key \
      --from-file=pki/controlplane.crt --from-file=pki/controlplane.key \
      --from-file=pki/snapshot.key --from-file=pki/ca-kek.key --from-file=pki/edges.json
    kubectl -n opensase create secret generic opensase-admin-token \
      --from-literal=token="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    ```

3. Create the `opensase-edge` namespace with the `privileged` Pod Security level and load only the Edge PKI files:

    ```sh
    kubectl create namespace opensase-edge
    kubectl label namespace opensase-edge pod-security.kubernetes.io/enforce=privileged
    kubectl -n opensase-edge create secret generic opensase-edge-1-pki --from-file=pki/edge/
    ```

4. Install the Control Plane and Edge charts from OCI (or from `deploy/helm/`):

    ```sh
    helm install cp oci://ghcr.io/yuky2020/charts/opensase-controlplane \
      --version <version> -n opensase \
      --set controlURL=https://<control-host>:9443

    helm install edge1 oci://ghcr.io/yuky2020/charts/opensase-edge \
      --version <version> -n opensase-edge \
      --set controlURL=https://<control-host>:9443 \
      --set wgEndpoint=<edge-host>:51820 \
      --set pki.existingSecret=opensase-edge-1-pki
    ```

5. Point your DNS records for `<control-host>` and `<edge-host>` at the LoadBalancer addresses created by the charts. On bare metal without a LoadBalancer, pass `--set service.type=NodePort`.

6. Register `edge-1` on the Control Plane (see [How to add an Edge](add-an-edge.md)).

!!! warning "Never use hostNetwork on the Edge"
    The Edge chart creates `/dev/net/tun` inside the pod (`CAP_MKNOD`) and sets `net.ipv4.ip_forward=1` with an init container by default (`ipForward=initContainer`). Do not enable `hostNetwork`.

## Check that it works

1. Wait for both deployments to become ready:

    ```sh
    kubectl rollout status deployment/cp-opensase-controlplane -n opensase
    kubectl rollout status deployment/edge1-opensase-edge -n opensase-edge
    ```

2. Verify the post-quantum TLS handshake:

    ```sh
    opensasectl -url https://<control-host>:9443 -ca pki/root.crt pq-check
    ```

3. Sign in to `https://<control-host>:9443/admin/` with the token from `opensase-admin-token` and check **Status**.

## If something goes wrong

- **Edge pod fails to set `ip_forward`:** If your cluster allows the `net.ipv4.ip_forward` sysctl on pods, set `--set ipForward=sysctl`. If your CNI already enables forwarding, set `--set ipForward=none`.
- **Pod Security rejects the Control Plane or Edge:** Confirm `opensase` has `pod-security.kubernetes.io/enforce=restricted` and `opensase-edge` has `pod-security.kubernetes.io/enforce=privileged`.
- **Edge cannot reach the Control Plane:** Check that `<control-host>` resolves from inside the cluster and that `opensase-pki` and `opensase-edge-1-pki` come from the same `pki init` run.

## Related

- [How to run the Control Plane on PostgreSQL with several replicas](use-postgresql-and-replicas.md)
- [How to upgrade OpenSASE](upgrade-opensase.md)
- [How to monitor OpenSASE with Prometheus and Grafana](monitor-with-prometheus.md)
- [Install on Kubernetes](../kubernetes.md)
