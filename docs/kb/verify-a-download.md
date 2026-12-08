# How to verify a release download

Verify the keyless Sigstore signature and SHA-256 checksum of OpenSASE installers, packages, binaries, container images, and Helm charts before installing them.

**Who:** Operator (super-admin) or End user
**Before you start:**

- Install `cosign` (v2 or later) and `sha256sum`.
- Optional: install the GitHub CLI (`gh`) to verify SLSA build provenance attestations.

## Steps

### Verify release files (MSI, packages, APK, binaries)

1. Download the release file you need, plus `SHA256SUMS` and `SHA256SUMS.sigstore.json`, from the GitHub Releases page.

2. Verify the keyless Sigstore signature on `SHA256SUMS`:

    ```sh
    cosign verify-blob SHA256SUMS \
      --new-bundle-format --bundle SHA256SUMS.sigstore.json \
      --certificate-identity-regexp '^https://github.com/yuky2020/opensase/.github/workflows/release.yml@refs/tags/v' \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com
    ```

    !!! note "Releases up to 1.0.3 (legacy bundle format)"
        Releases up to `1.0.3` use the older cosign bundle format. For those releases, omit `--new-bundle-format` from the command above.

3. Check the downloaded file against the verified checksums:

    ```sh
    sha256sum -c SHA256SUMS --ignore-missing
    ```

    The Windows MSI is not code-signed, so Windows SmartScreen shows a warning. Install it only after both checks pass.

### Verify container images and Helm charts

1. Verify any OpenSASE container image (`opensase-controlplane`, `opensase-edge`, `opensase-connector`, `opensase-branch`, `opensase-ocr`, or `opensase-quickstart`):

    ```sh
    cosign verify ghcr.io/yuky2020/opensase-edge:<version> \
      --certificate-identity-regexp '^https://github.com/yuky2020/opensase/.github/workflows/release.yml@refs/tags/v' \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com
    ```

2. Verify Helm charts published as OCI artifacts the same way:

    ```sh
    cosign verify ghcr.io/yuky2020/charts/opensase-controlplane:<version> \
      --certificate-identity-regexp '^https://github.com/yuky2020/opensase/.github/workflows/release.yml@refs/tags/v' \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com
    ```

3. Optional: check GitHub SLSA build provenance with `gh`:

    ```sh
    gh attestation verify opensase-<version>-x64.msi --repo yuky2020/opensase
    gh attestation verify oci://ghcr.io/yuky2020/opensase-edge:<version> --repo yuky2020/opensase
    ```

## Check that it works

- `cosign verify-blob` prints `Verified OK`.
- `sha256sum -c` prints `<filename>: OK`.
- `cosign verify` prints the verified image digest (pin this digest in production).

## If something goes wrong

- **`cosign verify-blob` fails with a bundle format error on v1.0.0–v1.0.3:** Remove `--new-bundle-format` and run the command again.
- **`cosign verify-blob` fails on a newer release:** Do not install the file. Re-download `SHA256SUMS` and `SHA256SUMS.sigstore.json` from the official release page.
- **`sha256sum` reports `FAILED`:** The download is corrupt or modified. Delete the file and download it again.

## Related

- [How to upgrade OpenSASE](upgrade-opensase.md)
- [How to install the Windows client](install-the-windows-client.md)
- [Verify a download reference](../verify.md)
- [Download releases](../download.md)
