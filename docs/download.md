# Download

Every release is built by CI from a tag and published on
[GitHub Releases](https://github.com/yuky2020/opensase/releases), with a `SHA256SUMS` file for
all downloads. Container images go to the GitHub Container Registry. Checksums and images are
signed: see [Verify a download](verify.md).

To install a client step by step, see [Android](kb/install-the-android-app.md),
[Windows](kb/install-the-windows-client.md) or [Linux](kb/install-the-linux-client.md).

!!! note "Supported release"
    Every release passes the [manual checklist](testing/manual-checklist.md) before it is
    published. Only the latest release is supported
    ([support policy](adr/0038-release-and-support-policy.md)).

!!! warning "Upgrading from a release candidate on Windows"
    A `1.0.0-rc.N` MSI has the same Windows Installer version as `1.0.0`. Uninstall the
    release candidate before you install `1.0.0` or later.

## Latest: v1.0.4

[Release notes and files](https://github.com/yuky2020/opensase/releases/tag/v1.0.4){ .md-button .md-button--primary }
[All releases](https://github.com/yuky2020/opensase/releases){ .md-button }
[What's new](whats-new.md){ .md-button }

### Clients

| Platform | File | Notes |
|---|---|---|
| Windows (x64) | [`opensase-1.0.4-x64.msi`](https://github.com/yuky2020/opensase/releases/download/v1.0.4/opensase-1.0.4-x64.msi) | Installs the `OpenSASE` service, Wintun, the desktop app and `opensase-cli.exe`. Not code-signed yet: SmartScreen warns. |
| Debian, Ubuntu (amd64) | [`opensase_1.0.4_amd64.deb`](https://github.com/yuky2020/opensase/releases/download/v1.0.4/opensase_1.0.4_amd64.deb) | Installs the `opensased` service, the `opensase` group, the `opensase` CLI and the desktop app (`opensase-app`). `sudo apt install ./opensase_1.0.4_amd64.deb` |
| Fedora (x86_64) | [`opensase-1.0.4-1.x86_64.rpm`](https://github.com/yuky2020/opensase/releases/download/v1.0.4/opensase-1.0.4-1.x86_64.rpm) | Same contents as the `.deb`. `sudo dnf install ./opensase-1.0.4-1.x86_64.rpm` |
| Arch Linux (x86_64) | [`opensase-1.0.4-1-x86_64.pkg.tar.zst`](https://github.com/yuky2020/opensase/releases/download/v1.0.4/opensase-1.0.4-1-x86_64.pkg.tar.zst) | Same contents as the `.deb`. `sudo pacman -U ./opensase-1.0.4-1-x86_64.pkg.tar.zst` |
| Android | [`opensase-1.0.4-android.apk`](https://github.com/yuky2020/opensase/releases/download/v1.0.4/opensase-1.0.4-android.apk) | Signed with the project's release key. |

The 1.1 release candidates also have an Alpine Linux package (`opensase-<version>-r0.apk`,
x86_64) with the daemon as an OpenRC service and the `opensase` CLI, without the desktop app:
`apk add --allow-untrusted ./opensase-<version>-r0.apk`. The package is not signed with a trusted
key yet, so check it against `SHA256SUMS` first (below). See
[Desktop packages](https://github.com/yuky2020/opensase/blob/main/deploy/desktop/README.md#alpine-linux).

Android cannot update an older debug-signed build with a release-signed
one: uninstall the debug build first (this removes its enrolment; enrol again afterwards).

### Server components (container images)

Images for `linux/amd64` (the Branch Connector also for `linux/arm64`), tagged with the version:

```bash
docker pull ghcr.io/yuky2020/opensase-quickstart:1.0.4     # all in one: Control Plane + Edge, trials only
docker pull ghcr.io/yuky2020/opensase-controlplane:1.0.4   # Control Plane + admin portal
docker pull ghcr.io/yuky2020/opensase-edge:1.0.4           # Edge
docker pull ghcr.io/yuky2020/opensase-connector:1.0.4      # Connector (ZTNA)
docker pull ghcr.io/yuky2020/opensase-branch:1.0.4         # Branch Connector (branch office gateway)
docker pull ghcr.io/yuky2020/opensase-ocr:1.0.4            # optional OCR service for DLP
```

See [Quick start (all in one)](containers.md#quick-start-all-in-one) to run the Control Plane and Edge in a single container for trials. [Run the container images](containers.md) explains the first setup (PKI and first tenant) and a
`docker run` example for each component.

### Standalone binaries

| Platform | File | Contents |
|---|---|---|
| Linux amd64 | [`opensase-1.0.4-linux-amd64.tar.gz`](https://github.com/yuky2020/opensase/releases/download/v1.0.4/opensase-1.0.4-linux-amd64.tar.gz) | controlplane, edge, connector, opensasectl, opensase-client, opensased, opensase (CLI) |
| Linux arm64 | [`opensase-1.0.4-linux-arm64.tar.gz`](https://github.com/yuky2020/opensase/releases/download/v1.0.4/opensase-1.0.4-linux-arm64.tar.gz) | the same for arm64 |
| Windows amd64 | [`opensase-1.0.4-windows-amd64.zip`](https://github.com/yuky2020/opensase/releases/download/v1.0.4/opensase-1.0.4-windows-amd64.zip) | opensasectl, opensase-client, opensased, opensase (CLI) |

## Verify a download

```bash
curl -LO https://github.com/yuky2020/opensase/releases/download/v1.0.4/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
```

[Verify a download](verify.md) also checks the cosign signature of `SHA256SUMS` and of the images.

## Build from source

See [Development setup](development.md) for the dev stack, and the repository `Makefile` for
the client and portal builds.
