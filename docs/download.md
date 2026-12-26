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
    The MSI of a release candidate has the same Windows Installer version as the final release,
    for example `1.1.0-rc.3` and `1.1.0`. Uninstall the release candidate first.

## Latest: v1.4.0

[Release notes and files](https://github.com/yuky2020/opensase/releases/tag/v1.4.0){ .md-button .md-button--primary }
[All releases](https://github.com/yuky2020/opensase/releases){ .md-button }
[What's new](whats-new.md){ .md-button }

### Clients

| Platform | File | Notes |
|---|---|---|
| Windows (x64) | [`opensase-1.4.0-x64.msi`](https://github.com/yuky2020/opensase/releases/download/v1.4.0/opensase-1.4.0-x64.msi) | Installs the `OpenSASE` service, Wintun, the desktop app and `opensase-cli.exe`. Not code-signed yet: SmartScreen warns. |
| Debian, Ubuntu (amd64) | [`opensase_1.4.0_amd64.deb`](https://github.com/yuky2020/opensase/releases/download/v1.4.0/opensase_1.4.0_amd64.deb) | Installs the `opensased` service, the `opensase` group, the `opensase` CLI and the desktop app (`opensase-app`). `sudo apt install ./opensase_1.4.0_amd64.deb` |
| Fedora, openSUSE Tumbleweed (x86_64) | [`opensase-1.4.0-1.x86_64.rpm`](https://github.com/yuky2020/opensase/releases/download/v1.4.0/opensase-1.4.0-1.x86_64.rpm) | Same contents as the `.deb`. Fedora: `sudo dnf install ./opensase-1.4.0-1.x86_64.rpm`. openSUSE: `sudo zypper install --allow-unsigned-rpm ./opensase-1.4.0-1.x86_64.rpm` |
| Arch Linux (x86_64) | [`opensase-1.4.0-1-x86_64.pkg.tar.zst`](https://github.com/yuky2020/opensase/releases/download/v1.4.0/opensase-1.4.0-1-x86_64.pkg.tar.zst) | Same contents as the `.deb`. `sudo pacman -U ./opensase-1.4.0-1-x86_64.pkg.tar.zst` |
| Alpine Linux (x86_64) | [`opensase-1.4.0-r0.apk`](https://github.com/yuky2020/opensase/releases/download/v1.4.0/opensase-1.4.0-r0.apk) | The daemon as an OpenRC service and the `opensase` CLI, without the desktop app. See below for the signing key. |
| Android | [`opensase-1.4.0-android.apk`](https://github.com/yuky2020/opensase/releases/download/v1.4.0/opensase-1.4.0-android.apk) | Signed with the project's release key. |

The Alpine package is signed with the project key. Install the key once, then the package:

```bash
sudo wget -P /etc/apk/keys https://raw.githubusercontent.com/yuky2020/opensase/v1.4.0/deploy/desktop/alpine/opensase-release.rsa.pub
sudo apk add ./opensase-1.4.0-r0.apk
```

Android cannot update an older debug-signed build with a release-signed
one: uninstall the debug build first (this removes its enrolment; enrol again afterwards).

### Server components (container images)

Images for `linux/amd64` (the Branch Connector also for `linux/arm64`), tagged with the version:

```bash
docker pull ghcr.io/yuky2020/opensase-quickstart:1.4.0     # all in one: Control Plane + Edge, trials only
docker pull ghcr.io/yuky2020/opensase-controlplane:1.4.0   # Control Plane + admin portal
docker pull ghcr.io/yuky2020/opensase-edge:1.4.0           # Edge
docker pull ghcr.io/yuky2020/opensase-connector:1.4.0      # Connector (ZTNA)
docker pull ghcr.io/yuky2020/opensase-branch:1.4.0         # Branch Connector (branch office gateway)
docker pull ghcr.io/yuky2020/opensase-ocr:1.4.0            # optional OCR service for DLP
```

See [Quick start (all in one)](containers.md#quick-start-all-in-one) to run the Control Plane and Edge in a single container for trials. [Run the container images](containers.md) explains the first setup (PKI and first tenant) and a
`docker run` example for each component.

### Standalone binaries

| Platform | File | Contents |
|---|---|---|
| Linux amd64 | [`opensase-1.4.0-linux-amd64.tar.gz`](https://github.com/yuky2020/opensase/releases/download/v1.4.0/opensase-1.4.0-linux-amd64.tar.gz) | controlplane, edge, connector, opensasectl, opensase-client, opensased, opensase (CLI) |
| Linux arm64 | [`opensase-1.4.0-linux-arm64.tar.gz`](https://github.com/yuky2020/opensase/releases/download/v1.4.0/opensase-1.4.0-linux-arm64.tar.gz) | the same for arm64 |
| Windows amd64 | [`opensase-1.4.0-windows-amd64.zip`](https://github.com/yuky2020/opensase/releases/download/v1.4.0/opensase-1.4.0-windows-amd64.zip) | opensasectl, opensase-client, opensased, opensase (CLI) |

## Verify a download

```bash
curl -LO https://github.com/yuky2020/opensase/releases/download/v1.4.0/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
```

[Verify a download](verify.md) also checks the cosign signature of `SHA256SUMS` and of the images.

## Build from source

See [Development setup](development.md) for the dev stack, and the repository `Makefile` for
the client and portal builds.
