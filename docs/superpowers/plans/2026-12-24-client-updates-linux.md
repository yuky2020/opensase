# Client updates, part 4: Linux updater and packages — implementation plan

**Goal:** a Linux device installed from our `.deb`, `.rpm`, Arch or Alpine package installs an
update by itself, with the same request, deadline and report as Windows.

**Architecture:** `opensased` stays in its sandbox and only writes a small request file. A separate
root process, `opensased apply-update`, reads it, downloads and verifies the package on its own, and
calls the package manager. It reports progress in a state file that `opensased` can only read.

**Spec:** [design](../specs/2026-12-24-client-updates-from-console-design.md)

**How it is carried out:** Antigravity writes the code, Claude reviews every file and runs the tests.

## Paths

| Path | Written by | Read by |
|---|---|---|
| `/var/lib/opensase/install-request.json` | `opensased` | updater, which deletes it first |
| `/var/lib/opensase-update/state.json` (0644) | updater | `opensased` |
| `/var/lib/opensase-update/packages/` (0700) | updater | updater |
| `/var/lib/opensase-update/lock` | updater (`flock`) | |
| `/usr/lib/opensase/package-format` | package: `deb`, `rpm`, `arch` or `apk` | both |

`opensased` cannot write `/var/lib/opensase-update` (`ProtectSystem=strict`).

## Global constraints

- The updater trusts nothing in the request file except as input to check: version and release URL go
  through the checks of `selfupdate.Updater.Run` (newer version only, https, Sigstore, SHA-256).
- The request file is opened with `O_NOFOLLOW`, must be a regular file of at most 4 KiB, and is
  ignored when `createdAt` is more than 15 minutes old or more than 1 minute in the future.
- The package manager is started without a shell, with absolute paths and a fixed environment:
  `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `HOME=/root`, `LC_ALL=C`, `DEBIAN_FRONTEND=noninteractive`,
  `NEEDRESTART_SUSPEND=1`, `ZYPP_LOCK_TIMEOUT=300`.
- Package signature checks are relaxed only for our own verified file, never for repositories.
- Never log URLs with credentials.

## Task 1: `internal/selfupdate`

- `Updater` gains `Asset func(version string) string` (file name of the package; default: the MSI
  name) and `OnState func(State)`, called without the lock after each state change.
- New `const PhaseDone = "done"`. `Run` does not set it: on Windows the installer is still running.
- Error text "MSI checksum mismatch" becomes "package checksum mismatch". No other behaviour changes.

## Task 2: `internal/linuxupdate` (build tag `linux`)

- `Format string` with `FormatDeb`, `FormatRPM`, `FormatArch`, `FormatAPK`.
- `func AssetName(f Format, version string) string`

  | Format | 1.4.0 | 1.4.0-rc.1 |
  |---|---|---|
  | deb | `opensase_1.4.0_amd64.deb` | `opensase_1.4.0-rc.1_amd64.deb` |
  | rpm | `opensase-1.4.0-1.x86_64.rpm` | `opensase-1.4.0.rc.1-1.x86_64.rpm` (the release renames `~` to `.`) |
  | arch | `opensase-1.4.0-1-x86_64.pkg.tar.zst` | `opensase-1.4.0_rc.1-1-x86_64.pkg.tar.zst` |
  | apk | `opensase-1.4.0-r0.apk` | `opensase-1.4.0_rc1-r0.apk` |

- `func Detect() (Format, bool)`: reads the marker file. False on another architecture than amd64,
  when `/run/ostree-booted` exists, or when the running program is not `/usr/bin/opensased`.
- `Client` implements `desktop.Updater` for `opensased`. `Run` writes the request (random ID, atomic
  rename, 0600), then polls the state file for that ID:
  - not picked up within 60 seconds: delete the request, "the update service did not start";
  - `failed`: return its error; `done`: return nil;
  - context cancelled: nil if the phase is `installing` (the package is restarting us), otherwise
    delete the request if it is still there and return the context's error;
  - no end after 60 minutes: error.
  - On OpenRC (no `/run/systemd/system`) it starts the service with
    `/sbin/rc-service opensase-update zap`, then `start`.
- `Apply(ctx, Config) error` is the updater: take the lock (busy: exit without touching the
  request), read and delete the request, check that the package manager owns `/usr/bin/opensased`,
  run `selfupdate.Updater`, then write `done` or `failed`. Old package directories are removed.
- Commands, each with a wait of up to 5 minutes for another package operation:

  | Format | Owner check | Install |
  |---|---|---|
  | deb | `dpkg-query -S /usr/bin/opensased` | `apt-get -y -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install <file>` |
  | rpm with dnf | `rpm -qf --qf %{NAME} /usr/bin/opensased` | `dnf install -y <file>` |
  | rpm with zypper | same | `zypper -n install --allow-unsigned-rpm <file>` |
  | arch | `pacman -Qqo /usr/bin/opensased` | `pacman -U --noconfirm <file>`, after waiting for `/var/lib/pacman/db.lck` to go |
  | apk | `apk info -qW /usr/bin/opensased` | `apk add --wait 300 --no-network --allow-untrusted <file>` |

  The owner must be `opensase`. A failed command gives "<tool> failed: <last non-empty output line>".

## Task 3: `cmd/opensased`

- `opensased apply-update` runs `Apply`. Without it, `desktop.Config.Updater` is set only when
  `Detect` succeeds and the build is a release.
- Build tag `updatetest` replaces the Sigstore verifier with one that accepts everything, and logs a
  warning. Release builds never use it.

## Task 4: units and packages

- `opensase-update.path`: `PathExists=/var/lib/opensase/install-request.json`, `PartOf=opensased.service`.
- `opensase-update.service`: `Type=oneshot`, `ExecStart=/usr/bin/opensased apply-update`,
  `StateDirectory=opensase-update`, `UMask=0022`, `TimeoutStartSec=1h`.
- `opensased.service`: `Wants=opensase-update.path`. No package has to enable a new unit, so upgrades
  from 1.3.0 get it too.
- Alpine: `/etc/init.d/opensase-update`, and `opensase.post-upgrade` that restarts a running
  `opensased` (today an upgrade leaves the old version running).
- Every package installs the marker file. Removing the package stops the path unit; purging also
  deletes `/var/lib/opensase-update`.
- `scripts/test-linux-packages.sh` checks the restart on upgrade for every distribution and the
  marker file.

## Review focus

- `opensased` restarts during the download: the updater goes on or stops cleanly, never half-way.
- Request file that is a link, a directory, too large, empty or old: ignored, deleted, no crash loop
  of the path unit.
- Package manager busy, missing or failing: clear error, installed version still running.
- Program installed by hand over a package, or an image-based system: not offered.
- Two updaters at once: the second leaves without changes.
