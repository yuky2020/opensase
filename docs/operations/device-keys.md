# Hardware device keys

A device proves who it is with its device key. If the key is a file, whoever copies the file is the
device until you revoke it. If the key is in the phone's security hardware, it cannot be copied. The
Control Plane can check that: the hardware signs a statement about the key (an attestation), and the
Control Plane verifies it at enrolment and at every renewal, every 12 hours.

!!! note "Android only, and not in a released app yet"
    No released Android app keeps its key in hardware yet. Windows and Linux devices have software
    keys. You can turn the check on now; devices then show as **Software**.

## Turn the check on

1. Get the SHA-256 digest of the certificate that signs the Android app that you distribute:

    ```sh
    apksigner verify --print-certs opensase-<version>-android.apk
    ```

2. Start every Control Plane replica with the app's package name and that digest:

    ```sh
    controlplane ... \
      -android-apps eu.opensase.android=<SHA-256 digest> \
      -attestation-status-file /data/attestation-status.json
    ```

    For several apps or certificates, separate the entries with commas.

The Control Plane then downloads Google's list of revoked attestation certificates once a day from
`https://android.googleapis.com/attestation/status`. The request contains no data about your devices.

**Without Internet access**, set `-attestation-status-url ""` and put a copy of the list in
`-attestation-status-file`. Replace the file at least once a week; the Control Plane reads it again
every hour and takes its modification time as the age of the list.

!!! warning "Do not remove `-android-apps` later"
    A device with a verified hardware key can only renew its certificate with another one. If you
    remove the option, or the entry of the app's certificate, these devices cannot renew and are
    offline within 24 hours, until you put it back or they enrol again. Before you change the app's
    signing certificate, add the new digest next to the old one.

## What a device shows

**Devices** in the portal, `opensasectl devices` and the user data export show what was verified,
never what the device says about itself:

| Key | Meaning |
|---|---|
| Hardware (`tee`) | The key is in the phone's trusted execution environment. |
| StrongBox (`strongbox`) | The key is in a separate security chip. |
| Software (`software`) | The key is a file, or its attestation was not accepted. |

For a hardware key you also see:

- **Boot state:** `verified`, `self-signed` (the owner installed another operating system),
  `unverified` (the phone is unlocked) or `failed`. Trust the check of the app only if the state is
  `verified`: on other phones the operating system can lie about which app made the key.
- **Had a software key before:** the device moved to hardware at a renewal. The hardware protects
  the key from then on; it does not prove that the earlier key was never copied. Enrol the device
  again to clear this.

## When a check fails

A failed check never blocks an enrolment. The device enrols with a software key, and the result says
why:

| Result | Reason |
|---|---|
| `software-key` | The phone keeps the key in software. |
| `untrusted-chain`, `malformed` | The attestation does not lead to a Google root certificate, or cannot be read. |
| `expired-chain` | A certificate of the attestation has expired. |
| `revoked` | Google revoked the phone's attestation certificate, usually because it leaked. |
| `app-not-allowed` | The app or its signing certificate is not in `-android-apps`. |
| `wrong-key`, `wrong-key-use` | The attestation is for another key, or the key can do more than sign. |
| `wrong-challenge` | The attestation was used before, is older than 5 minutes, or was made for another device. |
| `no-status-list` | The list of revoked certificates is missing or older than 7 days. |

A device whose key was verified before must pass the check at every renewal. If it does not, it keeps
its current certificate and tries again until the certificate ends, for about 12 hours. After that it
must enrol again. An old or missing list of revoked certificates does not stop these devices; the
Control Plane then uses the last list that it has and logs a warning.

## Limits

- Malware that controls the phone can use the key while it is there. It cannot take the key away.
- The WireGuard key of a session stays in software. It is of no use without the device key after the
  current session key ends, within 10 minutes.
- The Control Plane stores the level, the boot state, a hash of the public key, the result and the
  time. It neither stores nor logs the attestation itself, which can identify the phone.
