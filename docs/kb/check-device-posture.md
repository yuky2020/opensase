# How to check device posture

Require minimum OS versions, client versions, and local security settings on enrolled devices, and optionally restrict non-compliant devices to remediation domains.

**Who:** Tenant admin (role: `admin` or `policy-editor`) or Operator (super-admin)
**Before you start:**

- Know which signals each platform reports:
    - **Android:** OS version, client version, disk encryption, screen lock, managed.
    - **Windows:** OS version, client version, firewall, managed.
    - **Linux:** OS version, client version, disk encryption.
- Signals a platform cannot report (`null`) **fail** any matching check listed in **Required checks**. Do not require a signal that your target platforms do not report.

## Steps

=== "Portal"

    1. Open **Policy** in the navigation menu and scroll to **Device posture**.
    2. Under **Minimum OS versions**, enter dotted numeric minimums for each platform you want to enforce (`android`, `windows`, `linux`, `macos`, `ios`).
    3. Enter a **Minimum client version** if needed (applies to all platforms).
    4. Under **Required checks**, select any mandatory checks: **Disk encryption**, **Screen lock**, **Firewall (Windows)**, or **Managed profile or MDM**.
    5. To quarantine failing devices, turn on **Restrict non-compliant devices** and add **Remediation domains** (for example update servers or help pages) that restricted devices can still reach.
    6. Optional: limit individual **Tenant rules** or **Private apps** using the **Posture** dropdown (**Any posture**, **Compliant only**, or **Non-compliant only**).
    7. Click **Save** at the top of the **Policy** page.

=== "CLI"

    1. Fetch the current policy:

        ```sh
        opensasectl policy get -tenant <tenant> > policy.json
        ```

    2. Add a `posture` block (and optional `"posture": "compliant"` on rules or private apps):

        ```json
        "posture": {
          "minOsVersion": {"android": "14.0", "windows": "10.0.19045"},
          "minClientVersion": "1.0.0",
          "require": ["diskEncryption", "screenLock"],
          "restrict": true,
          "remediationDomains": ["help.example.com"]
        }
        ```

    3. Apply the policy:

        ```sh
        opensasectl policy set -tenant <tenant> -f policy.json
        ```

### How restricted mode works

- Clients report posture at connection time, every 15 minutes, and whenever a signal changes. Newly enrolled devices get a 10-minute grace period before a missing report marks them non-compliant.
- When **Restrict non-compliant devices** is on, a failing device receives a restricted snapshot: default action is `block`, private apps and mesh grants are removed, and only tunnel DNS, the Control Plane, and **Remediation domains** are allowed.
- When the user fixes the issue, the next posture report restores the normal snapshot automatically.

!!! warning "Advisory signals, not hardware attestation"
    Posture reports are self-reported by the client over mTLS. Use them as operational guardrails, not as hardware attestation against a compromised host.

## Check that it works

1. Open **Devices** in the portal and check the **Posture** column: each device shows **Compliant**, **N checks failing**, or **No report**.
2. Click a posture chip to open the **Device posture** dialog and inspect each signal and **Failing checks**.

## If something goes wrong

- **All Windows or Linux devices fail `screenLock`:** Windows and Linux clients do not report `screenLock` (`null`), and unknown signals fail required checks. Remove `screenLock` from **Required checks** if you support desktop devices.
- **Enrollment refused with HTTP 403 (`posture: ...`):** The device OS or client version is below `minOsVersion` or `minClientVersion`. The provisioning key is not consumed; upgrade the device and retry.
- **New device shows No report:** Devices have a 10-minute grace period after enrollment to connect and send their first report.

## Related

- [How to manage client updates](manage-client-updates.md)
- [How to write firewall rules](write-firewall-rules.md)
- [Device posture settings and monitoring](../admin/posture.md)
- [Device posture operations](../operations/posture.md)
