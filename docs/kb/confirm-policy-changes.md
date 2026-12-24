# How to confirm a policy change or undo it automatically

Apply a risky policy change with a safety timer so the Control Plane undoes it on its own unless an
administrator confirms that access still works.

**When to use it:** Use confirmation before saving or restoring a policy that could cut off your
own connection to the Control Plane or cut off a branch office, such as broad firewall blocks, DNS
or forwarding changes, lockdown mode, or turning on full tunnel.

**Who:** `policy-editor`, `admin`, and Operator (super-admin) can save or restore with
confirmation, confirm a waiting change, or undo it early. Anyone who may edit the policy can
confirm or undo a waiting change, not only the person who saved it. Any tenant role (including
`viewer`) can check whether a change is waiting.

**Before you start:**

- Confirmation is optional for each save or restore. The waiting window is between 1 minute and 1
  hour (10 minutes in the portal).
- The new policy goes to devices at once so you can test real access before confirming.
- Saving a policy that has no changes does not start a waiting timer.
- While a change waits for confirmation, no other policy save or restore can be made for that
  tenant.

## Steps

### Save a policy that waits for confirmation

=== "Portal"

    1. Make your changes on the **Policy** page.
    2. Click the arrow next to **Save** and choose **Save with options**.
    3. Turn on the switch **Undo unless I confirm within 10 minutes**.
    4. Optionally add a note, then click **Save**.

=== "CLI"

    Run `policy set` with `-confirm-within` (a Go duration from `1m` to `1h` in whole seconds, for
    example `10m`):

    ```sh
    opensasectl policy set -tenant <tenant> -f policy.json -confirm-within 10m -note "Tighten egress rules"
    ```

    `opensasectl` prints on stderr when the change will be undone and the exact command to confirm
    it. If the file matches the current policy, `opensasectl` tells you that nothing changed and
    nothing waits.

### Restore an earlier version that waits for confirmation

=== "Portal"

    1. Open **Policy > History**, select the version to restore, and click **Restore**.
    2. Review the differences in the restore dialog.
    3. Turn on **Undo unless I confirm within 10 minutes** (and optionally add a note), then confirm
       the restore.

=== "CLI"

    Preview the restore as usual, then apply it with `-confirm-within` and `-yes`:

    ```sh
    opensasectl policy restore -tenant <tenant> -version 3 -confirm-within 10m -yes
    ```

    `opensasectl` prints the new version number on stdout, and on stderr prints the deadline and
    the command to confirm it.

### Confirm or undo the waiting change

Test that you can still reach the Control Plane, your identity provider, and critical apps. Then
either keep the change or undo it right away.

=== "Portal"

    While a change waits for confirmation, a banner appears at the top of the **Policy** page with
    the waiting version and the time left:

    - Click **Confirm** to keep the change permanently.
    - Click **Undo now** to go back to the previous policy immediately.

=== "CLI"

    1. Check which change is waiting, who made it, how much time is left, and which version comes
       back if it is undone:

        ```sh
        opensasectl policy pending -tenant <tenant>
        ```

    2. Confirm the waiting change (omit `-version` to confirm the change currently waiting, or pass
       `-version N`):

        ```sh
        opensasectl policy confirm -tenant <tenant>
        opensasectl policy confirm -tenant <tenant> -version 4
        ```

    3. Or undo the waiting change right away:

        ```sh
        opensasectl policy revert -tenant <tenant>
        opensasectl policy revert -tenant <tenant> -version 4
        ```

## What happens at the deadline

If nobody confirms the change before the deadline:

- The Control Plane leader (checking every 5 seconds) automatically writes the previous policy back
  as a new version with origin `revert` and rebuilds device snapshots.
- The deadline is stored in the database, so a Control Plane restart or leader failover does not
  cancel the automatic undo.
- The automatic undo appears in **Policy > History** (shown as `revert (to N)` in
  `opensasectl policy history`) and in the admin audit log with actor `system` and method
  `policy.revert`.
- A device that is offline during those minutes simply receives the policy in force when it
  connects.

## Check that it works

1. Run `opensasectl policy pending -tenant <tenant>` and verify it prints
   `no policy change waits for confirmation` once you have confirmed, undone, or waited past the
   deadline.
2. Run `opensasectl policy history -tenant <tenant>` (or open **Policy > History**) to see the
   confirmed version or the new `revert (to N)` version currently in force.
3. Open **Audit** to check the `confirm`, `revert`, or automatic `policy.revert` entry.

## If something goes wrong

- **HTTP `409` when saving or restoring:** Another policy change is already waiting for
  confirmation on this tenant. Check the banner on the **Policy** page or run
  `opensasectl policy pending -tenant <tenant>`, then confirm or undo that change before saving a
  new one.
- **HTTP `409` when confirming or undoing:** That version no longer waits for confirmation because
  it was already confirmed, undone by hand, or undone automatically at the deadline. Run
  `opensasectl policy history -tenant <tenant>` to check which version is in force.
- **A device was offline during the confirmation window:** No manual action is needed. A device
  that is offline during those minutes simply receives the policy in force when it connects.

## Related

- [Policy editor](../admin/policy.md)
- [How to compare and restore policies](compare-and-restore-policies.md)
- [How to test a policy](test-a-policy.md)
- [ADR-0072: Confirm policy changes](../adr/0072-confirm-policy-changes.md)
