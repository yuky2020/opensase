# How to compare and restore policies

Review past changes to a tenant policy, compare any two kept versions, and restore an earlier
version when a change causes problems.

**Who:** Any tenant role (`viewer`, `policy-editor`, `admin`) or Operator (super-admin) can view
history and compare versions. Only `policy-editor`, `admin`, and super-admin can restore a version.
**Before you start:**

- OpenSASE keeps policy versions for 365 days and always keeps at least the newest 20 versions of
  each tenant.
- The policy that was in force before upgrading to this feature appears as the first version, with
  the origin `baseline` and no author.
- Saving an identical policy does not create a new version.

## Steps

### Add a note when saving a policy

Adding a short note (up to 500 characters, one line) makes it easier to find the right version
later.

=== "Portal"

    1. Make your changes on the **Policy** page.
    2. Click the arrow next to **Save** and choose **Save with a note**.
    3. Enter the note and click **Save**.

=== "CLI"

    ```sh
    opensasectl policy set -tenant <tenant> -f policy.json -note "Block QUIC on corporate devices"
    ```

### View history and compare two versions

=== "Portal"

    1. Open **Policy** in the navigation menu and click **History**.
    2. Review the list of kept versions: version number, date and time, author and note. A restored
       version says which version it comes from.
    3. Click a version to see what it changed. **Compare with** switches between the previous
       version and the version in force. Any other pair can be compared with `opensasectl`.

=== "CLI"

    1. List recent policy versions (`*` marks the version currently in force; `-limit` defaults to
       20 and accepts up to 200):

        ```sh
        opensasectl policy history -tenant <tenant>
        ```

    2. Compare the version in force with the kept version right before it:

        ```sh
        opensasectl policy diff -tenant <tenant>
        ```

    3. Compare two specific versions (omitting `-to` defaults to the version in force; omitting
       `-from` defaults to the kept version just before `-to`):

        ```sh
        opensasectl policy diff -tenant <tenant> -from 3 -to 5
        ```

In `opensasectl`, each line of the comparison starts with a symbol:

- `+` added
- `-` removed
- `~` changed
- `↕` order changed

Absent values are shown as `(not set)`. Secret values (web header values and the credentials or
query part of custom blocklist URLs) are never exposed and appear as `(hidden)`.

### Restore an earlier version

=== "Portal"

    1. Open **Policy > History**.
    2. Select the version you want to restore and click **Restore**.
    3. Review the preview of changes between the current policy and the chosen version.
    4. Optionally enter a note explaining why you are restoring it, then confirm.

=== "CLI"

    1. Preview what restoring version `3` would change (without `-yes`, nothing is changed):

        ```sh
        opensasectl policy restore -tenant <tenant> -version 3
        ```

    2. Review the differences printed on stderr, then run the command again with `-yes` and an
       optional `-note`:

        ```sh
        opensasectl policy restore -tenant <tenant> -version 3 -note "Undo broken firewall rule" -yes
        ```

    `opensasectl` prints the new version number, for example `version 3 restored as version 6`.

## What a restore turns off

A restore replaces the whole tenant policy with the chosen older version and recompiles snapshots
for all tenant devices. Anything added or turned on after that version is undone:

- Firewall rules, app policies, mesh rules, and forwarding rules added later are removed.
- Protections turned on later (such as TLS inspection, DLP rules, malware scanning, intrusion
  prevention, web categories, SafeSearch, custom blocklists, or lockdown mode) are turned back off
  if they were off in the restored version.
- Settings outside the tenant policy are **not** changed by a policy restore: users, devices,
  branch sites, connectors, OIDC or SAML sign-in, retention settings, and log export destinations
  stay as they are.

Always review the full diff before confirming a restore.

## Check that it works

1. Run `opensasectl policy history -tenant <tenant>` (or refresh **Policy > History**) and confirm a
   new version is marked current with origin `restore` pointing to the restored version.
2. Open **Audit** and confirm the restore entry appears with the new version number and SHA-256
   fingerprint.
3. Use [Policy test](test-a-policy.md) to verify a sample flow matches the restored rules.

## If something goes wrong

- **HTTP `400` (version is no longer valid):** A restore runs the same checks as a normal policy
  save. An older version can fail validation if it references a site, connector group, isolation
  node, or web category that was deleted or disabled since that version was saved. Inspect the
  error message and the diff, update the current policy by hand, or re-create the missing resource
  before retrying.
- **HTTP `410` (content removed):** The content of that policy version was erased when a user
  referenced in it (by email, user ID, or device ID) was deleted. Erased versions keep their
  metadata for audit continuity, but their content cannot be compared or restored. Choose an
  earlier or later version whose content is still kept.
- **HTTP `412` (policy changed in the meantime):** Another administrator saved a policy change
  between the time you loaded the diff and the time you confirmed the restore. Reload **Policy >
  History** (or run `opensasectl policy restore` again), review the updated diff, and confirm if
  the restore is still needed.

## Related

- [Policy editor](../admin/policy.md)
- [How to write firewall rules](write-firewall-rules.md)
- [How to test a policy](test-a-policy.md)
- [How to export or erase a user's data](export-or-erase-user-data.md)
- [ADR-0071: Policy history](../adr/0071-policy-history.md)
