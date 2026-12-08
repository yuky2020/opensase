# How to add your own rules and app settings

Create personal firewall rules, custom domain rules, and per-app network permissions in the OpenSASE app when your administrator allows personal rules.

**Who:** End user
**Before you start:**

- Your device is enrolled and connected to OpenSASE.
- Your organization allows personal rules. Check **Settings > Policy > Personal rules**: it must show **Allowed by your organization**.

!!! note "Company policy always runs first"
    Your rules are evaluated **after** your organization's **Company policy**. You cannot override a block set by your company. If **Lockdown mode** is on, personal rules can only block traffic.

## Steps

### Add a personal firewall rule

1. Open the **Rules** tab.
2. Under **My rules**, tap or click **New rule**.
3. Choose an **Action** (**Allow**, **Block**, or **Ask**).
4. Set a **Priority** (lower numbers run first) and an optional **Description**.
5. Add at least one match condition:
   - **Protocols**, **Destination IPs / CIDRs**, **Ports** (for example `443, 8000-8100`), **Domains** (for example `example.com, *.ads.example`), **Networks** (**Wi-Fi**, **Mobile data**, **Roaming**, **Ethernet**), or **Apps**.
6. Optional: turn on **Log matching connections**.
7. Tap or click **Save**. The app uploads your rules to the Control Plane (`PUT /v1/self/rules`) and shows **Saved. A new policy snapshot was issued.**
8. To change rule order later, drag the handle next to a rule under **My rules**.

### Set per-app network access (Android)

1. Open the **Apps** tab. Use **Search apps** or the filter chips (**All**, **User**, **System**, **With internet**) to find an app.
2. Tap the app to open its details.
3. Under **Network access**, set permissions per network (**Wi-Fi**, **Mobile data**, **Roaming**), or use **Block all** / **Allow all**.
4. Entries marked **Set by your company policy** are locked and cannot be changed.

### Block or allow a domain quickly

1. Open the **DNS** tab and go to **My domains**.
2. Enter a domain (for example `example.com` or `*.example.com`).
3. Tap **Block** or **Allow**. OpenSASE saves it as a personal rule matching that domain.

## Check that it works

1. Confirm the **Policy version** on the **Home** tab increases after saving.
2. Open the **Activity** tab, trigger traffic from the app or domain, and check that the flow verdict shows layer **my rule** (or **app**) with your expected **Allowed** or **Blocked** verdict.

## If something goes wrong

- **`Your organization does not allow personal rules` or `Your organization manages app access. Toggles are read-only`:** Your administrator disabled `allowUserRules` in the tenant policy. Contact your administrator if you need a rule change.
- **`Add at least one condition`:** A personal rule must specify at least one match field (domain, port, CIDR, protocol, network, or app).
- **My Allow rule does not unblock a site:** A rule in **Company policy** (or a company DNS blocklist) matched first. Company policy always takes precedence over **My rules**.

## Related

- [A website is blocked](troubleshoot-website-blocked.md)
- [Android client guide](../user/android.md)
- [Policy reference](../reference/policy.md)
