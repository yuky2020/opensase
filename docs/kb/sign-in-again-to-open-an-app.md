# What to do when the app asks you to sign in again

Complete step-up authentication when OpenSASE asks you to sign in again before opening a sensitive application or website.

**Who:** End user
**Before you start:**

- Your device is enrolled and connected to OpenSASE.
- Your organization requires a recent identity provider sign-in (step-up authentication) for the app or domain you tried to open.

## Steps

1. When you try to open a protected app or domain and your last identity provider sign-in is older than the rule's window (or your device enrolled with a static provisioning key), OpenSASE shows a banner on the **Home** tab:

    **`Sign in again to open <app or domain>`**

2. Tap or click **Sign in** on the banner (or **Dismiss** if you do not want to open that resource now).
3. Your browser opens to your organization's identity provider (OIDC or SAML) and asks you to sign in again with the **same company account** that owns this device:
   - **On Android:** After you sign in, the browser redirects back to OpenSASE via the `opensase://reauth` deep link.
   - **On Windows or Linux:** After you sign in, the browser redirects to OpenSASE's local callback on your computer.
4. Wait for the confirmation message **`Signed in`** in the OpenSASE app. OpenSASE updates your device's policy snapshot with the new sign-in timestamp automatically.
5. Open the protected app or website again.

## Check that it works

- The step-up banner disappears from the **Home** tab and the app shows **`Signed in`**.
- The **Policy version** on the **Home** tab increments.
- The protected app or website opens normally.

## If something goes wrong

- **`Sign-in did not match this device's user`:** You signed in to the identity provider with a different account than the user who owns this device. Sign out of the wrong account in your browser, tap **Sign in** on the banner again, and sign in with your own company account.
- **Sign-in link expired:** The identity provider sign-in link is valid for 10 minutes. Tap **Sign in** on the banner again to get a fresh link.
- **The app returns an error before opening the browser:** Your organization may not have OIDC or SAML configured, or this device has no owning user. Contact your administrator.
- **The app still asks you to sign in again later:** This is expected once the rule's freshness window (between 5 minutes and 30 days) expires. Repeat the steps above.

## Related

- [How to enroll with your company account](enroll-with-your-company-account.md)
- [ADR-0048: Step-up authentication](../adr/0048-step-up-auth.md)
