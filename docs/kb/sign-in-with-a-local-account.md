# How to sign in with a local account

Set up your OpenSASE local account with a password and an authenticator app, sign in to the portal, and enrol a device if your administrator enabled it.

**Who:** End user or tenant administrator
**Before you start:**

- Install a TOTP authenticator app on your phone (any standard RFC 6238 authenticator app).
- Get your one-time **setup link** from your administrator. The link works once and expires after 72 hours.
- To enrol a device, install the OpenSASE app ([Android](install-the-android-app.md), [Windows](install-the-windows-client.md), or [Linux](install-the-linux-client.md)) and ask your administrator for the **Control Plane URL** (with `#sha256=...`) and your **Organization ID** (tenant ID).

## Steps

### Set up your password and authenticator

1. Open the setup link your administrator sent you.
2. Scan the QR code with your authenticator app, or type the secret key shown on the page into the app by hand.
3. Choose a password:
   - 12 to 128 characters.
   - Must not be your email address.
4. Enter the 6-digit code shown by your authenticator app and submit.

Once setup succeeds, the setup link stops working.

### Sign in to the admin portal

You can sign in to the portal if your administrator assigned you a portal role (`viewer`, `policy-editor`, or `admin`).

1. Open the OpenSASE admin portal login page.
2. Choose **Local account**.
3. Enter your **Tenant ID**, **Email**, **Password**, and the current 6-digit **Code** from your authenticator app.
4. Click **Sign in**.

Portal sessions last 1 hour. If your administrator restricted your account to specific networks or countries, you can use the portal only from those locations.

### Enrol a device from the app

You can enrol a device with a local account only if your administrator turned on **Can enrol devices** for your account. Portal network and country limits do not apply to devices.

1. Open the **OpenSASE** app and expand **Sign in with your organization**.
2. Enter the **Control Plane URL** (including `#sha256=...`) and your **Organization ID**.
3. Tap or click **Sign in**.
4. Your browser opens a sign-in page served by the Control Plane. Enter your **Email**, **Password**, and the 6-digit **Code** from your authenticator app, then click **Sign in**.
   - If your organisation also uses OIDC or SAML, the page includes a link to **Use your company account instead**.
5. The browser redirects back to the OpenSASE app and finishes enrolling your device.

If a policy requires a recent sign-in for a sensitive app (step-up re-authentication), the app opens the same sign-in page so you can enter your email, password, and authenticator code again.

### If you lose your phone or forget your password

Ask your administrator to reset your local account. A reset clears your old password and authenticator, signs out any open portal sessions, and gives you a new one-time setup link so you can set a new password and pair a new phone.

## Check that it works

- **Portal:** The portal opens with your assigned role.
- **App:** The app moves from **Enroll this device** to the **Home** screen and connects when you tap or click the power button.

## If something goes wrong

- **`this setup link is not valid any more`:** The setup link was already used, expired after 72 hours, or your account was reset. Ask your administrator for a new setup link.
- **`sign-in failed`:**
  - Check your tenant ID, email, password, and 6-digit code.
  - Five wrong passwords or codes in a row lock your account for 15 minutes. Wait 15 minutes and try again, or ask your administrator to reset it.
  - Make sure automatic date and time is enabled on your phone; authenticator codes depend on the clock.
  - Each 6-digit code works only once. If you just used a code, wait up to 30 seconds for the next one.
  - For the portal, check whether your administrator limited your account to specific networks or countries.
  - For device enrolment, check with your administrator that **Can enrol devices** is enabled for your account.

## Related

- [How to create and manage local users](create-local-users.md)
- [How to enroll with your company account](enroll-with-your-company-account.md)
- [What to do when the app asks you to sign in again](sign-in-again-to-open-an-app.md)
