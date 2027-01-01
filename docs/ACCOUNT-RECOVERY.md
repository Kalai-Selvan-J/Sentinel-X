# SENTINEL-X account recovery setup

The account page supports password reset by email and authenticated password changes. The reset email is sent only when SMTP is configured. Until then, the API returns a clear configuration message rather than pretending that a recovery email was sent.

## Render environment variables

Open the existing `sentinel-x-demo` service in Render, then **Environment**. Add these values as environment variables (do not commit them to GitHub):

| Variable | Value |
| --- | --- |
| `APP_BASE_URL` | `https://sentinel-x-demo-2r51.onrender.com` |
| `SMTP_HOST` | Your email provider's SMTP host (Gmail: `smtp.gmail.com`) |
| `SMTP_PORT` | `587` (STARTTLS) or `465` (implicit TLS) |
| `SMTP_USERNAME` | The mailbox address used to send recovery mail |
| `SMTP_PASSWORD` | A provider-issued app password or SMTP credential |
| `SMTP_FROM` | A verified sender address, usually the same mailbox |

Save the environment and let Render redeploy the existing service. Do not create a new Render service.

### Gmail sender setup

If using Gmail, enable 2-Step Verification on the sending mailbox and create an **App Password** from Google Account security settings, if the account/Workspace administrator allows it. Use that app password as `SMTP_PASSWORD`; do not use the normal mailbox password. If App Passwords are unavailable, use an SMTP provider supported by your account instead.

Never send SMTP credentials, app passwords, reset links, or account passwords in a chat or commit them to the repository. Enter them only in Render's Environment settings.

## Recovery behavior

- Reset requests return the same message whether or not an account exists, to reduce account enumeration.
- Reset links expire after 30 minutes and are single-use.
- Only a hash of each reset token is stored in the database.
- A successful reset revokes all existing sessions.
- Changing a password requires the current password and also revokes other sessions; the current browser receives a fresh session.
- Passwords must be at least 12 characters.
- Recovery requests are rate-limited per source IP in the running server process.

## Testing

1. Confirm the account email can receive messages.
2. Request a reset from the sign-in page.
3. Open the link from the email within 30 minutes and set a new password.
4. Sign in with the new password.
5. Sign in and use **Change password** in the dashboard top bar to test the authenticated flow.

The project is a student prototype. Email delivery depends on the SMTP provider and its account policies; test delivery before relying on recovery.
