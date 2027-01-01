# Website security-event integration

SENTINEL-X accepts browser page views with the publishable site token and login outcomes only from a trusted website backend.

## 1. Register the website

Sign in to SENTINEL-X, open **Website monitoring**, and register the exact HTTPS origin. The one-time response contains two credentials:

- `sx_site_...`: publishable browser identifier. It can collect page views only.
- `sx_server_...`: secret backend credential. Store it in your website host's environment settings (for example, `SENTINEL_X_SERVER_TOKEN`). Never put it in HTML, browser JavaScript, mobile apps, source control, or a public issue.

If the server token is lost, disconnect and register the site again to rotate both credentials.

## 2. Report login outcomes from the website backend

Call `POST /api/website-auth-events` after the website's own authentication system has definitively decided whether a login succeeded or failed.

Example request body:

```json
{
  "event_type": "login_failure",
  "account_ref": "opaque-internal-account-reference",
  "visitor_ip": "203.0.113.25"
}
```

Send `Authorization: Bearer $SENTINEL_X_SERVER_TOKEN` and `Content-Type: application/json`. The visitor IP must be the address observed by your trusted web server/proxy, not the SENTINEL-X server's outbound address. Configure your web framework's trusted-proxy settings correctly before using forwarded client IP headers.

Allowed event types are `login_success` and `login_failure`. `account_ref` should be a pseudonymous, non-reversible internal reference; SENTINEL-X stores only an HMAC digest. Never send passwords, password hashes, session cookies, access tokens, email addresses, names, or other raw account details.

Example Node.js helper (adapt it to your actual framework and authentication flow):

```js
async function reportLogin(eventType, request, opaqueAccountRef) {
  await fetch(process.env.SENTINEL_X_URL + "/api/website-auth-events", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Authorization": "Bearer " + process.env.SENTINEL_X_SERVER_TOKEN,
      "User-Agent": request.headers["user-agent"] || ""
    },
    body: JSON.stringify({
      event_type: eventType,
      account_ref: opaqueAccountRef,
      visitor_ip: request.ip
    })
  });
}

// Call only after your own authentication code determines the outcome:
// await reportLogin("login_success", request, opaqueAccountRef);
// await reportLogin("login_failure", request, opaqueAccountRef);
```

Do not block or delay the website's authentication decision if telemetry is temporarily unavailable. Treat reporting as best-effort and log delivery failures on your server.

## 3. Suspicious activity rules

The current detector creates:
- A high-severity alert after at least five failed login events from one IP for one site in ten minutes.
- A medium-severity alert when a successful login follows recent failures from that IP.

These are risk signals, not proof of compromise. They are not a substitute for per-account throttling, MFA, credential-stuffing protection, or your website's own security controls.

## 4. Approximate IP location

SENTINEL-X does not send visitor IP addresses to an external geolocation API. To enable approximate country/region/city enrichment, configure an offline MaxMind GeoLite2 City database file and set the Render environment variable:

`SENTINEL_GEOIP_DB_PATH=/absolute/path/to/GeoLite2-City.mmdb`

The database must be lawfully obtained and kept updated. Without a configured readable database, location is displayed as **Not configured**. Private, loopback, and unknown addresses are not geolocated. Location is approximate and must not be treated as a person's exact location.

## 5. IP block recommendations

Five failed logins create a one-hour block recommendation. An administrator can approve or reject it in the dashboard. Approval is recorded for audit only: no firewall or WAF provider is currently connected, so **approval does not block traffic**.

Actual enforcement requires a separately configured provider integration (such as Cloudflare WAF or AWS WAF), scoped credentials, allowlists, expiry handling, audit logging, and an emergency unblock path. Do not describe the current recommendation workflow as automatic IP blocking.

## Data retention

Website events and alerts are retained for up to 30 days. Login event records contain a hashed account reference, not the raw identifier. Ensure your website's privacy notice and internal policy explain this collection to affected users.
