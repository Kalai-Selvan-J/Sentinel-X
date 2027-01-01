# SENTINEL-X AI Command Assistant

The authenticated `/ai-assistant.html` workspace provides an initial assistant workflow for organising the existing workspace snapshot and preparing account emails.

## Delivery modes

- **Both (default):** routine summaries can be sent without a second approval; security-review messages remain pending until the signed-in account owner approves them.
- **Approval only:** every email requires an explicit approval action.
- **Automatic only:** routine summaries may be sent without an additional approval action.

The first release sends only to the email address of the signed-in SENTINEL-X account. It does not send bulk messages or accept arbitrary recipient addresses. It does not yet send notifications to visitors of monitored websites because the current website telemetry integration does not maintain a verified, consented contact list for those visitors.

The routine summary is sent when the account owner presses **Generate & send routine summary**. This first release does not run a background schedule. Scheduled delivery and event-triggered notifications require a separate worker/cron process and notification preferences.

## AI provider

Without an API key, the assistant uses deterministic local rules to count and summarise workspace alerts. The page labels this as **Local rules-based assistant**; it is not a generative model.

To enable generative email wording, configure these Render environment variables:

- `OPENAI_API_KEY`: secret API key; add directly in Render, never commit it or paste it into chat.
- `OPENAI_MODEL`: optional model name; defaults to `gpt-4.1-mini`.

Only aggregate counts (total alerts, open alerts, severity counts, and the events counter) are sent to the configured AI provider. Individual alert titles, descriptions, IP addresses, account identifiers, passwords, cookies, and reset tokens are not sent to the model. If the provider is unavailable, the assistant falls back to local rules.

## Email transport

Email delivery reuses the SMTP transport used by account recovery. Configure the existing Render variables:

- `APP_BASE_URL=https://sentinel-x-demo-2r51.onrender.com`
- `SMTP_HOST`
- `SMTP_PORT` (587 for STARTTLS or 465 for implicit TLS)
- `SMTP_USERNAME`
- `SMTP_PASSWORD` (provider-issued app password or SMTP credential)
- `SMTP_FROM` (verified sender address)

Never commit email credentials or paste them into chat. SMTP must be configured before any message can be delivered. This also enables the existing password-recovery email flow.

## Safety and limitations

- Passwords, session cookies, password-reset tokens and raw credentials are never passed to the assistant.
- Email recipient is restricted to the signed-in account email in this release.
- AI-generated text is a draft, not a verified security finding. Review important messages before sending.
- Workspace incidents may include seeded demonstration data. Emails explicitly warn that sample entries are not verified live incidents.
- The assistant does not block IP addresses, change account settings, or perform endpoint actions.
- Drafts are stored per account with pending/sent status. SMTP delivery failures leave the draft pending so the user can retry after configuration is fixed.
