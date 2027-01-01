# SENTINEL-X architecture

SENTINEL-X is being developed as a centralized security operations platform for company-owned websites, endpoints, servers, and network infrastructure. Each source must be explicitly integrated and authorized; the dashboard does not magically inspect unrelated systems.

## Current service layout

```text
Company-owned website
   └── small page-view integration
          │ HTTPS + registered site token + exact Origin check
          ▼
Python HTTP service (server.py)
   ├── Account authentication (backend/auth_store.py)
   ├── Website telemetry API (backend/telemetry.py)
   ├── Existing sample rule engine (backend/engine.py)
   ├── Existing endpoint summary API
   └── PostgreSQL on hosted deployment / SQLite locally
          │
          ▼
Website Monitoring dashboard + Security Operations dashboard
```

## Website monitoring foundation

An authenticated user registers a website by its origin (for example, `https://portal.example.com`). SENTINEL-X creates a site identifier and a browser integration token. The user adds the generated snippet to pages on that website.

The first browser integration sends page-view events only. The server records:
- Public IP address observed by the receiving service
- Browser user-agent string (bounded)
- Inferred device category, operating system, and browser
- Page path, referrer, and UTC timestamp

The collector checks the registered site token and exact browser Origin, applies a basic per-site/per-IP rate limit, limits request size, and stores events under the website owner's account. Dashboard queries are owner-scoped. Website events are deleted after 30 days during subsequent ingestion.

The browser token is a publishable site identifier, not a secret. It must not authorize privileged actions. Login success/failure events must be sent later by a trusted website backend integration, not fabricated by browser JavaScript. IP-based location is not enabled in this first implementation; IP addresses do not establish a person's identity or precise location.

## Other integrations and current limitations

- The existing optional Windows companion performs a consent-based, read-only snapshot of Windows Firewall and Microsoft Defender real-time protection. It is not a continuous endpoint agent or EDR.
- Server monitoring, network-device integrations, trusted login-event ingestion, IP geolocation, automated containment, and cross-platform endpoint agents are not implemented yet.
- The existing scenario engine accepts sample events. Its simulated scenarios and counters must not be interpreted as real threat intelligence.
- The existing dashboard still contains older demonstration metrics and shared demo incident data. Per-account isolation for those older incident/event/endpoint tables has not yet been completed. The new website telemetry tables and APIs are owner-scoped.
- Do not deploy this prototype as a production security platform without a security review, robust tenant isolation across every feature, durable backups, key rotation/revocation, stronger abuse controls, monitoring, and a documented privacy/retention policy.

## Main components

- `index.html`: existing Security Operations dashboard.
- `website-monitor.html`: website registration and live visitor-event view.
- `server.py`: HTTP API, authentication gates, origin checks, and static-page allowlist.
- `backend/telemetry.py`: website registration, event validation, device/browser inference, and owner-scoped analytics.
- `backend/auth_store.py`: account credentials and sessions.
- `backend/storage.py`: existing incidents, audit records, and endpoint summaries.
- `backend/engine.py`: educational sample detection rules.
- `endpoint_app.cpp`: optional consent-based Windows status checker.
