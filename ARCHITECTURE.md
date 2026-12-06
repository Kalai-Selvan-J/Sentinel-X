# SENTINEL-X architecture (beginner guide)

## What changed

The dashboard is now connected to a real local service. The service evaluates inputs, saves events and incidents in SQLite, and returns the current state to the browser.

```text
Scenario Builder / dashboard (HTML, CSS, JavaScript)
                │  JSON requests to localhost
                ▼
Python HTTP service (server.py)
       ├── Rule engine (backend/engine.py)
       └── Storage and audit history (backend/storage.py)
                │
                ▼
        SQLite file (data/sentinel.db)
```

The Software Security Lab is an additional workflow. The browser reads only the folder the presenter selects and sends bounded text content to `POST /api/software-scan` on the local service. `backend/software_scan.py` applies static patterns and returns file locations, explanations, and suggested fixes. It does not write source content to SQLite or execute project files. Only a short scan summary is added to audit history.

The optional Endpoint Checks workflow uses a separate, consent-based Windows companion. The website itself cannot inspect laptop settings. After the user types `YES`, `endpoint_agent.py` reads only Windows Firewall profile status and Microsoft Defender real-time protection status via fixed, read-only PowerShell queries. It sends the selected device label, Windows release, and the two status values over HTTPS to `POST /api/endpoints/report`. `backend/storage.py` validates and stores only those allowlisted fields in SQLite. `GET /api/endpoints` returns up to 50 recent summaries for the dashboard. No files, usernames, computer names, IPs, process lists, or browser data are collected.

- **HTML and CSS** describe and style the pages.
- **JavaScript** reads the form, calls the service, updates the dashboard, and draws the live chart.
- **Python** validates sample input, applies transparent rules, and manages the local API.
- **SQLite** is a small database saved on your laptop. It keeps events, incidents, notes, and audit actions after the browser closes.

## Data path example

A presenter submits six failed sign-ins followed by a successful sign-in. The Python service validates the input, applies the stated rule, saves the event records, creates an incident if the threshold is met, records the decision in the audit table, then sends the incident back to the browser for display.

## API endpoints

- `GET /api/health` — checks that the local service is running.
- `GET /api/state` — returns saved incidents, audit history, and dashboard metrics.
- `POST /api/events` — validates a custom sample event and evaluates it.
- `POST /api/incidents/{id}/actions` — saves a note, escalation, benign decision, or resolution.
- `POST /api/scenarios/evaluate` — runs a repeatable sample scenario set.
- `POST /api/metrics/tick` — advances the simulated activity counter for the live graph.
- `POST /api/reset-custom` — removes custom demo incidents while preserving the original samples.
- `POST /api/software-scan` — scans selected text snippets in memory and returns heuristic findings; source content is not retained.
- `POST /api/endpoints/report` — accepts a small allowlisted security summary from the opt-in Windows companion.
- `GET /api/endpoints` — returns the latest 50 endpoint summaries.

## Language choices

We are using Python and JavaScript because they let us build and explain a complete working prototype quickly. C, C++, and Java are not added just to increase the language count. A later C component would make sense only if we identify and measure a performance bottleneck; a distributed Java or C++ service is outside the current hackathon-sized goal.

## Current limits

Most event sources and scenarios are fictional. The opt-in endpoint report is a narrow real-device snapshot. The hosted demo uses one shared access key rather than individual accounts, so reports must not contain sensitive organizational data. It is not intended for production deployment. The sample thresholds and impact/evidence values are educational examples only.

The repository scanner is also a beginner-scale heuristic prototype. It can miss vulnerabilities and produce false positives. It does not replace dependency audit tools, secret rotation, threat modeling, code review, or authorized security testing.
