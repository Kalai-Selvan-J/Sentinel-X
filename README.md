# SENTINEL-X

**A student-built defensive cybersecurity prototype for website telemetry, alert investigation, software checks, and consent-based Windows security reporting.**

[![Tests](https://github.com/Kalai-Selvan-J/Sentinel-X/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/Kalai-Selvan-J/Sentinel-X/actions/workflows/tests.yml)
[![Latest commit](https://img.shields.io/github/last-commit/Kalai-Selvan-J/Sentinel-X)](https://github.com/Kalai-Selvan-J/Sentinel-X/commits/main)
[![License](https://img.shields.io/badge/license-not%20specified-lightgrey)](#project-status)

**Live project:** https://secure-scope-demo.onrender.com  
**Project overview:** https://secure-scope-demo.onrender.com/showcase.html  
**Source code:** https://github.com/Kalai-Selvan-J/Sentinel-X

> SENTINEL-X is an educational prototype, not a production SIEM, antivirus, EDR, or automated response platform. The project documents what is implemented and what remains limited.

## What it does

SENTINEL-X brings several defensive security workflows into one web workspace:

- **Security Operations Dashboard** — review sample alerts, incident timelines, analyst notes, scenario results, and incident actions.
- **Website Intelligence** — register a website you own or are authorised to administer, add a browser integration, and review page-view activity.
- **Global IP Map** — display approximate locations for eligible public IP addresses when an offline GeoLite2 City database is configured.
- **Software Security Lab** — run explainable pattern-based checks on selected text files and review potential findings with file and line context.
- **Windows Endpoint Check** — optionally submit a one-time, consent-based, read-only snapshot of Windows Firewall and Microsoft Defender real-time protection status.

## AI Command Assistant

The authenticated workspace includes an initial assistant for organising workspace summaries and preparing account email notifications. Routine summaries can use automatic delivery; security-review emails require approval. Generative wording is optional and requires a separately configured AI API key. See [AI-ASSISTANT.md](docs/AI-ASSISTANT.md) for setup and limitations.

## Architecture

```text
Authorised website / sample scenarios / optional Windows report
                         |
                         v
              Python HTTP service (server.py)
              |          |             |
           Auth      Telemetry     Sample rule engine
              |          |             |
              +----------+-------------+
                         |
              SQLite (local) / PostgreSQL (hosted)
                         |
                         v
             SENTINEL-X web dashboards
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for components and data flow.

## Technology

- **Backend:** Python 3 standard-library HTTP server
- **Frontend:** HTML, CSS, and JavaScript
- **Database:** SQLite locally; PostgreSQL when `DATABASE_URL` is configured
- **Windows companion:** C++ (optional, x64)
- **Testing:** Python `unittest` and GitHub Actions
- **Hosting:** Render Blueprint

## Run locally

1. Install Python 3.11 or newer.
2. Clone this repository:
   ```bash
   git clone https://github.com/Kalai-Selvan-J/Sentinel-X.git
   cd Sentinel-X
   ```
3. Start the app:
   - Windows: double-click `start.bat`, or run `python server.py` in a terminal.
   - Keep the terminal open while using the local dashboard.
4. Open http://127.0.0.1:8000 in your browser.
5. Stop the server with `Ctrl+C`.

The application uses Python's built-in libraries for its core local workflow. Optional hosted/database and GeoIP features use packages listed in [requirements.txt](requirements.txt).

## Try the demonstration

1. Open the [project overview](https://secure-scope-demo.onrender.com/showcase.html) and select **Open workspace**.
2. Create a demo account using fictional information and a unique password. Do not reuse a personal password.
3. Explore the Operations dashboard and run a sample scenario.
4. Open **Website monitoring** and register a website you own or are authorised to test.
5. Use the documented [test website flow](docs/TEST-WEBSITE.md) to generate clearly labelled simulated login events.
6. Review Website Intelligence and the Global IP Map. Map locations require optional offline GeoLite2 City data.

The hosted demonstration may sleep or reset data under the provider's free-tier limits. It is not intended for confidential information.

## Tests

Run the test suite from the repository root:

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

GitHub Actions runs unit and PostgreSQL integration tests for pushes and pull requests targeting `main`. The tests cover selected validation, storage, telemetry, and regression behavior; they are not a penetration test or security certification.

## Privacy and security boundaries

- Website page-view telemetry records the public IP observed by the server, bounded user-agent information, inferred device/browser details, page path, referrer, and UTC timestamp. Website telemetry is associated with the account that registered the site and retained for up to 30 days.
- The browser site token is a **publishable site identifier**, not a secret. Privileged login telemetry uses a separate server-side credential and must never be embedded in browser JavaScript.
- The bundled test website generates **simulated** login outcomes. These are not real user authentication events.
- IP geolocation is approximate. Private/loopback addresses are not mapped; a local GeoLite2 City database is optional.
- Block recommendations require human review. SENTINEL-X does not automatically enforce firewall or WAF blocks.
- The Software Security Lab uses heuristic pattern checks. It does not execute submitted code, and a clean scan does not prove that a project is secure. Files selected in the browser are sent to the configured SENTINEL-X server for analysis; do not upload confidential or credential-bearing source code to the public demo.
- The optional Windows companion reads only Windows Firewall profile status and Microsoft Defender real-time protection status after affirmative consent. It is a one-time status check, not a continuous endpoint agent or EDR. The current executable is unsigned, so Windows may show an unknown-publisher warning. Review the source and release notes before running it.
- Some older dashboard incident/event/endpoint demo data is shared rather than fully isolated per account. Do not use the hosted demo for sensitive information.

See [DEPLOYMENT.md](DEPLOYMENT.md), [WINDOWS_SECURITY_AUDIT.md](WINDOWS_SECURITY_AUDIT.md), and [docs/WINDOWS-CODE-SIGNING.md](docs/WINDOWS-CODE-SIGNING.md) for deployment and release notes.

## Project status

This is an evolving student project. The repository includes automated regression tests and a documented architecture, but production use would require a full security review, complete tenant isolation, robust account recovery/MFA, key rotation, durable backups, privacy/retention controls, and operational monitoring.

## Contact and feedback

For bugs or suggestions, please open a [GitHub issue](https://github.com/Kalai-Selvan-J/Sentinel-X/issues).

---

*Built as a learning project to explore defensive security engineering, backend development, telemetry pipelines, and user-facing investigation workflows.*
