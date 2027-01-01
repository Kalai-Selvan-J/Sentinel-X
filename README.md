# SENTINEL-X prototype

## Accounts

Sign up and sign in at the SENTINEL-X account page. Passwords are stored as salted hashes. The prototype has no email verification, password reset, multi-factor sign-in, or per-account workspace separation; users share sample dashboard data. Use a unique password and fictional information only.

The Render Blueprint uses PostgreSQL for account and session records. The free Render database expires after 30 days.

## Website monitoring (new foundation)

Open **Website monitoring** from the main dashboard. Register a website that you own or are authorized to administer by entering its name and origin (for example, `https://portal.example.com`). SENTINEL-X generates a small browser integration snippet. Add it to pages on that site to send page-view events to the central dashboard.

The first integration records the public IP observed by SENTINEL-X, browser user-agent, inferred device category, operating system and browser, page path, referrer, and UTC time. Data is separated by the account that registered the site and retained for up to 30 days. The collector checks the registered origin and site token and applies a basic rate limit.

The generated browser token is a **publishable site identifier, not a secret**. Do not use it for privileged API actions. This first browser integration records page views only; it does not prove a person's identity, capture precise location, or collect login outcomes. Login events require a future trusted server-side integration. IP geolocation, server monitoring, network-device integrations, and continuous endpoint monitoring are not implemented in this release.

## Start the app

1. Make sure Python 3 is installed.
2. Double-click `start.bat`.
3. Keep the black console window open. It starts the local service and opens the dashboard in your browser.
4. To stop it, return to that console and press Ctrl+C.

The app uses only Python's built-in libraries. It does not need `pip install` or an internet connection. Its database is created in `data/sentinel.db` and keeps incidents, events, analyst notes, and actions between runs.

## Examiner demo

1. Use Overview to show the connected signal flow and live local activity chart.
2. Open Scenario Builder in the sidebar.
3. Choose a sample event, change its values, and select Analyze sample event.
4. If a rule triggers, SENTINEL-X saves an incident locally. Open Alert queue to review the timeline, add a note, mark it benign, escalate it, or resolve it.
5. Use Detection lab to run the fixed sample scenarios.

## Software Security Lab

1. Start the app with `start.bat` and open Software Security Lab from the sidebar.
2. Choose a project folder, or run the built-in fictional sample scan first.
3. Review each potential finding, its file and line, why it matched, and the suggested fix.

The browser reads selected text files and sends their contents to the SENTINEL-X server for analysis. When you run `start.bat`, that server is on your own laptop; when you use a hosted deployment, the selected file contents are sent to that hosted server. The server does not save submitted source contents as project files, but the contents leave your device during the request. Do not scan confidential, private, or credential-bearing code on a hosted demo. The scanner does not execute project code or install packages. It applies explainable pattern checks for possible secrets, risky settings, dependency version drift, CI workflow permissions and action pins, token verification, object authorization review, possible server-side requests, dynamic execution, prompt/tool workflow patterns, and detailed exception output. The scan is a heuristic aid: inspect the code yourself, and do not treat a clean result as proof of security.

## Optional Windows laptop app

Open **Endpoint checks** on the online dashboard and select **Download for Windows**. This downloads the Windows 10/11 (64-bit, x64) ZIP from the same hosted website. On Windows, right-click the ZIP and choose **Extract All**, open the extracted folder, and read `README-WINDOWS.txt` and `RELEASE-INFO.txt` before running `SENTINEL-X-Endpoint-Check.exe`. The package also includes the matching C++ source (`SENTINEL-X-Endpoint-Check.cpp`) and `SHA256SUMS.txt` so the executable can be inspected and its SHA-256 hash checked. Read the companion's on-screen privacy notice. Type `YES` only if you agree; otherwise the app cancels without running the check or sending a report. If you agree, enter a device label and the demo access key when prompted. The companion submits one report over HTTPS. It does not require installation or administrator access.

**Before running it:** the executable is unsigned, so Windows may show an unknown-publisher warning. This is an educational prototype, not antivirus or endpoint-protection software. Review `endpoint_app.cpp` in this repository and run the executable only if you trust the source. Do not run it on a work- or school-managed device without the owner's/administrator's approval.

The C++ app reads only Windows Firewall profile status and Microsoft Defender real-time protection status. It sends those two results, the chosen label, and the Windows release to the primary SENTINEL-X website at https://secure-scope-demo.onrender.com. It does not collect files, user/computer names, IP addresses, browsing history, or running apps, and it does not change settings. `Unknown` means Windows did not provide a usable result. This is an educational check, not a full audit or production endpoint protection tool. Reports are stored on the online demo and may be visible to other people using the same demo access key; the free service may reset its data after a restart. The executable is unsigned; its C++ source is public in this repository for review.

## Safety and scope

This is a defensive demonstration. When started with `start.bat`, the service binds only to `127.0.0.1` on your own computer. For online hosting, see [DEPLOYMENT.md](DEPLOYMENT.md). The optional Windows companion sends only the disclosed, read-only security summary after affirmative consent. It does not scan networks or perform automatic containment. Scores and scenario results are illustrative, not validated security predictions.


## Developer tests

Run the unit tests from the repository folder:

```bash
python -m unittest discover -s tests -v
```

GitHub Actions runs the unit and PostgreSQL integration tests for changes targeting `main`. The regression tests cover strict JSON boolean validation and safe removal of custom incidents while preserving detached event history. These tests are not a penetration test or a production-readiness certification.
