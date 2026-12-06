# SENTINEL-X local prototype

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

The scanner checks selected text files in memory on your own laptop. It does not save source contents, execute project code, install packages, or contact external services. It applies explainable pattern checks for possible secrets, risky settings, dependency version drift, CI workflow permissions and action pins, token verification, object authorization review, possible server-side requests, dynamic execution, prompt/tool workflow patterns, and detailed exception output. The scan is a heuristic aid: inspect the code yourself, and do not treat a clean result as proof of security.

## Optional Windows laptop check

The website cannot inspect a laptop by itself. To submit a small, consent-based real-device report:

1. Open **Endpoint checks** in the online dashboard and download both files there: `endpoint_agent.py` and `run_endpoint_check.bat`.
2. Keep both files together and double-click `run_endpoint_check.bat`.
3. Read the notice. Type `YES` only if you agree to run the check, enter a device label, then enter the demo access key supplied by the project owner. The key is hidden while typing and is sent over HTTPS.
4. Return to **Endpoint checks** and refresh the reports.

The companion supports Windows and reads only Windows Firewall profile status and Microsoft Defender real-time protection status. It sends those results, the chosen label, and the Windows release. It does not collect files, user/computer names, IP addresses, browsing history, or running apps, and it does not change settings. It uses built-in Windows PowerShell queries and Python's standard library; no administrator access or package installation is needed. `Unknown` means Windows did not provide a usable result. This is an educational check, not a full audit or production endpoint protection tool. Reports are stored on the online demo and may be visible to other people using the same demo access key; the free service may reset its data after a restart.

## Safety and scope

This is a defensive demonstration. When started with `start.bat`, the service binds only to `127.0.0.1` on your own computer. For online hosting, see [DEPLOYMENT.md](DEPLOYMENT.md). The optional Windows companion sends only the disclosed, read-only security summary after affirmative consent. It does not scan networks or perform automatic containment. Scores and scenario results are illustrative, not validated security predictions.
