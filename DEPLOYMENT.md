# Put SENTINEL-X online

This project is prepared for a Render web service using `render.yaml`.

## Before publishing

- This Sentinel-X repository is **public**, so anyone can view its source code. Do not commit passwords, access keys, `data/sentinel.db`, or real credentials. Change the repository visibility in GitHub settings first if you want the source to be private.
- The hosted site is reachable by anyone who has its web address. The API asks for the demo access key configured during setup. Share that key separately with your examiners or teammates.
- The Software Security Lab sends selected file text to the same hosted server for analysis. The server does not save submitted source contents as project files, but the contents leave the user's device during the request. Do not scan private, confidential, or credential-bearing code on the public demo.
- The optional Windows companion submits only a chosen label, Windows release, Firewall status, and Microsoft Defender status after the user types `YES`. Anyone with the shared demo key can view submitted reports. Do not use it for sensitive or managed work devices without your organization's approval.
- The Windows executable is unsigned. Its C++ source is published in this repository so people can review it before running; Windows may show a publisher warning for an unsigned download.
- Dashboard incidents, events, notes, audit records, and endpoint reports now use the configured PostgreSQL database when DATABASE_URL is present; local runs continue to use SQLite. The Blueprint currently creates a free database, which has provider-specific lifetime and capacity limits. Verify the database plan and backup/retention policy in Render before storing anything important. This remains a demonstration, not production storage.

## Deploy

1. Sign in to Render and choose **New → Blueprint**.
2. Connect the private GitHub repository that contains this project. Render reads `render.yaml` and prepares the web service.
3. When asked for `SENTINEL_ACCESS_KEY`, enter a long, unique demo passphrase. Do not put it in project files or GitHub.
4. Start the deployment. When Render marks the service live, open its `onrender.com` address.
5. Open the main dashboard. The first API action asks for the demo access key. Enter the same passphrase. The browser remembers it for that tab session.

The account session protects dashboard API actions. The endpoint companion uses SENTINEL_ACCESS_KEY as a separate bearer key. Accounts currently share the same demonstration workspace; this is not per-account data isolation. The pages themselves are public, and the service is a hackathon demo with fictional data—not a production security platform.
