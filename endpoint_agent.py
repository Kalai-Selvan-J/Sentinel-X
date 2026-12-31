"""Opt-in, read-only Windows security summary sender for SENTINEL-X."""
import getpass
import json
import platform
import subprocess
import sys
import urllib.error
import urllib.request


REPORT_URL = "https://secure-scope-demo.onrender.com/api/endpoints/report"
TIMEOUT_SECONDS = 12


def _powershell_json(script):
    """Run a fixed, read-only Windows query; never interpolate user input."""
    executable = "powershell.exe"
    result = subprocess.run(
        [executable, "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, timeout=TIMEOUT_SECONDS, check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if result.returncode != 0 or not result.stdout.strip():
        return None
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        return None


def collect_checks():
    firewall_rows = _powershell_json(
        "Get-NetFirewallProfile | Select-Object Name, Enabled | ConvertTo-Json -Compress"
    )
    if isinstance(firewall_rows, dict):
        firewall_rows = [firewall_rows]
    firewall_states = [row.get("Enabled") for row in firewall_rows or [] if isinstance(row, dict)]
    if len(firewall_states) >= 3 and all(value is True for value in firewall_states):
        firewall = "enabled"
    elif any(value is False for value in firewall_states):
        firewall = "disabled"
    else:
        firewall = "unknown"

    defender = _powershell_json(
        "Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled | ConvertTo-Json -Compress"
    )
    defender_values = [
        defender.get("AMServiceEnabled"), defender.get("AntivirusEnabled"),
        defender.get("RealTimeProtectionEnabled"),
    ] if isinstance(defender, dict) else []
    if len(defender_values) == 3 and all(value is True for value in defender_values):
        defender_status = "enabled"
    elif any(value is False for value in defender_values):
        defender_status = "disabled"
    else:
        defender_status = "unknown"

    return {"firewall": firewall, "microsoft_defender": defender_status}


def main():
    if sys.platform != "win32":
        print("This first SENTINEL-X companion is for Windows only.")
        return 1

    print("SENTINEL-X optional laptop check")
    print("It will read only Windows Firewall profile status and Microsoft Defender real-time protection status.")
    print("It will send those two results, your chosen device label, and Windows version to:")
    print("  https://secure-scope-demo.onrender.com")
    print("It will NOT collect files, usernames, computer name, IP address, browsing history, or running apps.")
    print("This check makes no changes to Windows. Results are stored on the SENTINEL-X demo server.")
    if input("Type YES to consent and continue: ").strip() != "YES":
        print("No check was run and no information was sent.")
        return 0

    label = input("Choose a device label (for example, My laptop): ").strip()
    if not label or len(label) > 32 or any(not (ch.isalnum() or ch in " _.-") for ch in label) or not label[0].isalnum():
        print("Use 1–32 letters, numbers, spaces, dots, underscores, or hyphens; start with a letter or number.")
        return 1

    access_key = getpass.getpass("Enter the demo access key supplied by the project owner: ").strip()
    if not access_key:
        print("No access key entered; nothing was sent.")
        return 1

    try:
        checks = collect_checks()
        payload = {
            "label": label,
            "platform": "Windows",
            "os_version": platform.release(),
            "checks": checks,
        }
        request = urllib.request.Request(
            REPORT_URL,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + access_key},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            result = json.loads(response.read(8192).decode("utf-8"))
        print("\nReport sent successfully.")
        print(f"Windows Firewall: {checks['firewall']}")
        print(f"Microsoft Defender: {checks['microsoft_defender']}")
        print("Open the Endpoint Checks section of the dashboard to view this report.")
        return 0
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            print("The access key was not accepted. Nothing was recorded.")
        else:
            print(f"The server returned HTTP {exc.code}. No report was confirmed.")
        return 1
    except (urllib.error.URLError, TimeoutError, OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        print(f"Could not complete the report: {exc}")
        return 1
    finally:
        if sys.stdin.isatty():
            input("\\nPress Enter to close this window...")


if __name__ == "__main__":
    raise SystemExit(main())
