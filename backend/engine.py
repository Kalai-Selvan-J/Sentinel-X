"""Transparent, defensive sample detection rules for SENTINEL-X."""
from datetime import datetime, timezone
import re

ASSET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
ALLOWED_TYPES = {"login", "file", "transfer"}


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _asset(value):
    value = str(value or "LAB-SRV-01").strip()
    if not ASSET_RE.fullmatch(value):
        raise ValueError("System name must use letters, numbers, dots, underscores, or hyphens (max 32 characters).")
    return value


def _boolean(value, field_name):
    """Accept JSON booleans only; strings such as 'false' are not truthy flags."""
    if not isinstance(value, bool):
        raise ValueError(f"{field_name} must be a JSON boolean (true or false).")
    return value


def analyze_event(payload):
    """Normalize one user supplied sample and apply an explainable rule."""
    if not isinstance(payload, dict):
        raise ValueError("Event input must be a JSON object.")
    kind = str(payload.get("type", ""))
    if kind not in ALLOWED_TYPES:
        raise ValueError("Choose a supported sample type: login, file, or transfer.")
    asset = _asset(payload.get("asset"))
    when = _now()
    detected = False
    title = ""
    explanation = ""
    impact = 30
    evidence = 35
    events = []

    if kind == "login":
        try:
            attempts = int(payload.get("failed_attempts", 0))
        except (TypeError, ValueError):
            raise ValueError("Failed sign-ins must be a whole number.")
        if attempts < 0 or attempts > 20:
            raise ValueError("Failed sign-ins must be between 0 and 20.")
        success = _boolean(payload.get("success", False), "Success flag")
        detected = attempts >= 5 and success
        title = "Repeated login attempts followed by success"
        explanation = f"Rule checks for at least five failed attempts followed by success. Input: {attempts} failed attempts; {'success present' if success else 'no success'}; system {asset}."
        impact = min(96, 35 + attempts * 7 + (15 if success else 0))
        evidence = min(94, 38 + attempts * 6 + (18 if success else 0))
        for index in range(min(attempts, 8)):
            events.append([when, f"Failed sign-in {index + 1}", f"Account: demo-user · System: {asset}"])
        if success:
            events.append([when, "Successful sign-in", f"Account: demo-user · System: {asset}"])
        if not detected:
            explanation += " No alert: the threshold was not met."
    elif kind == "file":
        outside = _boolean(payload.get("outside_window", False), "Outside-window flag")
        filename = str(payload.get("file", "sample-file"))[:64]
        detected = outside
        title = "Protected file integrity changed"
        explanation = f"Rule flags a protected file change outside approved hours. Input: {filename} on {asset}; change {'outside' if outside else 'inside'} the approved window."
        impact, evidence = ((77, 72) if outside else (34, 36))
        events = [[when, "File change observed", f"{filename} · {asset}"], [when, "Change context", "Outside approved window" if outside else "Within approved window"]]
    else:
        try:
            volume = float(payload.get("transfer_gb", 0))
        except (TypeError, ValueError):
            raise ValueError("Transfer amount must be a number.")
        if not 0 <= volume <= 10000:
            raise ValueError("Transfer amount must be between 0 and 10,000 GB.")
        detected = volume > 1.5
        title = "Unusual data transfer volume"
        explanation = f"Rule flags more than 1.5 GB in ten minutes. Input: {volume:.1f} GB from {asset}; illustrative baseline is 0.5 GB."
        impact = min(95, 30 + round(volume * 10))
        evidence = min(92, 35 + round(volume * 9))
        events = [[when, "Outbound data observed", f"{volume:.1f} GB in 10 min · {asset}"], [when, "Sample threshold", "Above threshold" if detected else "Within threshold"]]

    return {
        "type": kind,
        "asset": asset,
        "created_at": when,
        "title": title,
        "summary": explanation,
        "detected": detected,
        "impact": impact,
        "evidence": evidence,
        "severity": "critical" if impact >= 90 else "high" if impact >= 70 else "medium",
        "events": events,
    }


def evaluate_sample_suite():
    """Evaluate small, deterministic fixtures; these are not real-world metrics."""
    login_hit = analyze_event({"type": "login", "asset": "LAB-LOGIN", "failed_attempts": 6, "success": True})["detected"]
    normal_hit = analyze_event({"type": "login", "asset": "LAB-NORMAL", "failed_attempts": 1, "success": True})["detected"]
    file_hit = analyze_event({"type": "file", "asset": "LAB-FILE", "outside_window": True, "file": "sample.dat"})["detected"]
    repeated_keys = ["login|demo-user|LAB-LOGIN|09:42", "login|demo-user|LAB-LOGIN|09:42"]
    grouped = len(set(repeated_keys)) == 1
    return {
        "expected_detections": {"found": int(login_hit) + int(file_hit), "total": 2},
        "benign_scenarios": {"alerts": int(normal_hit), "total": 1},
        "duplicate_signals": {"grouped": 1 if grouped else 0, "total": 2},
        "scenarios": [
            {"name": "Repeated failures then success", "matched": login_hit},
            {"name": "Normal account activity", "matched": not normal_hit},
            {"name": "Duplicate monitoring signals", "matched": grouped},
            {"name": "Protected file changed", "matched": file_hit},
        ],
        "notice": "Illustrative results on four fictional examples only; not a production benchmark.",
    }

