"""SQLite persistence for the local SENTINEL-X prototype."""
from datetime import datetime, timezone
from pathlib import Path
import json
import os
import sqlite3

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = Path(os.environ.get("SENTINEL_DATA_DIR", str(ROOT / "data"))) / "sentinel.db"


def _connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _json(value):
    return json.dumps(value, ensure_ascii=False)


def _age(value):
    try:
        seconds = max(0, int((datetime.now(timezone.utc) - datetime.fromisoformat(value)).total_seconds()))
    except (TypeError, ValueError):
        return "recent"
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{seconds // 60} min ago"
    return f"{seconds // 3600} hr ago"


def initialize():
    with _connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS incidents(
          id TEXT PRIMARY KEY, title TEXT NOT NULL, asset TEXT NOT NULL,
          severity TEXT NOT NULL, impact INTEGER NOT NULL, evidence INTEGER NOT NULL,
          summary TEXT NOT NULL, why TEXT NOT NULL, status TEXT NOT NULL,
          events_json TEXT NOT NULL, checks_json TEXT NOT NULL, notes TEXT NOT NULL DEFAULT '',
          signal_count INTEGER NOT NULL, custom INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS events(
          id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, asset TEXT NOT NULL,
          summary TEXT NOT NULL, payload_json TEXT NOT NULL, incident_id TEXT,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit(
          id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL,
          detail TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS endpoint_reports(
          id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT NOT NULL,
          platform TEXT NOT NULL, os_version TEXT NOT NULL,
          checks_json TEXT NOT NULL, created_at TEXT NOT NULL
        );
        """)
        count = db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        if count == 0:
            seeds = [
              ("INC-2048", "Unusual login pattern detected", "FIN-DB-02 · Finance database", "critical", 92, 84, "Successful login followed repeated failures", "Six failed attempts were followed by a successful login from a source not seen for this account. This raises risk; it does not prove compromise.", [["09:41:12", "6 failed sign-ins", "Account: user-17 · Source: 185.***.***.4"], ["09:42:03", "Successful sign-in", "Account: user-17 · Source: 185.***.***.4"], ["09:42:08", "New device fingerprint", "First seen on this account"], ["09:42:11", "Alert created", "Rule: repeated failures followed by success"]], ["Confirm the login with the account owner", "Review recent activity for this account", "Check whether the source is expected"], 4),
              ("INC-2047", "Privileged account outside normal hours", "AWS-CONSOLE · Cloud management", "high", 78, 72, "Admin session began outside usual window", "A privileged account began a session at an unusual time and from a rarely seen region. Verify activity before taking action.", [["08:17:40", "Admin sign-in", "Account: cloud-admin · MFA passed"], ["08:17:42", "New session location", "Region not seen in 30 days"], ["08:18:02", "Alert created", "Rule: privileged access anomaly"]], ["Confirm the change window with cloud team", "Review actions taken in the session", "Verify MFA and device details"], 3),
              ("INC-2046", "Endpoint protection disabled", "ENG-LT-117 · Engineering laptop", "high", 73, 90, "Protection service stopped unexpectedly", "A managed device stopped reporting its endpoint protection service without a matching maintenance record.", [["07:51:08", "Service state changed", "Endpoint protection: stopped"], ["07:51:20", "No maintenance ticket found", "Device: ENG-LT-117"], ["07:52:01", "Alert created", "Rule: protection service stopped"]], ["Ask device owner about maintenance", "Check endpoint health and recent changes", "Escalate if protection stays offline"], 3),
              ("INC-2045", "Unusual data transfer volume", "APP-SRV-08 · Customer portal", "medium", 54, 58, "Outbound traffic above normal baseline", "Outbound traffic was higher than this service’s typical activity. It could be legitimate; check application context.", [["06:55:21", "Outbound transfer observed", "Volume: 4.8 GB over 10 minutes"], ["06:58:03", "Baseline exceeded", "Typical volume: under 0.5 GB"], ["07:02:16", "Alert created", "Rule: outbound volume spike"]], ["Check for an expected data export", "Review destination and application logs", "Compare against prior traffic patterns"], 2),
            ]
            now = _now()
            for row in seeds:
                db.execute("INSERT INTO incidents(id,title,asset,severity,impact,evidence,summary,why,status,events_json,checks_json,signal_count,custom,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,0,?)", (*row[:8], "Open", _json(row[8]), _json(row[9]), row[10], now))
            db.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('events_ingested','2458')")
            db.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('events_per_minute','43')")
            db.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('incident_seq','2048')")
            db.execute("INSERT INTO audit(action,detail,created_at) VALUES(?,?,?)", ("Workspace initialized", "Seeded fictional incidents for the local demo.", now))
        else:
            db.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('events_ingested','2458')")
            db.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('events_per_minute','43')")
            db.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('incident_seq','2048')")


def _incident(row):
    return {
      "id": row["id"], "title": row["title"], "asset": row["asset"],
      "sev": row["severity"], "risk": row["impact"], "confidence": row["evidence"],
      "age": _age(row["created_at"]), "desc": row["summary"], "status": row["status"],
      "events": json.loads(row["events_json"]), "why": row["why"],
      "checks": json.loads(row["checks_json"]), "notes": row["notes"],
      "signalCount": row["signal_count"], "custom": bool(row["custom"]), "created_at": row["created_at"],
    }


def get_state():
    with _connect() as db:
        rows = db.execute("SELECT * FROM incidents ORDER BY CASE status WHEN 'Open' THEN 0 WHEN 'In Review' THEN 1 ELSE 2 END, created_at DESC").fetchall()
        logs = db.execute("SELECT action,detail,created_at FROM audit ORDER BY id DESC LIMIT 100").fetchall()
        metrics = dict(db.execute("SELECT key,value FROM meta WHERE key IN ('events_ingested','events_per_minute')").fetchall())
    return {
      "alerts": [_incident(row) for row in rows],
      "audit": [{"time": row["created_at"][11:19], "action": row["action"], "detail": row["detail"]} for row in logs],
      "metrics": {"events_ingested": int(metrics.get("events_ingested", 0)), "events_per_minute": int(metrics.get("events_per_minute", 0)), "systems_monitored": 128},
    }


def record_event(decision, payload):
    with _connect() as db:
        now = decision["created_at"]
        incident_id = None
        if decision["detected"]:
            current = int(db.execute("SELECT value FROM meta WHERE key='incident_seq'").fetchone()[0]) + 1
            db.execute("UPDATE meta SET value=? WHERE key='incident_seq'", (str(current),))
            incident_id = f"INC-{current}"
            checks = ["Review the sample signals and affected system", "Confirm whether the activity was expected", "Record a decision before resolving"]
            db.execute("INSERT INTO incidents(id,title,asset,severity,impact,evidence,summary,why,status,events_json,checks_json,signal_count,custom,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1,?)", (incident_id, decision["title"], f"{decision['asset']} · simulated system", decision["severity"], decision["impact"], decision["evidence"], decision["summary"], decision["summary"] + " This simulated signal requires human review.", "Open", _json(decision["events"]), _json(checks), len(decision["events"]), now))
        event_rows = decision["events"] or [[now, "Sample event evaluated", decision["summary"]]]
        for timeline_item in event_rows:
            db.execute("INSERT INTO events(kind,asset,summary,payload_json,incident_id,created_at) VALUES(?,?,?,?,?,?)", (decision["type"], decision["asset"], str(timeline_item[1]), _json({"input": payload, "timeline": timeline_item}), incident_id, now))
        increment = len(event_rows)
        old = int(db.execute("SELECT value FROM meta WHERE key='events_ingested'").fetchone()[0])
        db.execute("UPDATE meta SET value=? WHERE key='events_ingested'", (str(old + increment),))
        action = "Custom incident created" if incident_id else "Custom event evaluated"
        detail = f"{incident_id + ' · ' if incident_id else ''}{decision['asset']} · {decision['title']} · {'alert raised' if incident_id else 'no alert'}"
        db.execute("INSERT INTO audit(action,detail,created_at) VALUES(?,?,?)", (action, detail, now))
        result = db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone() if incident_id else None
    return {"detected": decision["detected"], "explanation": decision["summary"], "incident": _incident(result) if result else None, "events_ingested": old + increment}


def apply_action(incident_id, action, note=""):
    if action not in {"resolve", "benign", "escalate", "note"}:
        raise ValueError("Unsupported incident action.")
    if len(note) > 2000:
        raise ValueError("Notes must be 2,000 characters or fewer.")
    with _connect() as db:
        row = db.execute("SELECT title,status,notes FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if row is None:
            raise KeyError("Incident not found.")
        title = row["title"]
        if action == "resolve":
            status, audit_action = "Resolved", "Incident resolved"
            db.execute("UPDATE incidents SET status=? WHERE id=?", (status, incident_id))
            detail = f"{incident_id} · {title}"
        elif action == "benign":
            status, audit_action = "Benign", "Analyst marked benign"
            db.execute("UPDATE incidents SET status=? WHERE id=?", (status, incident_id))
            detail = f"{incident_id} · {title} · feedback retained"
        elif action == "note":
            status, audit_action = row["status"], "Analyst note saved"
            db.execute("UPDATE incidents SET notes=? WHERE id=?", (note.strip(), incident_id))
            detail = f"{incident_id} · {title}"
        else:
            status, audit_action = row["status"], "Incident escalated"
            detail = f"{incident_id} · {title} · analyst review requested"
        db.execute("INSERT INTO audit(action,detail,created_at) VALUES(?,?,?)", (audit_action, detail, _now()))
    return {"ok": True, "status": status}



def apply_audit_only(action, detail):
    with _connect() as db:
        db.execute("INSERT INTO audit(action,detail,created_at) VALUES(?,?,?)", (action, str(detail)[:500], _now()))


def record_endpoint_report(payload):
    """Store only the small, allowlisted summary sent by the opt-in companion."""
    import re
    if not isinstance(payload, dict):
        raise ValueError("Endpoint report must be an object.")
    label = str(payload.get("label", "")).strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,31}", label):
        raise ValueError("Device label must be 1–32 simple letters, numbers, spaces, dots, underscores, or hyphens.")
    platform = str(payload.get("platform", ""))
    if platform != "Windows":
        raise ValueError("This companion currently supports Windows only.")
    os_version = str(payload.get("os_version", ""))[:32]
    raw_checks = payload.get("checks")
    if not isinstance(raw_checks, dict):
        raise ValueError("Endpoint report is missing its security checks.")
    checks = {}
    for key in ("firewall", "microsoft_defender"):
        value = raw_checks.get(key)
        if value not in {"enabled", "disabled", "unknown"}:
            raise ValueError("Endpoint report contains an unsupported check result.")
        checks[key] = value
    now = _now()
    with _connect() as db:
        db.execute(
            "INSERT INTO endpoint_reports(label,platform,os_version,checks_json,created_at) VALUES(?,?,?,?,?)",
            (label, platform, os_version, _json(checks), now),
        )
        db.execute(
            "INSERT INTO audit(action,detail,created_at) VALUES(?,?,?)",
            ("Opt-in endpoint check received", f"{label} · Windows firewall and Microsoft Defender status summary", now),
        )
    return {"ok": True, "label": label, "created_at": now, "checks": checks}


def list_endpoint_reports():
    with _connect() as db:
        rows = db.execute(
            "SELECT id,label,platform,os_version,checks_json,created_at FROM endpoint_reports ORDER BY id DESC LIMIT 50"
        ).fetchall()
    return [{
        "id": row["id"], "label": row["label"], "platform": row["platform"],
        "os_version": row["os_version"], "checks": json.loads(row["checks_json"]),
        "created_at": row["created_at"],
    } for row in rows]


def tick_metrics():
    import random
    with _connect() as db:
        current = int(db.execute("SELECT value FROM meta WHERE key='events_ingested'").fetchone()[0]) + random.randint(2, 14)
        rate = max(12, min(90, int(db.execute("SELECT value FROM meta WHERE key='events_per_minute'").fetchone()[0]) + random.randint(-12, 12)))
        db.execute("UPDATE meta SET value=? WHERE key='events_ingested'", (str(current),))
        db.execute("UPDATE meta SET value=? WHERE key='events_per_minute'", (str(rate),))
    return {"events_ingested": current, "events_per_minute": rate}


def reset_custom():
    with _connect() as db:
        ids = [r[0] for r in db.execute("SELECT id FROM incidents WHERE custom=1").fetchall()]
        # Preserve the event history, but detach references before deleting
        # the custom incidents. Querying incidents after deletion would return
        # no IDs and leave dangling event-to-incident references.
        if ids:
            db.executemany(
                "UPDATE events SET incident_id=NULL WHERE incident_id=?",
                [(item,) for item in ids],
            )
            db.executemany("DELETE FROM incidents WHERE id=?", [(item,) for item in ids])
        db.execute("INSERT INTO audit(action,detail,created_at) VALUES(?,?,?)", ("Custom incidents reset", "Custom demonstration incidents removed; original sample incidents kept.", _now()))
    return get_state()



