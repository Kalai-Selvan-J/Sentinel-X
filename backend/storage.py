"""Portable SENTINEL-X persistence: PostgreSQL when configured, SQLite locally."""
from datetime import datetime, timezone
from pathlib import Path
import json
import os
import random
import re
import sqlite3

ROOT = Path(__file__).resolve().parent.parent
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
DB_PATH = Path(os.environ.get("SENTINEL_DATA_DIR", str(ROOT / "data"))) / "sentinel.db"


def _connect():
    if DATABASE_URL:
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise RuntimeError("PostgreSQL is configured but psycopg is not installed.") from exc
        return psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=8)
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def _execute(db, sql, params=()):
    if DATABASE_URL:
        sql = sql.replace("?", "%s")
    return db.execute(sql, params)


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _json(value):
    return json.dumps(value, ensure_ascii=False)


def _age(value):
    try:
        seconds = max(0, int((datetime.now(timezone.utc) - datetime.fromisoformat(str(value))).total_seconds()))
    except (TypeError, ValueError):
        return "recent"
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{seconds // 60} min ago"
    return f"{seconds // 3600} hr ago"


def _meta(db, key, default="0"):
    row = _execute(db, "SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return str(row["value"]) if row else default


def initialize():
    identity = "BIGSERIAL PRIMARY KEY" if DATABASE_URL else "INTEGER PRIMARY KEY AUTOINCREMENT"
    schema = [
        """CREATE TABLE IF NOT EXISTS incidents(
          id TEXT PRIMARY KEY, title TEXT NOT NULL, asset TEXT NOT NULL,
          severity TEXT NOT NULL, impact INTEGER NOT NULL, evidence INTEGER NOT NULL,
          summary TEXT NOT NULL, why TEXT NOT NULL, status TEXT NOT NULL,
          events_json TEXT NOT NULL, checks_json TEXT NOT NULL, notes TEXT NOT NULL DEFAULT '',
          signal_count INTEGER NOT NULL, custom INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
        )""",
        f"""CREATE TABLE IF NOT EXISTS events(
          id {identity}, kind TEXT NOT NULL, asset TEXT NOT NULL,
          summary TEXT NOT NULL, payload_json TEXT NOT NULL, incident_id TEXT,
          created_at TEXT NOT NULL
        )""",
        f"""CREATE TABLE IF NOT EXISTS audit(
          id {identity}, action TEXT NOT NULL, detail TEXT NOT NULL, created_at TEXT NOT NULL
        )""",
        "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        f"""CREATE TABLE IF NOT EXISTS endpoint_reports(
          id {identity}, label TEXT NOT NULL, platform TEXT NOT NULL,
          os_version TEXT NOT NULL, checks_json TEXT NOT NULL, created_at TEXT NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS events_incident_idx ON events(incident_id)",
        "CREATE INDEX IF NOT EXISTS endpoint_reports_created_idx ON endpoint_reports(created_at)",
    ]
    with _connect() as db:
        for statement in schema:
            _execute(db, statement)
        count_row = _execute(db, "SELECT COUNT(*) AS total FROM incidents").fetchone()
        count = int(count_row["total"])
        if count == 0:
            seeds = [
              ("INC-2048", "Unusual login pattern detected", "FIN-DB-02 · Finance database", "critical", 92, 84, "Successful login followed repeated failures", "Six failed attempts were followed by a successful login from a source not seen for this account. This raises risk; it does not prove compromise.", [["09:41:12", "6 failed sign-ins", "Account: user-17 · Source: 185.***.***.4"], ["09:42:03", "Successful sign-in", "Account: user-17 · Source: 185.***.***.4"], ["09:42:08", "New device fingerprint", "First seen on this account"], ["09:42:11", "Alert created", "Rule: repeated failures followed by success"]], ["Confirm the login with the account owner", "Review recent activity for this account", "Check whether the source is expected"], 4),
              ("INC-2047", "Privileged account outside normal hours", "AWS-CONSOLE · Cloud management", "high", 78, 72, "Admin session began outside usual window", "A privileged account began a session at an unusual time and from a rarely seen region. Verify activity before taking action.", [["08:17:40", "Admin sign-in", "Account: cloud-admin · MFA passed"], ["08:17:42", "New session location", "Region not seen in 30 days"], ["08:18:02", "Alert created", "Rule: privileged access anomaly"]], ["Confirm the change window with cloud team", "Review actions taken in the session", "Verify MFA and device details"], 3),
              ("INC-2046", "Endpoint protection disabled", "ENG-LT-117 · Engineering laptop", "high", 73, 90, "Protection service stopped unexpectedly", "A managed device stopped reporting its endpoint protection service without a matching maintenance record.", [["07:51:08", "Service state changed", "Endpoint protection: stopped"], ["07:51:20", "No maintenance ticket found", "Device: ENG-LT-117"], ["07:52:01", "Alert created", "Rule: protection service stopped"]], ["Ask device owner about maintenance", "Check endpoint health and recent changes", "Escalate if protection stays offline"], 3),
              ("INC-2045", "Unusual data transfer volume", "APP-SRV-08 · Customer portal", "medium", 54, 58, "Outbound traffic above normal baseline", "Outbound traffic was higher than this service’s typical activity. It could be legitimate; check application context.", [["06:55:21", "Outbound transfer observed", "Volume: 4.8 GB over 10 minutes"], ["06:58:03", "Baseline exceeded", "Typical volume: under 0.5 GB"], ["07:02:16", "Alert created", "Rule: outbound volume spike"]], ["Check for an expected data export", "Review destination and application logs", "Compare against prior traffic patterns"], 2),
            ]
            now = _now()
            for row in seeds:
                _execute(db, "INSERT INTO incidents(id,title,asset,severity,impact,evidence,summary,why,status,events_json,checks_json,signal_count,custom,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,0,?)",
                         (*row[:8], "Open", _json(row[8]), _json(row[9]), row[10], now))
            for key, value in (("events_ingested", "2458"), ("events_per_minute", "43"), ("incident_seq", "2048")):
                _execute(db, "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
            _execute(db, "INSERT INTO audit(action,detail,created_at) VALUES(?,?,?)", ("Workspace initialized", "Seeded fictional incidents for the demo.", now))
        else:
            for key, value in (("events_ingested", "2458"), ("events_per_minute", "43"), ("incident_seq", "2048")):
                _execute(db, "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO NOTHING", (key, value))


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
        rows = _execute(db, "SELECT * FROM incidents ORDER BY CASE status WHEN 'Open' THEN 0 WHEN 'In Review' THEN 1 ELSE 2 END, created_at DESC").fetchall()
        logs = _execute(db, "SELECT action,detail,created_at FROM audit ORDER BY id DESC LIMIT 100").fetchall()
        metrics = {row["key"]: row["value"] for row in _execute(db, "SELECT key,value FROM meta WHERE key IN ('events_ingested','events_per_minute')").fetchall()}
    return {
      "alerts": [_incident(row) for row in rows],
      "audit": [{"time": str(row["created_at"])[11:19], "action": row["action"], "detail": row["detail"]} for row in logs],
      "metrics": {"events_ingested": int(metrics.get("events_ingested", 0)), "events_per_minute": int(metrics.get("events_per_minute", 0)), "systems_monitored": 128},
    }


def record_event(decision, payload):
    with _connect() as db:
        now = decision["created_at"]
        incident_id = None
        if decision["detected"]:
            query = "SELECT value FROM meta WHERE key=?"
            if DATABASE_URL:
                query += " FOR UPDATE"
            current = int(_execute(db, query, ("incident_seq",)).fetchone()["value"]) + 1
            _execute(db, "UPDATE meta SET value=? WHERE key=?", (str(current), "incident_seq"))
            incident_id = f"INC-{current}"
            checks = ["Review the sample signals and affected system", "Confirm whether the activity was expected", "Record a decision before resolving"]
            _execute(db, "INSERT INTO incidents(id,title,asset,severity,impact,evidence,summary,why,status,events_json,checks_json,signal_count,custom,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1,?)",
                     (incident_id, decision["title"], f"{decision['asset']} · simulated system", decision["severity"], decision["impact"], decision["evidence"], decision["summary"], decision["summary"] + " This simulated signal requires human review.", "Open", _json(decision["events"]), _json(checks), len(decision["events"]), now))
        event_rows = decision["events"] or [[now, "Sample event evaluated", decision["summary"]]]
        for timeline_item in event_rows:
            _execute(db, "INSERT INTO events(kind,asset,summary,payload_json,incident_id,created_at) VALUES(?,?,?,?,?,?)",
                     (decision["type"], decision["asset"], str(timeline_item[1]), _json({"input": payload, "timeline": timeline_item}), incident_id, now))
        increment = len(event_rows)
        old = int(_meta(db, "events_ingested", "0"))
        _execute(db, "UPDATE meta SET value=? WHERE key=?", (str(old + increment), "events_ingested"))
        action = "Custom incident created" if incident_id else "Custom event evaluated"
        detail = f"{incident_id + ' · ' if incident_id else ''}{decision['asset']} · {decision['title']} · {'alert raised' if incident_id else 'no alert'}"
        _execute(db, "INSERT INTO audit(action,detail,created_at) VALUES(?,?,?)", (action, detail, now))
        result = _execute(db, "SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone() if incident_id else None
    return {"detected": decision["detected"], "explanation": decision["summary"], "incident": _incident(result) if result else None, "events_ingested": old + increment}


def apply_action(incident_id, action, note=""):
    if action not in {"resolve", "benign", "escalate", "note"}:
        raise ValueError("Unsupported incident action.")
    if len(note) > 2000:
        raise ValueError("Notes must be 2,000 characters or fewer.")
    with _connect() as db:
        row = _execute(db, "SELECT title,status,notes FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if row is None:
            raise KeyError("Incident not found.")
        title = row["title"]
        if action == "resolve":
            status = "Resolved"
            _execute(db, "UPDATE incidents SET status=? WHERE id=?", (status, incident_id))
            audit_action, detail = "Incident resolved", f"{incident_id} · {title}"
        elif action == "benign":
            status = "Benign"
            _execute(db, "UPDATE incidents SET status=? WHERE id=?", (status, incident_id))
            audit_action, detail = "Analyst marked benign", f"{incident_id} · {title} · feedback retained"
        elif action == "note":
            status = row["status"]
            _execute(db, "UPDATE incidents SET notes=? WHERE id=?", (note.strip(), incident_id))
            audit_action, detail = "Analyst note saved", f"{incident_id} · {title}"
        else:
            status = row["status"]
            audit_action, detail = "Incident escalated", f"{incident_id} · {title} · analyst review requested"
        _execute(db, "INSERT INTO audit(action,detail,created_at) VALUES(?,?,?)", (audit_action, detail, _now()))
    return {"ok": True, "status": status}


def apply_audit_only(action, detail):
    with _connect() as db:
        _execute(db, "INSERT INTO audit(action,detail,created_at) VALUES(?,?,?)", (action, str(detail)[:500], _now()))


def record_endpoint_report(payload):
    """Store only the small, allowlisted summary sent by the opt-in companion."""
    if not isinstance(payload, dict):
        raise ValueError("Endpoint report must be an object.")
    label = str(payload.get("label", "")).strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,31}", label):
        raise ValueError("Device label must be 1–32 simple letters, numbers, spaces, dots, underscores, or hyphens.")
    if str(payload.get("platform", "")) != "Windows":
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
        _execute(db, "INSERT INTO endpoint_reports(label,platform,os_version,checks_json,created_at) VALUES(?,?,?,?,?)",
                 (label, "Windows", os_version, _json(checks), now))
        _execute(db, "INSERT INTO audit(action,detail,created_at) VALUES(?,?,?)",
                 ("Opt-in endpoint check received", f"{label} · Windows firewall and Microsoft Defender status summary", now))
    return {"ok": True, "label": label, "created_at": now, "checks": checks}


def list_endpoint_reports():
    with _connect() as db:
        rows = _execute(db, "SELECT id,label,platform,os_version,checks_json,created_at FROM endpoint_reports ORDER BY id DESC LIMIT 50").fetchall()
    return [{
        "id": row["id"], "label": row["label"], "platform": row["platform"],
        "os_version": row["os_version"], "checks": json.loads(row["checks_json"]),
        "created_at": row["created_at"],
    } for row in rows]


def tick_metrics():
    with _connect() as db:
        current = int(_meta(db, "events_ingested", "0")) + random.randint(2, 14)
        rate = max(12, min(90, int(_meta(db, "events_per_minute", "43")) + random.randint(-12, 12)))
        _execute(db, "UPDATE meta SET value=? WHERE key=?", (str(current), "events_ingested"))
        _execute(db, "UPDATE meta SET value=? WHERE key=?", (str(rate), "events_per_minute"))
    return {"events_ingested": current, "events_per_minute": rate}


def reset_custom():
    with _connect() as db:
        rows = _execute(db, "SELECT id FROM incidents WHERE custom=1").fetchall()
        ids = [row["id"] for row in rows]
        for incident_id in ids:
            _execute(db, "UPDATE events SET incident_id=NULL WHERE incident_id=?", (incident_id,))
            _execute(db, "DELETE FROM incidents WHERE id=?", (incident_id,))
        _execute(db, "INSERT INTO audit(action,detail,created_at) VALUES(?,?,?)",
                 ("Custom incidents reset", "Custom demonstration incidents removed; original sample incidents kept.", _now()))
    return get_state()
