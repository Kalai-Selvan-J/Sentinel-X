"""SENTINEL-X assistant: privacy-minimised analysis, drafts and delivery workflow.

Generative summaries are optional and require OPENAI_API_KEY. Without it,
the assistant uses deterministic local rules and labels that mode clearly.
"""
from datetime import datetime, timezone
import json
import os
import secrets
import urllib.request

from backend import auth_store, storage, mailer


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def initialize():
    with auth_store._connect() as db:
        auth_store._execute(db, """CREATE TABLE IF NOT EXISTS assistant_drafts(
            draft_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, recipient TEXT NOT NULL,
            category TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
            status TEXT NOT NULL, mode TEXT NOT NULL, created_at TEXT NOT NULL,
            sent_at TEXT NOT NULL DEFAULT ''
        )""")
        auth_store._execute(db, """CREATE TABLE IF NOT EXISTS assistant_settings(
            user_id TEXT PRIMARY KEY, mode TEXT NOT NULL DEFAULT 'both',
            updated_at TEXT NOT NULL
        )""")


def _settings(user_id):
    with auth_store._connect() as db:
        row = auth_store._execute(db, "SELECT mode FROM assistant_settings WHERE user_id=?", (user_id,)).fetchone()
    return {"mode": row["mode"] if row else "both"}


def set_mode(user_id, mode):
    if mode not in {"approval", "automatic", "both"}:
        raise ValueError("Choose approval, automatic, or both.")
    with auth_store._connect() as db:
        auth_store._execute(db, """INSERT INTO assistant_settings(user_id,mode,updated_at) VALUES(?,?,?)
            ON CONFLICT(user_id) DO UPDATE SET mode=excluded.mode,updated_at=excluded.updated_at""",
            (user_id, mode, _now()))
    return _settings(user_id)


def _snapshot():
    state = storage.get_state()
    alerts = state.get("alerts", [])
    counts = {level: sum(1 for item in alerts if str(item.get("sev", "")).lower() == level)
              for level in ("critical", "high", "medium", "low")}
    return {
        "alerts_total": len(alerts),
        "open_alerts": sum(1 for item in alerts if item.get("status") == "Open"),
        "severity_counts": counts,
        "events_ingested": state.get("metrics", {}).get("events_ingested", 0),
        "alerts": [{"title": str(a.get("title", ""))[:120],
                    "severity": str(a.get("sev", "unknown"))[:20],
                    "status": str(a.get("status", "unknown"))[:20],
                    "summary": str(a.get("desc", ""))[:240]}
                   for a in alerts[:12]],
    }


def _ai_summary(snapshot, category):
    key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not key:
        return None
    model = os.environ.get("OPENAI_MODEL", "gpt-4.1-mini").strip() or "gpt-4.1-mini"
    aggregate = {key: snapshot[key] for key in ("alerts_total", "open_alerts", "severity_counts", "events_ingested")}
    prompt = (
        "Write a concise, factual SENTINEL-X workspace email. The input contains "
        "aggregate counts only; workspace entries may include fictional demo data. "
        "Never claim an event is real or infer compromise. Recommend human review. "
        "Return plain text only. Category: " + category +
        ". Aggregate JSON: " + json.dumps(aggregate, ensure_ascii=False)
    )
    payload = json.dumps({
        "model": model,
        "messages": [
            {"role": "system", "content": "You are a cautious defensive-security operations assistant. Do not invent facts."},
            {"role": "user", "content": prompt}
        ],
        "temperature": 0.2,
        "max_tokens": 450
    }).encode("utf-8")
    request = urllib.request.Request(
        "https://api.openai.com/v1/chat/completions", data=payload,
        headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"},
        method="POST")
    with urllib.request.urlopen(request, timeout=18) as response:
        result = json.loads(response.read(160000).decode("utf-8"))
    return result["choices"][0]["message"]["content"].strip()


def _copy(snapshot, category, user_name):
    if category == "daily_summary":
        subject = "SENTINEL-X workspace summary"
        body = (
            f"Hello {user_name},\n\n"
            "Here is your SENTINEL-X workspace summary.\n\n"
            f"Alerts in the current workspace: {snapshot['alerts_total']}\n"
            f"Open alerts: {snapshot['open_alerts']}\n"
            f"Critical: {snapshot['severity_counts']['critical']} · "
            f"High: {snapshot['severity_counts']['high']} · "
            f"Medium: {snapshot['severity_counts']['medium']} · "
            f"Low: {snapshot['severity_counts']['low']}\n"
            f"Events counter: {snapshot['events_ingested']}\n\n"
            "Review the dashboard before taking action. Some workspace entries may be "
            "seeded demonstration data and must not be treated as verified live incidents.\n\n"
            "SENTINEL-X Assistant"
        )
    else:
        subject = "SENTINEL-X security review required"
        severe = [a for a in snapshot["alerts"] if a["severity"] in {"critical", "high"} and a["status"] == "Open"]
        lines = "\n".join(f"- [{a['severity'].upper()}] {a['title']}: {a['summary']}" for a in severe[:5])
        body = (
            f"Hello {user_name},\n\n"
            "The current workspace contains high-priority items that may need review:\n\n"
            + (lines or "No open critical/high items were found in the current snapshot.")
            + "\n\nThese entries may include sample/demo data. Verify each item in the dashboard "
            "and confirm the source before responding. SENTINEL-X does not automatically block "
            "addresses or take endpoint actions.\n\nSENTINEL-X Assistant"
        )
    try:
        generated = _ai_summary(snapshot, category)
    except Exception:
        # An unavailable model must not prevent a safe local summary from being drafted.
        generated = None
    if generated:
        body = generated.rstrip() + (
            "\\n\\nNote: Workspace entries may include seeded demonstration data. "
            "Verify all information in SENTINEL-X before taking action."
        )
    return subject, body, ("openai" if generated else "rules")


def overview(user):
    snapshot = _snapshot()
    with auth_store._connect() as db:
        rows = auth_store._execute(db, """SELECT draft_id,category,subject,status,mode,created_at
            FROM assistant_drafts WHERE user_id=? ORDER BY created_at DESC LIMIT 12""",
            (user["id"],)).fetchall()
    return {
        "settings": _settings(user["id"]),
        "snapshot": snapshot,
        "ai_provider": "openai" if os.environ.get("OPENAI_API_KEY", "").strip() else "local-rules",
        "email_configured": mailer.is_configured(),
        "drafts": [dict(row) for row in rows],
    }


def create_draft(user, category, mode):
    if category not in {"daily_summary", "security_review"}:
        raise ValueError("Unsupported email category.")
    if mode not in {"approval", "automatic"}:
        raise ValueError("Choose approval or automatic delivery.")
    settings = _settings(user["id"])
    if mode == "automatic" and settings["mode"] not in {"automatic", "both"}:
        raise ValueError("Automatic sending is disabled in assistant settings.")
    if mode == "approval" and settings["mode"] not in {"approval", "both"}:
        raise ValueError("Approval-based sending is disabled in assistant settings.")
    snapshot = _snapshot()
    subject, body, provider = _copy(snapshot, category, user["name"])
    draft_id = secrets.token_urlsafe(18)
    status = "pending"
    now = _now()
    with auth_store._connect() as db:
        auth_store._execute(db, """INSERT INTO assistant_drafts
            (draft_id,user_id,recipient,category,subject,body,status,mode,created_at)
            VALUES(?,?,?,?,?,?,?,?,?)""",
            (draft_id, user["id"], user["email"], category, subject, body, status, mode, now))
    return {"draft_id": draft_id, "recipient": user["email"], "category": category,
            "subject": subject, "body": body, "status": status, "mode": mode,
            "content_source": provider}


def send_draft(user, draft_id, approve=False):
    with auth_store._connect() as db:
        row = auth_store._execute(db, """SELECT * FROM assistant_drafts
            WHERE draft_id=? AND user_id=?""", (draft_id, user["id"])).fetchone()
    if row is None:
        raise KeyError("Email draft not found.")
    if row["status"] != "pending":
        raise ValueError("This email is no longer pending.")
    if row["mode"] == "approval" and not approve:
        raise ValueError("This email requires explicit approval before sending.")
    if row["mode"] == "automatic" and _settings(user["id"])["mode"] not in {"automatic", "both"}:
        raise ValueError("Automatic sending is disabled.")
    if not mailer.is_configured():
        raise RuntimeError("Email delivery is not configured. Add the SMTP settings in Render first.")
    mailer.send_notification(row["recipient"], row["subject"], row["body"])
    sent_at = _now()
    with auth_store._connect() as db:
        auth_store._execute(db, """UPDATE assistant_drafts SET status='sent',sent_at=?
            WHERE draft_id=? AND user_id=? AND status='pending'""", (sent_at, draft_id, user["id"]))
    return {"ok": True, "status": "sent", "sent_at": sent_at, "recipient": row["recipient"]}
