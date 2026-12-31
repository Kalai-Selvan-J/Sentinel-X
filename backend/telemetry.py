"""Website telemetry collection for SENTINEL-X.

Browser collection is limited to basic request metadata. Site tokens are
publishable identifiers, not secrets; origin checks and rate limits reduce abuse.
"""
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
import hashlib
import json
import re
import secrets
import sqlite3

from backend import auth_store

RETENTION_DAYS = 30
MAX_EVENTS_PER_MINUTE_PER_IP = 120


def _connect():
    return auth_store._connect()


def _execute(db, sql, params=()):
    return auth_store._execute(db, sql, params)


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _origin(value):
    parsed = urlsplit(str(value or "").strip())
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        raise ValueError("Enter a valid website origin, including https://.")
    if parsed.username or parsed.password or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError("Enter only the website origin, such as https://example.com.")
    host = parsed.hostname.lower()
    if parsed.port:
        host += f":{parsed.port}"
    if parsed.scheme == "http" and host.split(":")[0] not in {"localhost", "127.0.0.1"}:
        raise ValueError("Use HTTPS for public websites.")
    return f"{parsed.scheme}://{host}"


def initialize():
    identity = "BIGSERIAL PRIMARY KEY" if auth_store.DATABASE_URL else "INTEGER PRIMARY KEY AUTOINCREMENT"
    with _connect() as db:
        _execute(db, """CREATE TABLE IF NOT EXISTS monitored_sites(
            site_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, name TEXT NOT NULL,
            origin TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL
        )""")
        _execute(db, f"""CREATE TABLE IF NOT EXISTS website_events(
            id {identity}, site_id TEXT NOT NULL, event_type TEXT NOT NULL,
            ip_address TEXT NOT NULL, user_agent TEXT NOT NULL, device_type TEXT NOT NULL,
            os_name TEXT NOT NULL, browser_name TEXT NOT NULL, page_path TEXT NOT NULL,
            referrer TEXT NOT NULL, created_at TEXT NOT NULL
        )""")
        _execute(db, "CREATE INDEX IF NOT EXISTS website_events_site_time_idx ON website_events(site_id, created_at)")
        _execute(db, "CREATE INDEX IF NOT EXISTS monitored_sites_owner_idx ON monitored_sites(owner_id)")


def register_site(owner_id, name, origin):
    name = str(name or "").strip()
    if not name or len(name) > 80:
        raise ValueError("Website name must contain 1–80 characters.")
    origin = _origin(origin)
    site_id = secrets.token_urlsafe(12)
    token = "sx_site_" + secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = _now()
    with _connect() as db:
        _execute(db, "INSERT INTO monitored_sites(site_id,owner_id,name,origin,token_hash,created_at) VALUES(?,?,?,?,?,?)",
                 (site_id, owner_id, name, origin, token_hash, now))
    return {"site_id": site_id, "name": name, "origin": origin, "token": token, "created_at": now}


def _ua_details(user_agent):
    ua = str(user_agent or "")[:512].lower()
    if any(x in ua for x in ("ipad", "tablet")):
        device = "Tablet"
    elif any(x in ua for x in ("mobile", "iphone", "android")):
        device = "Mobile"
    else:
        device = "Desktop"
    if "windows" in ua: os_name = "Windows"
    elif "android" in ua: os_name = "Android"
    elif "iphone" in ua or "ipad" in ua or "ios" in ua: os_name = "iOS"
    elif "mac os" in ua or "macintosh" in ua: os_name = "macOS"
    elif "linux" in ua: os_name = "Linux"
    else: os_name = "Unknown"
    if "edg/" in ua: browser = "Edge"
    elif "opr/" in ua or "opera" in ua: browser = "Opera"
    elif "firefox/" in ua: browser = "Firefox"
    elif "chrome/" in ua and "chromium" not in ua: browser = "Chrome"
    elif "safari/" in ua and "chrome/" not in ua: browser = "Safari"
    else: browser = "Unknown"
    return device, os_name, browser


def site_for_token(token):
    if not isinstance(token, str) or len(token) > 160:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with _connect() as db:
        row = _execute(db, "SELECT site_id,owner_id,name,origin FROM monitored_sites WHERE token_hash=?", (digest,)).fetchone()
    return dict(row) if row else None


def ingest(site, ip_address, user_agent, payload):
    if not isinstance(payload, dict):
        raise ValueError("Event must be a JSON object.")
    event_type = str(payload.get("event_type", "page_view"))
    if event_type not in {"page_view"}:
        raise ValueError("Browser integration currently accepts page_view events only. Send login events from your website's trusted server.")
    page_path = str(payload.get("page_path", "/"))
    if not page_path.startswith("/") or len(page_path) > 300 or re.search(r"[\r\n]", page_path):
        raise ValueError("Invalid page path.")
    referrer = str(payload.get("referrer", ""))[:300]
    if re.search(r"[\r\n]", referrer):
        referrer = ""
    ua = str(user_agent or "")[:512]
    device, os_name, browser = _ua_details(ua)
    now = _now()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)).isoformat(timespec="seconds")
    with _connect() as db:
        _execute(db, """INSERT INTO website_events(site_id,event_type,ip_address,user_agent,device_type,os_name,browser_name,page_path,referrer,created_at)
                        VALUES(?,?,?,?,?,?,?,?,?,?)""",
                 (site["site_id"], event_type, str(ip_address)[:64], ua, device, os_name, browser, page_path, referrer, now))
        _execute(db, "DELETE FROM website_events WHERE created_at < ?", (cutoff,))
    return {"ok": True, "received_at": now}


def list_sites(owner_id):
    cutoff = (datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)).isoformat(timespec="seconds")
    with _connect() as db:
        _execute(db, "DELETE FROM website_events WHERE created_at < ?", (cutoff,))
        rows = _execute(db, """SELECT s.site_id,s.name,s.origin,s.created_at,
            (SELECT COUNT(*) FROM website_events e WHERE e.site_id=s.site_id) AS event_count
            FROM monitored_sites s WHERE s.owner_id=? ORDER BY s.created_at DESC""", (owner_id,)).fetchall()
    return [dict(row) for row in rows]


def dashboard(owner_id):
    cutoff = (datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)).isoformat(timespec="seconds")
    with _connect() as db:
        _execute(db, "DELETE FROM website_events WHERE created_at < ?", (cutoff,))
        rows = _execute(db, """SELECT e.* FROM website_events e
            JOIN monitored_sites s ON s.site_id=e.site_id
            WHERE s.owner_id=? ORDER BY e.id DESC LIMIT 500""", (owner_id,)).fetchall()
        sites = _execute(db, "SELECT COUNT(*) AS n FROM monitored_sites WHERE owner_id=?", (owner_id,)).fetchone()
        totals = _execute(db, """SELECT COUNT(*) AS page_views, COUNT(DISTINCT e.ip_address) AS unique_ips
            FROM website_events e JOIN monitored_sites s ON s.site_id=e.site_id
            WHERE s.owner_id=?""", (owner_id,)).fetchone()
    events = [dict(row) for row in rows]
    devices = {}
    browsers = {}
    os_counts = {}
    for e in events:
        devices[e["device_type"]] = devices.get(e["device_type"], 0) + 1
        browsers[e["browser_name"]] = browsers.get(e["browser_name"], 0) + 1
        os_counts[e["os_name"]] = os_counts.get(e["os_name"], 0) + 1
    return {
        "source": "live website integration events",
        "retention_days": RETENTION_DAYS,
        "connected_sites": int(sites["n"]),
        "page_views": int(totals["page_views"]),
        "unique_ips": int(totals["unique_ips"]),
        "devices": devices, "browsers": browsers, "operating_systems": os_counts,
        "recent_events": [{
            "site_id": e["site_id"], "event_type": e["event_type"], "ip_address": e["ip_address"],
            "device_type": e["device_type"], "operating_system": e["os_name"],
            "browser": e["browser_name"], "page_path": e["page_path"], "created_at": e["created_at"]
        } for e in events[:100]]
    }


def delete_site(owner_id, site_id):
    with _connect() as db:
        row = _execute(db, "SELECT site_id FROM monitored_sites WHERE site_id=? AND owner_id=?", (site_id, owner_id)).fetchone()
        if row is None:
            raise KeyError("Website not found.")
        _execute(db, "DELETE FROM website_events WHERE site_id=?", (site_id,))
        _execute(db, "DELETE FROM monitored_sites WHERE site_id=? AND owner_id=?", (site_id, owner_id))
    return {"ok": True}
