"""Privacy-conscious website telemetry and login security analytics.

Browser site tokens are public identifiers and accept page views only.
Trusted login events require a separate server token; never send passwords,
cookies, access tokens, or raw personal identifiers to this service.
"""
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets

from backend import auth_store

RETENTION_DAYS = 30
FAILED_LOGIN_THRESHOLD = 5
FAILED_LOGIN_WINDOW_MINUTES = 10


def _connect():
    return auth_store._connect()


def _execute(db, sql, params=()):
    return auth_store._execute(db, sql, params)


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _cutoff(minutes=0, days=0):
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes, days=days)).isoformat(timespec="seconds")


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


def _ensure_column(table, column, definition):
    # Run each migration in its own transaction so an already-present column
    # cannot leave a PostgreSQL transaction aborted.
    try:
        with _connect() as db:
            _execute(db, f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
    except Exception:
        pass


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
        _execute(db, """CREATE TABLE IF NOT EXISTS security_alerts(
            alert_id TEXT PRIMARY KEY, site_id TEXT NOT NULL, severity TEXT NOT NULL,
            alert_type TEXT NOT NULL, description TEXT NOT NULL, ip_address TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'open', created_at TEXT NOT NULL
        )""")
        _execute(db, """CREATE TABLE IF NOT EXISTS ip_block_requests(
            request_id TEXT PRIMARY KEY, site_id TEXT NOT NULL, ip_address TEXT NOT NULL,
            reason TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending_approval',
            expires_at TEXT NOT NULL, created_at TEXT NOT NULL, reviewed_at TEXT NOT NULL DEFAULT ''
        )""")
    _ensure_column("monitored_sites", "server_token_hash", "TEXT")
    for column, definition in (
        ("account_hash", "TEXT NOT NULL DEFAULT ''"),
        ("country", "TEXT NOT NULL DEFAULT ''"),
        ("region", "TEXT NOT NULL DEFAULT ''"),
        ("city", "TEXT NOT NULL DEFAULT ''"),
        ("latitude", "REAL"),
        ("longitude", "REAL"),
    ):
        _ensure_column("website_events", column, definition)
    with _connect() as db:
        for sql in (
            "CREATE INDEX IF NOT EXISTS website_events_site_time_idx ON website_events(site_id, created_at)",
            "CREATE INDEX IF NOT EXISTS website_events_ip_time_idx ON website_events(ip_address, created_at)",
            "CREATE INDEX IF NOT EXISTS monitored_sites_owner_idx ON monitored_sites(owner_id)",
            "CREATE INDEX IF NOT EXISTS security_alerts_site_time_idx ON security_alerts(site_id, created_at)",
        ):
            _execute(db, sql)


def register_site(owner_id, name, origin):
    name = str(name or "").strip()
    if not name or len(name) > 80:
        raise ValueError("Website name must contain 1–80 characters.")
    origin = _origin(origin)
    site_id = secrets.token_urlsafe(12)
    browser_token = "sx_site_" + secrets.token_urlsafe(32)
    server_token = "sx_server_" + secrets.token_urlsafe(40)
    now = _now()
    with _connect() as db:
        _execute(db, """INSERT INTO monitored_sites(site_id,owner_id,name,origin,token_hash,server_token_hash,created_at)
                        VALUES(?,?,?,?,?,?,?)""",
                 (site_id, owner_id, name, origin,
                  hashlib.sha256(browser_token.encode()).hexdigest(),
                  hashlib.sha256(server_token.encode()).hexdigest(), now))
    # Both tokens are returned once. The server token must stay on the website backend.
    return {"site_id": site_id, "name": name, "origin": origin,
            "token": browser_token, "server_token": server_token, "created_at": now}


def _ua_details(user_agent):
    ua = str(user_agent or "")[:512].lower()
    if any(x in ua for x in ("ipad", "tablet")): device = "Tablet"
    elif any(x in ua for x in ("mobile", "iphone", "android")): device = "Mobile"
    else: device = "Desktop"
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


def site_for_token(token, server=False):
    if not isinstance(token, str) or len(token) > 200:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    column = "server_token_hash" if server else "token_hash"
    with _connect() as db:
        row = _execute(db, f"SELECT site_id,owner_id,name,origin FROM monitored_sites WHERE {column}=?", (digest,)).fetchone()
    return dict(row) if row else None


def _normal_ip(value):
    try:
        ip = ipaddress.ip_address(str(value))
        return str(ip)
    except ValueError:
        return "unknown"


def _geo(ip):
    """Optional offline GeoLite2 lookup; never sends visitor IPs to a third party."""
    if ip == "unknown" or ipaddress.ip_address(ip).is_private or ipaddress.ip_address(ip).is_loopback:
        return ("", "", "")
    db_path = os.environ.get("SENTINEL_GEOIP_DB_PATH", "")
    if not db_path or not os.path.isfile(db_path):
        return ("", "", "")
    try:
        import geoip2.database
        with geoip2.database.Reader(db_path) as reader:
            city = reader.city(ip)
            return (city.country.name or "", city.subdivisions.most_specific.name or "", city.city.name or "")
    except Exception:
        return ("", "", "")

def _geo_coordinates(ip):
    """Return approximate GeoLite2 coordinates without external IP lookups."""
    try:
        parsed = ipaddress.ip_address(ip)
        if not parsed.is_global:
            return (None, None)
        db_path = os.environ.get("SENTINEL_GEOIP_DB_PATH", "")
        if not db_path or not os.path.isfile(db_path):
            return (None, None)
        import geoip2.database
        with geoip2.database.Reader(db_path) as reader:
            location = reader.city(ip).location
            latitude, longitude = location.latitude, location.longitude
            if latitude is None or longitude is None:
                return (None, None)
            if not (-90 <= latitude <= 90 and -180 <= longitude <= 180):
                return (None, None)
            return (float(latitude), float(longitude))
    except Exception:
        return (None, None)


def _record_alert(site_id, severity, alert_type, description, ip):
    alert_id = "alt_" + secrets.token_urlsafe(12)
    now = _now()
    with _connect() as db:
        _execute(db, """INSERT INTO security_alerts(alert_id,site_id,severity,alert_type,description,ip_address,status,created_at)
                        VALUES(?,?,?,?,?,?,?,?)""",
                 (alert_id, site_id, severity, alert_type, description[:300], ip, "open", now))
    return alert_id


def _analyze_login(site, ip, event_type):
    since = _cutoff(minutes=FAILED_LOGIN_WINDOW_MINUTES)
    with _connect() as db:
        count_row = _execute(db, """SELECT COUNT(*) AS n FROM website_events
            WHERE site_id=? AND ip_address=? AND event_type='login_failure' AND created_at>=?""",
            (site["site_id"], ip, since)).fetchone()
        failures = int(count_row["n"])
    if event_type == "login_failure" and failures >= FAILED_LOGIN_THRESHOLD:
        with _connect() as db:
            exists = _execute(db, """SELECT alert_id FROM security_alerts
                WHERE site_id=? AND ip_address=? AND alert_type='repeated_login_failures'
                AND status='open' AND created_at>=?""",
                (site["site_id"], ip, since)).fetchone()
        if not exists:
            _record_alert(site["site_id"], "high", "repeated_login_failures",
                          f"{failures} failed login attempts from one IP within {FAILED_LOGIN_WINDOW_MINUTES} minutes.",
                          ip)
            # Recommendation only. This does not change a firewall or WAF.
            request_id = "blk_" + secrets.token_urlsafe(12)
            now = _now()
            expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(timespec="seconds")
            with _connect() as db:
                _execute(db, """INSERT INTO ip_block_requests(request_id,site_id,ip_address,reason,status,expires_at,created_at)
                                VALUES(?,?,?,?,?,?,?)""",
                         (request_id, site["site_id"], ip, "Repeated failed login attempts", "pending_approval", expiry, now))
    if event_type == "login_success" and failures:
        _record_alert(site["site_id"], "medium", "login_success_after_failures",
                      f"A successful login followed {failures} recent failed attempts from this IP.", ip)


def ingest(site, ip_address, user_agent, payload, trusted_server=False, server_token=""):
    if not isinstance(payload, dict):
        raise ValueError("Event must be a JSON object.")
    event_type = str(payload.get("event_type", "page_view"))
    allowed = {"page_view"} if not trusted_server else {"login_success", "login_failure"}
    if event_type not in allowed:
        raise ValueError("Browser integration accepts page_view only. Login events must be sent by the trusted website backend.")
    if trusted_server:
        supplied_ip = payload.get("visitor_ip", "")
        if not isinstance(supplied_ip, str) or _normal_ip(supplied_ip) == "unknown":
            raise ValueError("Trusted login events must include the visitor_ip observed by your website backend.")
        ip_address = supplied_ip
    ip = _normal_ip(ip_address)
    ua = str(user_agent or "")[:512]
    device, os_name, browser = _ua_details(ua)
    page_path = str(payload.get("page_path", "/")) if event_type == "page_view" else "/"
    if not page_path.startswith("/") or len(page_path) > 300 or re.search(r"[\r\n]", page_path):
        raise ValueError("Invalid page path.")
    referrer = str(payload.get("referrer", ""))[:300] if event_type == "page_view" else ""
    if re.search(r"[\r\n]", referrer): referrer = ""
    account_hash = ""
    if trusted_server:
        account_ref = payload.get("account_ref", "")
        if not isinstance(account_ref, str) or len(account_ref) > 256:
            raise ValueError("account_ref must be a short pseudonymous identifier.")
        if account_ref:
            account_hash = hmac.new(server_token.encode(), account_ref.encode(), hashlib.sha256).hexdigest()
    country, region, city = _geo(ip)
    latitude, longitude = _geo_coordinates(ip)
    now = _now()
    cutoff = _cutoff(days=RETENTION_DAYS)
    with _connect() as db:
        _execute(db, """INSERT INTO website_events(site_id,event_type,ip_address,user_agent,device_type,os_name,browser_name,
                        page_path,referrer,account_hash,country,region,city,latitude,longitude,created_at)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                 (site["site_id"], event_type, ip, ua, device, os_name, browser, page_path, referrer,
                  account_hash, country, region, city, latitude, longitude, now))
        _execute(db, "DELETE FROM website_events WHERE created_at < ?", (cutoff,))
        _execute(db, "DELETE FROM security_alerts WHERE created_at < ?", (cutoff,))
    if trusted_server:
        _analyze_login(site, ip, event_type)
    return {"ok": True, "received_at": now, "event_type": event_type}


def site_for_owner(owner_id, site_id):
    """Return a registered site only when it belongs to the signed-in owner."""
    with _connect() as db:
        row = _execute(db, "SELECT site_id,owner_id,name,origin FROM monitored_sites WHERE site_id=? AND owner_id=?",
                       (site_id, owner_id)).fetchone()
    return dict(row) if row else None


def list_sites(owner_id):
    cutoff = _cutoff(days=RETENTION_DAYS)
    with _connect() as db:
        _execute(db, "DELETE FROM website_events WHERE created_at < ?", (cutoff,))
        rows = _execute(db, """SELECT s.site_id,s.name,s.origin,s.created_at,
            (SELECT COUNT(*) FROM website_events e WHERE e.site_id=s.site_id) AS event_count
            FROM monitored_sites s WHERE s.owner_id=? ORDER BY s.created_at DESC""", (owner_id,)).fetchall()
    return [dict(row) for row in rows]


def dashboard(owner_id):
    cutoff = _cutoff(days=RETENTION_DAYS)
    now = _now()
    with _connect() as db:
        _execute(db, "DELETE FROM website_events WHERE created_at < ?", (cutoff,))
        _execute(db, "DELETE FROM security_alerts WHERE created_at < ?", (cutoff,))
        _execute(db, """UPDATE ip_block_requests SET status='expired'
            WHERE status='pending_approval' AND expires_at<=?""", (now,))
        rows = _execute(db, """SELECT e.* FROM website_events e JOIN monitored_sites s ON s.site_id=e.site_id
            WHERE s.owner_id=? ORDER BY e.id DESC LIMIT 500""", (owner_id,)).fetchall()
        sites = _execute(db, "SELECT COUNT(*) AS n FROM monitored_sites WHERE owner_id=?", (owner_id,)).fetchone()
        totals = _execute(db, """SELECT COUNT(CASE WHEN event_type='page_view' THEN 1 END) AS page_views,
            COUNT(DISTINCT ip_address) AS unique_ips,
            COUNT(CASE WHEN event_type='login_success' THEN 1 END) AS successful_logins,
            COUNT(CASE WHEN event_type='login_failure' THEN 1 END) AS failed_logins
            FROM website_events e JOIN monitored_sites s ON s.site_id=e.site_id WHERE s.owner_id=?""",
            (owner_id,)).fetchone()
        alerts = _execute(db, """SELECT a.* FROM security_alerts a JOIN monitored_sites s ON s.site_id=a.site_id
            WHERE s.owner_id=? ORDER BY a.created_at DESC LIMIT 100""", (owner_id,)).fetchall()
        blocks = _execute(db, """SELECT b.* FROM ip_block_requests b JOIN monitored_sites s ON s.site_id=b.site_id
            WHERE s.owner_id=? ORDER BY b.created_at DESC LIMIT 100""", (owner_id,)).fetchall()
    events = [dict(row) for row in rows]
    devices, browsers, os_counts = {}, {}, {}
    for e in events:
        devices[e["device_type"]] = devices.get(e["device_type"], 0) + 1
        browsers[e["browser_name"]] = browsers.get(e["browser_name"], 0) + 1
        os_counts[e["os_name"]] = os_counts.get(e["os_name"], 0) + 1
    return {
        "source": "live website integration events", "retention_days": RETENTION_DAYS,
        "connected_sites": int(sites["n"]), "page_views": int(totals["page_views"] or 0),
        "unique_ips": int(totals["unique_ips"] or 0),
        "successful_logins": int(totals["successful_logins"] or 0),
        "failed_logins": int(totals["failed_logins"] or 0),
        "devices": devices, "browsers": browsers, "operating_systems": os_counts,
        "recent_events": [{
            "site_id": e["site_id"], "event_type": e["event_type"], "ip_address": e["ip_address"],
            "device_type": e["device_type"], "operating_system": e["os_name"], "browser": e["browser_name"],
            "page_path": e["page_path"], "country": e["country"], "region": e["region"], "city": e["city"],
            "latitude": e["latitude"], "longitude": e["longitude"], "created_at": e["created_at"]
        } for e in events[:100]],
        "alerts": [dict(a) for a in alerts],
        "block_requests": [dict(b) for b in blocks],
        "blocking_mode": "approval_required_no_firewall_connected"
    }


def review_block(owner_id, request_id, approve):
    status = "approved_pending_firewall_integration" if approve else "rejected"
    with _connect() as db:
        row = _execute(db, """SELECT b.request_id FROM ip_block_requests b
            JOIN monitored_sites s ON s.site_id=b.site_id
            WHERE b.request_id=? AND s.owner_id=? AND b.status='pending_approval'""",
            (request_id, owner_id)).fetchone()
        if row is None:
            raise KeyError("Pending block recommendation not found.")
        _execute(db, "UPDATE ip_block_requests SET status=?, reviewed_at=? WHERE request_id=?",
                 (status, _now(), request_id))
    return {"ok": True, "status": status, "enforced": False}


def delete_site(owner_id, site_id):
    with _connect() as db:
        row = _execute(db, "SELECT site_id FROM monitored_sites WHERE site_id=? AND owner_id=?",
                       (site_id, owner_id)).fetchone()
        if row is None:
            raise KeyError("Website not found.")
        _execute(db, "DELETE FROM website_events WHERE site_id=?", (site_id,))
        _execute(db, "DELETE FROM security_alerts WHERE site_id=?", (site_id,))
        _execute(db, "DELETE FROM ip_block_requests WHERE site_id=?", (site_id,))
        _execute(db, "DELETE FROM monitored_sites WHERE site_id=? AND owner_id=?", (site_id, owner_id))
    return {"ok": True}
