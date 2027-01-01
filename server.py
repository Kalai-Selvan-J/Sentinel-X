"""Secure-Scope local and hosted HTTP server with account authentication."""
from http.cookies import SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ipaddress
from urllib.parse import urlparse, unquote
import hashlib
import hmac
import json
import os
import re
import threading
import time
import webbrowser

from backend import engine, storage, auth_store, telemetry, mailer, assistant

ROOT = Path(__file__).resolve().parent
IS_HOSTED = bool(os.environ.get("PORT"))
HOST = "0.0.0.0" if IS_HOSTED else "127.0.0.1"
PORT = int(os.environ.get("PORT", "8765"))
ACCESS_KEY = os.environ.get("SENTINEL_ACCESS_KEY", "")
SESSION_COOKIE = "sentinel_session"
MAX_LOGIN_ATTEMPTS = 8
LOGIN_WINDOW_SECONDS = 900
_login_attempts = {}
_login_lock = threading.Lock()
_password_reset_attempts = {}
_password_reset_lock = threading.Lock()
_telemetry_rate = {}
_telemetry_lock = threading.Lock()


class Handler(SimpleHTTPRequestHandler):
    server_version = "SecureScope/1.1"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def log_message(self, fmt, *args):
        # Do not log request bodies, account identifiers, or password-reset tokens.
        message = fmt % args
        message = re.sub(r"(/account\.html)\?reset_token=[^&\s]+", r"\1?[reset-token-redacted]", message)
        print("[http] " + message)

    def _json(self, code, data, extra_headers=None):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for name, value in extra_headers.items():
                self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _body(self, max_size=65536):
        raw_length = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_length)
        except (TypeError, ValueError):
            raise ValueError("Invalid Content-Length header.")
        if length < 0:
            raise ValueError("Invalid Content-Length header.")
        if length > max_size:
            raise ValueError("Request is too large.")
        raw = self.rfile.read(length)
        payload = json.loads(raw.decode("utf-8")) if raw else {}
        if not isinstance(payload, dict):
            raise ValueError("Request must contain a JSON object.")
        return payload

    def _cookie_token(self):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
            morsel = cookie.get(SESSION_COOKIE)
            return morsel.value if morsel else ""
        except Exception:
            return ""

    def _current_user(self):
        return auth_store.find_session(self._cookie_token())

    def _same_origin(self):
        origin = self.headers.get("Origin", "")
        host = self.headers.get("Host", "")
        if not origin or not host:
            return False
        parsed = urlparse(origin)
        return parsed.scheme in {"http", "https"} and hmac.compare_digest(parsed.netloc.lower(), host.lower())

    def _authorized(self, allow_endpoint_key=False):
        if allow_endpoint_key and ACCESS_KEY:
            supplied = self.headers.get("Authorization", "")
            if hmac.compare_digest(supplied, "Bearer " + ACCESS_KEY):
                return True
        if self._current_user():
            return True
        self._json(401, {"error": "Sign in to continue.", "auth_required": True})
        return False

    def _cookie_header(self, token, expires=None):
        secure = IS_HOSTED or self.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower() == "https"
        parts = [f"{SESSION_COOKIE}={token}", "Path=/", "HttpOnly", "SameSite=Strict"]
        if expires is None:
            parts.append("Max-Age=0")
        else:
            max_age = max(0, int(expires.timestamp() - time.time()))
            parts.append(f"Max-Age={max_age}")
        if secure:
            parts.append("Secure")
        return "; ".join(parts)

    def _redirect_to_account(self):
        self.send_response(303)
        self.send_header("Location", "/account.html")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _auth_request_allowed(self):
        if self._same_origin():
            return True
        self._json(403, {"error": "This account request came from an unexpected website."})
        return False

    def _client_ip(self):
        candidates = self.headers.get("X-Forwarded-For", "").split(",")
        for candidate in reversed(candidates):
            try:
                return str(ipaddress.ip_address(candidate.strip()))
            except ValueError:
                continue
        try:
            return str(ipaddress.ip_address(self.client_address[0]))
        except ValueError:
            return "unknown"

    def _rate_allowed(self, key):
        now = time.monotonic()
        with _telemetry_lock:
            recent = [stamp for stamp in _telemetry_rate.get(key, []) if now - stamp < 60]
            if len(recent) >= 120:
                _telemetry_rate[key] = recent
                return False
            recent.append(now)
            _telemetry_rate[key] = recent
            return True

    def do_OPTIONS(self):
        if urlparse(self.path).path != "/api/website-events":
            return self._json(404, {"error": "Not found."})
        token = self.headers.get("Authorization", "").replace("Bearer ", "", 1)
        site = telemetry.site_for_token(token)
        origin = self.headers.get("Origin", "")
        if not site or origin != site["origin"]:
            return self._json(403, {"error": "Website origin is not registered for this site token."})
        return self._json(200, {}, {
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Methods": "POST, OPTIONS",
            "Access-Control-Allow-Headers": "Authorization, Content-Type",
            "Access-Control-Max-Age": "600",
            "Vary": "Origin",
        })

    def do_GET(self):
        path = urlparse(self.path).path
        # Give first-time visitors a public project overview; dashboard pages remain authenticated.
        if path == "/":
            self.path = "/showcase.html"
            path = "/showcase.html"
        if path == "/api/health":
            return self._json(200, {"ok": True, "service": "Secure-Scope", "accounts": "enabled"})
        if path == "/api/auth/session":
            user = self._current_user()
            return self._json(200, {"authenticated": bool(user), "user": user})
        if path in {"/index.html", "/software-lab.html", "/website-monitor.html", "/command-center.html", "/global-map.html", "/test-site.html", "/change-password.html", "/ai-assistant.html"} and not self._current_user():
            return self._redirect_to_account()
        if path.startswith("/api/") and not self._authorized():
            return
        if path == "/api/state":
            return self._json(200, storage.get_state())
        if path == "/api/endpoints":
            return self._json(200, {"reports": storage.list_endpoint_reports()})
        if path == "/api/sites":
            return self._json(200, {"sites": telemetry.list_sites(self._current_user()["id"])})
        if path == "/api/website-analytics":
            return self._json(200, telemetry.dashboard(self._current_user()["id"]))
        if path == "/api/assistant/overview":
            return self._json(200, assistant.overview(self._current_user()))
        # Serve only the reviewed Windows companion at one fixed download path.
        # Do not expose arbitrary files under /downloads.
        if path == "/downloads/SENTINEL-X-Endpoint-Check-Windows-x64.zip":
            archive = ROOT / "downloads" / "SENTINEL-X-Endpoint-Check-Windows-x64.zip"
            if not archive.is_file():
                self.send_error(404, "Endpoint download is unavailable")
                return
            content = archive.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Content-Disposition", 'attachment; filename="SENTINEL-X-Endpoint-Check-Windows-x64.zip"')
            self.send_header("X-Content-Type-Options", "nosniff")
            # The download is versioned by the deployed repository state; avoid stale browser/proxy ZIP copies.
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
            self.send_header("Pragma", "no-cache")
            self.end_headers()
            self.wfile.write(content)
            return
        # Serve only the intended web pages. Never expose Python source, databases,
        # configuration, or project notes through SimpleHTTPRequestHandler.
        if path not in {"/", "/index.html", "/account.html", "/change-password.html", "/showcase.html", "/software-lab.html", "/website-monitor.html", "/command-center.html", "/global-map.html", "/test-site.html", "/ai-assistant.html"}:
            self.send_error(404, "Not found")
            return
        return super().do_GET()

    def do_DELETE(self):
        path = urlparse(self.path).path
        if not path.startswith("/api/sites/"):
            return self._json(404, {"error": "Endpoint not found."})
        if not self._authorized():
            return
        if not self._same_origin():
            return self._json(403, {"error": "This request came from an unexpected website."})
        site_id = unquote(path.rsplit("/", 1)[-1])
        try:
            return self._json(200, telemetry.delete_site(self._current_user()["id"], site_id))
        except KeyError as exc:
            return self._json(404, {"error": str(exc).strip("'")})

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/website-events":
            token = self.headers.get("Authorization", "").replace("Bearer ", "", 1)
            site = telemetry.site_for_token(token)
            origin = self.headers.get("Origin", "")
            if not site or origin != site["origin"]:
                return self._json(403, {"error": "Unregistered website origin or invalid site token."})
            client_ip = self._client_ip()
            if not self._rate_allowed(site["site_id"] + ":" + client_ip):
                return self._json(429, {"error": "Website event rate limit exceeded."}, {
                    "Access-Control-Allow-Origin": origin, "Vary": "Origin"
                })
            try:
                result = telemetry.ingest(site, client_ip, self.headers.get("User-Agent", ""),
                                          self._body(max_size=4096))
                return self._json(201, result, {
                    "Access-Control-Allow-Origin": origin,
                    "Vary": "Origin",
                })
            except (ValueError, json.JSONDecodeError) as exc:
                return self._json(400, {"error": str(exc)}, {
                    "Access-Control-Allow-Origin": origin, "Vary": "Origin"
                })
        if path == "/api/website-auth-events":
            # This endpoint is server-to-server. Keep this credential out of browser code.
            authorization = self.headers.get("Authorization", "")
            token = authorization[7:] if authorization.startswith("Bearer ") else ""
            site = telemetry.site_for_token(token, server=True)
            if not site:
                return self._json(401, {"error": "Invalid website server credential."})
            client_ip = self._client_ip()
            if not self._rate_allowed(site["site_id"] + ":auth:" + client_ip):
                return self._json(429, {"error": "Login telemetry rate limit exceeded."})
            try:
                result = telemetry.ingest(site, client_ip, self.headers.get("User-Agent", ""),
                                          self._body(max_size=4096), trusted_server=True,
                                          server_token=token)
                return self._json(201, result)
            except (ValueError, json.JSONDecodeError) as exc:
                return self._json(400, {"error": str(exc)})
        if path in {"/api/auth/register", "/api/auth/login", "/api/auth/logout", "/api/auth/reset-request", "/api/auth/reset-confirm", "/api/auth/change-password"}:
            if not self._auth_request_allowed():
                return
            return self._handle_auth(path)
        if path.startswith("/api/") and not self._authorized(allow_endpoint_key=path == "/api/endpoints/report"):
            return
        if not self._same_origin() and not (path == "/api/endpoints/report" and ACCESS_KEY and
                hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + ACCESS_KEY)):
            return self._json(403, {"error": "This request came from an unexpected website."})
        try:
            if path == "/api/assistant/settings":
                payload = self._body(max_size=4096)
                return self._json(200, {"settings": assistant.set_mode(self._current_user()["id"], payload.get("mode"))})
            if path == "/api/assistant/drafts":
                payload = self._body(max_size=4096)
                result = assistant.create_draft(self._current_user(), payload.get("category"), payload.get("mode"))
                return self._json(201, result)
            if path == "/api/assistant/send":
                payload = self._body(max_size=4096)
                result = assistant.send_draft(self._current_user(), str(payload.get("draft_id", "")),
                                              approve=payload.get("approve") is True)
                return self._json(200, result)
            if path == "/api/demo-auth-event":
                payload = self._body(max_size=4096)
                event_type = payload.get("event_type")
                if event_type not in {"login_success", "login_failure"}:
                    raise ValueError("event_type must be login_success or login_failure.")
                site = telemetry.site_for_owner(self._current_user()["id"], str(payload.get("site_id", "")))
                if not site:
                    return self._json(404, {"error": "Test website not found for this account."})
                if self.headers.get("Origin", "") != site["origin"]:
                    return self._json(403, {"error": "Test events must come from the registered website origin."})
                client_ip = self._client_ip()
                result = telemetry.ingest(site, client_ip, self.headers.get("User-Agent", ""),
                    {"event_type": event_type, "visitor_ip": client_ip, "account_ref": "sentinel-x-demo-user"},
                    trusted_server=True, server_token="sentinel-x-demo-only")
                return self._json(201, {"ok": True, "event_type": event_type,
                    "received_at": result["received_at"], "simulated": True})
            if path == "/api/sites":
                payload = self._body(max_size=8192)
                site = telemetry.register_site(self._current_user()["id"], payload.get("name"), payload.get("origin"))
                return self._json(201, site)
            if path == "/api/block-requests/review":
                payload = self._body(max_size=4096)
                approved = payload.get("approve")
                if not isinstance(approved, bool):
                    raise ValueError("approve must be true or false.")
                result = telemetry.review_block(self._current_user()["id"],
                                                 str(payload.get("request_id", "")), approved)
                return self._json(200, result)
            if path == "/api/software-scan":
                from backend import software_scan
                payload = self._body(max_size=2_500_000)
                result = software_scan.scan_files(payload.get("files", []))
                storage.apply_audit_only("Software project scan", f"{result['files_scanned']} files · {result['finding_count']} potential findings")
                return self._json(200, result)
            if path == "/api/endpoints/report":
                payload = self._body(max_size=8192)
                result = storage.record_endpoint_report(payload)
                return self._json(201, result)
            if path == "/api/events":
                payload = self._body()
                decision = engine.analyze_event(payload)
                return self._json(201, storage.record_event(decision, payload))
            if path == "/api/metrics/tick":
                return self._json(200, storage.tick_metrics())
            if path == "/api/scenarios/evaluate":
                result = engine.evaluate_sample_suite()
                storage.apply_audit_only("Scenario evaluation run", result["notice"])
                return self._json(200, result)
            if path == "/api/reset-custom":
                return self._json(200, storage.reset_custom())
            if path.startswith("/api/incidents/") and path.endswith("/actions"):
                parts = path.strip("/").split("/")
                incident_id = unquote(parts[2])
                payload = self._body()
                result = storage.apply_action(incident_id, str(payload.get("action", "")), str(payload.get("note", "")))
                return self._json(200, result)
            return self._json(404, {"error": "Endpoint not found."})
        except KeyError as exc:
            return self._json(404, {"error": str(exc).strip("'")})
        except (ValueError, json.JSONDecodeError) as exc:
            return self._json(400, {"error": str(exc)})
        except RuntimeError as exc:
            return self._json(503, {"error": str(exc)})
        except Exception as exc:
            print(f"[error] {type(exc).__name__}: {exc}")
            return self._json(500, {"error": "Secure-Scope could not complete that action."})

    def _handle_auth(self, path):
        try:
            payload = self._body(max_size=8192)
            if path == "/api/auth/logout":
                auth_store.delete_session(self._cookie_token())
                return self._json(200, {"ok": True}, {"Set-Cookie": self._cookie_header("")})

            if path == "/api/auth/reset-request":
                email = auth_store.normalize_email(payload.get("email", ""))
                if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or len(email) > 254:
                    return self._json(400, {"error": "Enter a valid email address."})
                if not mailer.is_configured():
                    return self._json(503, {"error": "Password recovery email is not configured yet. Please contact the project administrator."})
                now = time.monotonic()
                ip_key = self._client_ip()
                with _password_reset_lock:
                    attempts = [stamp for stamp in _password_reset_attempts.get(ip_key, []) if now - stamp < 3600]
                    if len(attempts) >= 5:
                        _password_reset_attempts[ip_key] = attempts
                        return self._json(429, {"error": "Too many recovery requests. Try again later."})
                    attempts.append(now)
                    _password_reset_attempts[ip_key] = attempts
                request = auth_store.create_password_reset(email)
                if request:
                    mailer.send_password_reset(request["user"]["email"], request["user"]["name"], request["token"])
                return self._json(200, {"ok": True, "message": "If an account exists for that address, a password reset link has been sent. Check your inbox and spam folder."})

            if path == "/api/auth/reset-confirm":
                token = payload.get("token", "")
                password = payload.get("password", "")
                if not isinstance(password, str) or len(password) < 12 or len(password.encode("utf-8")) > 512:
                    return self._json(400, {"error": "Use a new password with at least 12 characters."})
                if not auth_store.reset_password(token, password):
                    return self._json(400, {"error": "This reset link is invalid or has expired. Request a new one."})
                return self._json(200, {"ok": True, "message": "Password updated. Sign in with your new password."})

            if path == "/api/auth/change-password":
                user = self._current_user()
                if not user:
                    return self._json(401, {"error": "Sign in again before changing your password."})
                current_password = payload.get("current_password", "")
                new_password = payload.get("new_password", "")
                if not isinstance(current_password, str) or not isinstance(new_password, str):
                    return self._json(400, {"error": "Enter your current password and a new password."})
                if len(new_password) < 12 or len(new_password.encode("utf-8")) > 512:
                    return self._json(400, {"error": "Use a new password with at least 12 characters."})
                if not auth_store.change_password(user["id"], current_password, new_password):
                    return self._json(400, {"error": "Your current password is incorrect."})
                token, expires = auth_store.create_session(user["id"])
                return self._json(200, {"ok": True, "message": "Password changed. Other sessions have been signed out."},
                                  {"Set-Cookie": self._cookie_header(token, expires)})

            email = auth_store.normalize_email(payload.get("email", ""))
            if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or len(email) > 254:
                return self._json(400, {"error": "Enter a valid email address."})
            if path == "/api/auth/register":
                name = str(payload.get("name", "")).strip()
                password = payload.get("password", "")
                if not isinstance(password, str) or len(password) < 12 or len(password.encode("utf-8")) > 512:
                    return self._json(400, {"error": "Use a password with at least 12 characters."})
                if not name or len(name) > 80:
                    return self._json(400, {"error": "Enter your name (up to 80 characters)."})
                user = auth_store.create_user(name, email, password)
            else:
                password = payload.get("password", "")
                if not isinstance(password, str) or len(password.encode("utf-8")) > 512:
                    return self._json(400, {"error": "Email or password is incorrect."})
                now = time.monotonic()
                with _login_lock:
                    attempts = [stamp for stamp in _login_attempts.get(email, []) if now - stamp < LOGIN_WINDOW_SECONDS]
                    if len(attempts) >= MAX_LOGIN_ATTEMPTS:
                        _login_attempts[email] = attempts
                        return self._json(429, {"error": "Too many sign-in attempts. Wait 15 minutes, then try again."})
                    attempts.append(now)
                    _login_attempts[email] = attempts
                user = auth_store.verify_user(email, password)
                if not user:
                    return self._json(401, {"error": "Email or password is incorrect."})
                with _login_lock:
                    _login_attempts.pop(email, None)
            token, expires = auth_store.create_session(user["id"])
            return self._json(200 if path.endswith("login") else 201,
                              {"ok": True, "user": {"name": user["name"], "email": user["email"]}},
                              {"Set-Cookie": self._cookie_header(token, expires)})
        except ValueError as exc:
            return self._json(409, {"error": str(exc)})
        except Exception as exc:
            print(f"[auth error] {type(exc).__name__}: {exc}")
            return self._json(500, {"error": "Account service is unavailable. Try again shortly."})


def main():
    storage.initialize()
    auth_store.initialize()
    telemetry.initialize()
    assistant.initialize()
    url = f"http://127.0.0.1:{PORT}/account.html"
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print("=" * 58)
    print("Secure-Scope account service is ready")
    print(f"Website: {url if not IS_HOSTED else 'hosted URL'}")
    print("Account records use PostgreSQL when DATABASE_URL is configured; otherwise local SQLite.")
    print("Local access only. Press Ctrl+C to stop the service." if not IS_HOSTED else "Hosted mode enabled.")
    print("=" * 58)
    if not IS_HOSTED:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Secure-Scope local engine...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

