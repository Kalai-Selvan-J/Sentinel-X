"""Local-only HTTP and JSON API for the SENTINEL-X demo."""
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, unquote
import json
import os
import hmac
import threading
import webbrowser

from backend import engine, storage, software_scan

ROOT = Path(__file__).resolve().parent
HOST = "0.0.0.0" if os.environ.get("PORT") else "127.0.0.1"
PORT = int(os.environ.get("PORT", "8765"))
ACCESS_KEY = os.environ.get("SENTINEL_ACCESS_KEY", "")


class Handler(SimpleHTTPRequestHandler):
    server_version = "SentinelLocal/1.0"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def log_message(self, fmt, *args):
        print("[http] " + fmt % args)

    def _json(self, code, data):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _body(self, max_size=65536):
        length = int(self.headers.get("Content-Length", "0"))
        if length > max_size:
            raise ValueError("Request is too large for this local demo.")
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8")) if raw else {}

    def _authorized(self):
        if not ACCESS_KEY:
            return True
        supplied = self.headers.get("Authorization", "")
        expected = "Bearer " + ACCESS_KEY
        if hmac.compare_digest(supplied, expected):
            return True
        self._json(401, {"error": "Enter the SENTINEL-X demo access key to continue."})
        return False

    def do_GET(self):
        path = urlparse(self.path).path
        if path.startswith("/api/") and path != "/api/health" and not self._authorized():
            return
        if path == "/api/health":
            return self._json(200, {"ok": True, "service": "SENTINEL-X local engine", "database": str(storage.DB_PATH.name)})
        if path == "/api/state":
            return self._json(200, storage.get_state())
        if path == "/api/endpoints":
            return self._json(200, {"reports": storage.list_endpoint_reports()})
        return super().do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        if path.startswith("/api/") and not self._authorized():
            return
        try:
            if path == "/api/software-scan":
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
        except Exception as exc:
            print(f"[error] {type(exc).__name__}: {exc}")
            return self._json(500, {"error": "The local service could not complete that action."})


def main():
    storage.initialize()
    url = f"http://127.0.0.1:{PORT}/index.html"
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print("=" * 58)
    print("SENTINEL-X local engine is ready")
    print(f"Dashboard: {url}")
    print(f"SQLite data: {storage.DB_PATH}")
    print("Local access only. Press Ctrl+C to stop the service.")
    print("=" * 58)
    if not os.environ.get("PORT"):
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping SENTINEL-X local engine...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
