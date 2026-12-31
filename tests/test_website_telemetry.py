import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend import telemetry, auth_store


class WebsiteTelemetryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp.name) / "telemetry.db"
        self.db_patch = patch.object(auth_store, "LOCAL_DB_PATH", self.db_path)
        self.url_patch = patch.object(auth_store, "DATABASE_URL", "")
        self.db_patch.start()
        self.url_patch.start()
        telemetry.initialize()

    def tearDown(self):
        self.url_patch.stop()
        self.db_patch.stop()
        self.temp.cleanup()

    def test_register_page_views_and_owner_scoped_dashboard(self):
        site = telemetry.register_site("owner-a", "Customer portal", "https://portal.example.com")
        resolved = telemetry.site_for_token(site["token"])
        self.assertEqual(resolved["owner_id"], "owner-a")
        self.assertIsNone(telemetry.site_for_token(site["server_token"]))
        self.assertIsNone(telemetry.site_for_token(site["token"], server=True))
        self.assertEqual(telemetry.site_for_token(site["server_token"], server=True)["owner_id"], "owner-a")
        telemetry.ingest(
            resolved, "203.0.113.10",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
            {"event_type": "page_view", "page_path": "/login", "referrer": ""}
        )
        own = telemetry.dashboard("owner-a")
        other = telemetry.dashboard("owner-b")
        self.assertEqual(own["connected_sites"], 1)
        self.assertEqual(own["page_views"], 1)
        self.assertEqual(own["unique_ips"], 1)
        self.assertEqual(own["recent_events"][0]["device_type"], "Desktop")
        self.assertEqual(own["recent_events"][0]["operating_system"], "Windows")
        self.assertEqual(own["recent_events"][0]["browser"], "Chrome")
        self.assertEqual(other["connected_sites"], 0)
        self.assertEqual(other["page_views"], 0)

    def test_login_events_need_trusted_server_credential(self):
        site = telemetry.register_site("owner-a", "Portal", "https://portal.example.com")
        browser_site = telemetry.site_for_token(site["token"])
        with self.assertRaises(ValueError):
            telemetry.ingest(browser_site, "203.0.113.10", "Mozilla",
                             {"event_type": "login_failure"})
        server_site = telemetry.site_for_token(site["server_token"], server=True)
        with self.assertRaises(ValueError):
            telemetry.ingest(server_site, "203.0.113.10", "Mozilla",
                             {"event_type": "login_failure"})
        result = telemetry.ingest(server_site, "203.0.113.10", "Mozilla/5.0",
                                  {"event_type": "login_success", "account_ref": "opaque-user-1", "visitor_ip": "203.0.113.10"},
                                  trusted_server=True, server_token=site["server_token"])
        self.assertEqual(result["event_type"], "login_success")
        event = telemetry.dashboard("owner-a")["recent_events"][0]
        self.assertEqual(event["event_type"], "login_success")

    def test_repeated_failures_create_alert_and_approval_only_block_request(self):
        site = telemetry.register_site("owner-a", "Portal", "https://portal.example.com")
        server_site = telemetry.site_for_token(site["server_token"], server=True)
        for _ in range(5):
            telemetry.ingest(server_site, "198.51.100.25", "Mozilla/5.0",
                             {"event_type": "login_failure", "account_ref": "opaque-account", "visitor_ip": "198.51.100.25"},
                             trusted_server=True, server_token=site["server_token"])
        stats = telemetry.dashboard("owner-a")
        self.assertEqual(stats["failed_logins"], 5)
        self.assertEqual(len(stats["alerts"]), 1)
        self.assertEqual(stats["alerts"][0]["alert_type"], "repeated_login_failures")
        self.assertEqual(len(stats["block_requests"]), 1)
        request_id = stats["block_requests"][0]["request_id"]
        self.assertEqual(stats["block_requests"][0]["status"], "pending_approval")
        reviewed = telemetry.review_block("owner-a", request_id, True)
        self.assertFalse(reviewed["enforced"])
        self.assertEqual(reviewed["status"], "approved_pending_firewall_integration")
        with self.assertRaises(KeyError):
            telemetry.review_block("owner-b", request_id, True)

    def test_origin_and_event_validation(self):
        with self.assertRaises(ValueError):
            telemetry.register_site("owner-a", "Bad origin", "https://example.com/path")
        site = telemetry.register_site("owner-a", "Portal", "https://portal.example.com")
        with self.assertRaises(ValueError):
            telemetry.ingest(site, "203.0.113.10", "Mozilla",
                             {"event_type": "login"})
        with self.assertRaises(ValueError):
            telemetry.ingest(site, "203.0.113.10", "Mozilla",
                             {"event_type": "page_view", "page_path": "https://evil.example"})
        with self.assertRaises(ValueError):
            telemetry.ingest(telemetry.site_for_token(site["server_token"], server=True),
                             "203.0.113.10", "Mozilla",
                             {"event_type": "login_failure", "account_ref": "x" * 257, "visitor_ip": "203.0.113.10"},
                             trusted_server=True, server_token=site["server_token"])


if __name__ == "__main__":
    unittest.main()
