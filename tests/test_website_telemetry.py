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

    def test_register_ingest_and_owner_scoped_dashboard(self):
        site = telemetry.register_site("owner-a", "Customer portal", "https://portal.example.com")
        resolved = telemetry.site_for_token(site["token"])
        self.assertEqual(resolved["owner_id"], "owner-a")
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

    def test_origin_and_event_validation(self):
        with self.assertRaises(ValueError):
            telemetry.register_site("owner-a", "Bad origin", "https://example.com/path")
        site = telemetry.register_site("owner-a", "Portal", "https://portal.example.com")
        with self.assertRaises(ValueError):
            telemetry.ingest(site, "203.0.113.10", "Mozilla", {"event_type": "login"})
        with self.assertRaises(ValueError):
            telemetry.ingest(site, "203.0.113.10", "Mozilla", {"event_type": "page_view", "page_path": "https://evil.example"})

if __name__ == "__main__":
    unittest.main()
