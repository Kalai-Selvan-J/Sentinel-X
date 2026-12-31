import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend import engine, storage


class StorageTests(unittest.TestCase):
    def test_seed_and_endpoint_report_round_trip(self):
        with tempfile.TemporaryDirectory() as folder:
            db_path = Path(folder) / "sentinel.db"
            with patch.object(storage, "DB_PATH", db_path), patch.object(storage, "DATABASE_URL", ""):
                storage.initialize()
                state = storage.get_state()
                self.assertEqual(len(state["alerts"]), 4)
                report = storage.record_endpoint_report({
                    "label": "Test laptop",
                    "platform": "Windows",
                    "os_version": "11",
                    "checks": {"firewall": "enabled", "microsoft_defender": "unknown"},
                })
                self.assertTrue(report["ok"])
                listed = storage.list_endpoint_reports()
                self.assertEqual(listed[0]["label"], "Test laptop")
                self.assertEqual(listed[0]["checks"]["firewall"], "enabled")

    def test_reset_custom_preserves_event_history_without_dangling_incident(self):
        with tempfile.TemporaryDirectory() as folder:
            db_path = Path(folder) / "sentinel.db"
            with patch.object(storage, "DB_PATH", db_path), patch.object(storage, "DATABASE_URL", ""):
                storage.initialize()
                decision = engine.analyze_event({
                    "type": "file", "asset": "TEST-RESET",
                    "outside_window": True, "file": "sample.txt",
                })
                created = storage.record_event(decision, {"type": "file"})
                incident_id = created["incident"]["id"]
                storage.reset_custom()
                with sqlite3.connect(db_path) as db:
                    self.assertIsNone(db.execute(
                        "SELECT id FROM incidents WHERE id=?", (incident_id,)
                    ).fetchone())
                    self.assertEqual(db.execute(
                        "SELECT COUNT(*) FROM events WHERE incident_id=?", (incident_id,)
                    ).fetchone()[0], 0)
                    self.assertGreater(db.execute(
                        "SELECT COUNT(*) FROM events"
                    ).fetchone()[0], 0)

    def test_rejects_unsupported_endpoint_values(self):
        with tempfile.TemporaryDirectory() as folder:
            db_path = Path(folder) / "sentinel.db"
            with patch.object(storage, "DB_PATH", db_path), patch.object(storage, "DATABASE_URL", ""):
                storage.initialize()
                with self.assertRaises(ValueError):
                    storage.record_endpoint_report({
                        "label": "Bad label", "platform": "Windows", "os_version": "11",
                        "checks": {"firewall": "yes", "microsoft_defender": "enabled"},
                    })


class EngineInputTests(unittest.TestCase):
    def test_string_false_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "JSON boolean"):
            engine.analyze_event({
                "type": "login", "asset": "TEST", "failed_attempts": 6, "success": "false"
            })
        with self.assertRaisesRegex(ValueError, "JSON boolean"):
            engine.analyze_event({
                "type": "file", "asset": "TEST", "outside_window": "false"
            })

    def test_json_boolean_is_accepted(self):
        result = engine.analyze_event({
            "type": "login", "asset": "TEST", "failed_attempts": 6, "success": True
        })
        self.assertTrue(result["detected"])


if __name__ == "__main__":
    unittest.main()
