import os
import unittest
from unittest.mock import patch

from backend import engine, storage


@unittest.skipUnless(os.environ.get("TEST_POSTGRES_URL"), "PostgreSQL integration service is not configured")
class PostgreSQLStorageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.url = os.environ["TEST_POSTGRES_URL"]
        with patch.object(storage, "DATABASE_URL", cls.url):
            with storage._connect() as db:
                for table in ("events", "audit", "endpoint_reports", "incidents", "meta"):
                    db.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
            storage.initialize()

    def test_postgres_seed_event_actions_and_endpoint_reports(self):
        with patch.object(storage, "DATABASE_URL", self.url):
            state = storage.get_state()
            self.assertEqual(len(state["alerts"]), 4)

            decision = engine.analyze_event({
                "type": "file", "asset": "PG-TEST",
                "outside_window": True, "file": "example.txt",
            })
            created = storage.record_event(decision, {"type": "file"})
            incident_id = created["incident"]["id"]
            self.assertTrue(incident_id.startswith("INC-"))

            storage.apply_action(incident_id, "note", "PostgreSQL integration test")
            self.assertEqual(storage.apply_action(incident_id, "resolve")["status"], "Resolved")

            report = storage.record_endpoint_report({
                "label": "CI Windows runner",
                "platform": "Windows",
                "os_version": "11",
                "checks": {"firewall": "enabled", "microsoft_defender": "unknown"},
            })
            self.assertTrue(report["ok"])
            reports = storage.list_endpoint_reports()
            self.assertEqual(reports[0]["label"], "CI Windows runner")

            storage.reset_custom()
            state = storage.get_state()
            self.assertFalse(any(item["id"] == incident_id for item in state["alerts"]))


if __name__ == "__main__":
    unittest.main()
