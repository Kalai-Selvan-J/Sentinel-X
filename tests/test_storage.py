import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend import engine, storage


class ResetCustomTests(unittest.TestCase):
    def test_reset_detaches_events_before_deleting_custom_incidents(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            database_path = Path(temp_dir) / "sentinel.db"
            with patch.object(storage, "DB_PATH", database_path):
                storage.initialize()
                decision = engine.analyze_event({
                    "type": "file", "asset": "TEST-RESET",
                    "outside_window": True, "file": "sample.txt",
                })
                created = storage.record_event(decision, {"type": "file"})
                incident_id = created["incident"]["id"]

                with sqlite3.connect(database_path) as db:
                    before = db.execute(
                        "SELECT COUNT(*) FROM events WHERE incident_id=?",
                        (incident_id,),
                    ).fetchone()[0]
                self.assertGreater(before, 0)

                storage.reset_custom()

                with sqlite3.connect(database_path) as db:
                    remaining = db.execute(
                        "SELECT id FROM incidents WHERE id=?", (incident_id,)
                    ).fetchone()
                    linked = db.execute(
                        "SELECT COUNT(*) FROM events WHERE incident_id=?",
                        (incident_id,),
                    ).fetchone()[0]

                self.assertIsNone(remaining)
                self.assertEqual(linked, 0)


if __name__ == "__main__":
    unittest.main()
