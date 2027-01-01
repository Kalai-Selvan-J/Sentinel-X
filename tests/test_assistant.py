import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend import assistant, auth_store


class AssistantTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        db_path = Path(self.temp.name) / "accounts.db"
        self.patches = [
            patch.object(auth_store, "LOCAL_DB_PATH", db_path),
            patch.object(auth_store, "DATABASE_URL", ""),
            patch.object(assistant.storage, "get_state", return_value={
                "alerts": [
                    {"title": "Sample critical alert", "sev": "critical", "status": "Open",
                     "desc": "Fictional sample event"},
                    {"title": "Resolved low alert", "sev": "low", "status": "Resolved", "desc": "Done"},
                ],
                "metrics": {"events_ingested": 10},
            }),
        ]
        for item in self.patches:
            item.start()
        auth_store.initialize()
        assistant.initialize()
        self.user = auth_store.create_user("Assistant Test", "assistant@example.com", "LongTestPassword123")

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.temp.cleanup()

    def test_default_policy_is_both_and_draft_is_pending(self):
        self.assertEqual(assistant.overview(self.user)["settings"]["mode"], "both")
        draft = assistant.create_draft(self.user, "security_review", "approval")
        self.assertEqual(draft["status"], "pending")
        self.assertIn("sample/demo data", draft["body"])

    def test_automatic_mode_can_be_disabled(self):
        assistant.set_mode(self.user["id"], "approval")
        with self.assertRaises(ValueError):
            assistant.create_draft(self.user, "daily_summary", "automatic")

    def test_send_requires_smtp_and_approval(self):
        draft = assistant.create_draft(self.user, "security_review", "approval")
        with self.assertRaises(ValueError):
            assistant.send_draft(self.user, draft["draft_id"], approve=False)
        with patch.object(assistant.mailer, "is_configured", return_value=True), \
             patch.object(assistant.mailer, "send_notification") as send:
            result = assistant.send_draft(self.user, draft["draft_id"], approve=True)
        send.assert_called_once()
        self.assertEqual(result["status"], "sent")


if __name__ == "__main__":
    unittest.main()
