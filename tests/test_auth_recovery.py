import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend import auth_store


class PasswordRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp.name) / "accounts.db"
        self.patches = [
            patch.object(auth_store, "LOCAL_DB_PATH", self.db_path),
            patch.object(auth_store, "DATABASE_URL", ""),
        ]
        for item in self.patches:
            item.start()
        auth_store.initialize()
        self.user = auth_store.create_user("Test User", "test@example.com", "OriginalPassword123")

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.temp.cleanup()

    def test_reset_token_is_single_use_and_revokes_sessions(self):
        session, _ = auth_store.create_session(self.user["id"])
        request = auth_store.create_password_reset("TEST@example.com")
        self.assertIsNotNone(request)
        self.assertTrue(auth_store.find_session(session))
        self.assertTrue(auth_store.reset_password(request["token"], "ReplacementPassword456"))
        self.assertIsNone(auth_store.find_session(session))
        self.assertIsNone(auth_store.verify_user("test@example.com", "OriginalPassword123"))
        self.assertTrue(auth_store.verify_user("test@example.com", "ReplacementPassword456"))
        self.assertFalse(auth_store.reset_password(request["token"], "AnotherPassword789"))

    def test_unknown_email_does_not_create_reset_token(self):
        self.assertIsNone(auth_store.create_password_reset("missing@example.com"))

    def test_change_password_requires_current_password_and_revokes_other_sessions(self):
        session, _ = auth_store.create_session(self.user["id"])
        self.assertFalse(auth_store.change_password(self.user["id"], "WrongPassword123", "NewPassword456"))
        self.assertTrue(auth_store.change_password(self.user["id"], "OriginalPassword123", "NewPassword456"))
        self.assertIsNone(auth_store.find_session(session))
        self.assertTrue(auth_store.verify_user("test@example.com", "NewPassword456"))


if __name__ == "__main__":
    unittest.main()
