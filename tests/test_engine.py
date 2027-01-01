import unittest

from backend.engine import analyze_event


class AnalyzeEventBooleanValidationTests(unittest.TestCase):
    def test_login_accepts_json_boolean(self):
        result = analyze_event({
            "type": "login", "asset": "TEST-LOGIN",
            "failed_attempts": 6, "success": True,
        })
        self.assertTrue(result["detected"])

    def test_login_rejects_string_false(self):
        with self.assertRaisesRegex(ValueError, "JSON boolean"):
            analyze_event({
                "type": "login", "asset": "TEST-LOGIN",
                "failed_attempts": 6, "success": "false",
            })

    def test_file_event_rejects_string_false(self):
        with self.assertRaisesRegex(ValueError, "JSON boolean"):
            analyze_event({
                "type": "file", "asset": "TEST-FILE",
                "outside_window": "false",
            })

    def test_file_event_accepts_json_boolean(self):
        result = analyze_event({
            "type": "file", "asset": "TEST-FILE",
            "outside_window": False,
        })
        self.assertFalse(result["detected"])


if __name__ == "__main__":
    unittest.main()
