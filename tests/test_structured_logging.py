import json
import logging
import unittest

from techfoot.logging_utils import JsonFormatter, redact_target


class StructuredLoggingTests(unittest.TestCase):
    def test_json_formatter_includes_scan_context(self):
        record = logging.LogRecord("techfoot", logging.INFO, "", 0,
                                   "scan_completed", (), None)
        record.event = "scan_completed"
        record.target = "https://example.test"
        record.duration_seconds = 1.25
        payload = json.loads(JsonFormatter().format(record))
        self.assertEqual(payload["event"], "scan_completed")
        self.assertEqual(payload["target"], "https://example.test")
        self.assertEqual(payload["duration_seconds"], 1.25)

    def test_target_query_and_fragment_are_redacted(self):
        self.assertEqual(
            redact_target("https://example.test/path?token=secret#section"),
            "https://example.test/path",
        )


if __name__ == "__main__":
    unittest.main()
