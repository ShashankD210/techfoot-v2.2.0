import os
import tempfile
import unittest
from unittest.mock import patch

import techfoot_cli


class AtomicReportWriteTests(unittest.TestCase):
    def test_text_write_replaces_destination_with_complete_content(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "nested", "report.json")
            techfoot_cli._atomic_write_text(path, '{"complete": true}')
            with open(path, encoding="utf-8") as stream:
                self.assertEqual(stream.read(), '{"complete": true}')

    def test_failed_replace_preserves_existing_file_and_cleans_temp(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "report.json")
            with open(path, "w", encoding="utf-8") as stream:
                stream.write("previous")
            with patch("techfoot_cli.os.replace", side_effect=OSError("disk error")):
                with self.assertRaises(OSError):
                    techfoot_cli._atomic_write_text(path, "new content")
            with open(path, encoding="utf-8") as stream:
                self.assertEqual(stream.read(), "previous")
            self.assertEqual(os.listdir(directory), ["report.json"])

    def test_write_reports_emits_all_text_formats_without_optional_pdf(self):
        report = {"example": True}
        with tempfile.TemporaryDirectory() as directory:
            prefix = os.path.join(directory, "scan")
            with patch.object(techfoot_cli, "render_json", return_value='{"x": 1}'), \
                 patch.object(techfoot_cli, "render_markdown", return_value="# Scan"), \
                 patch.object(techfoot_cli, "render_html", return_value="<p>Scan</p>"), \
                 patch.object(techfoot_cli, "render_csv", return_value="x\\n1\\n"), \
                 patch.object(techfoot_cli, "render_pdf", return_value=False):
                written = techfoot_cli.write_reports(report, prefix)
            self.assertEqual(
                written,
                [prefix + ".json", prefix + ".md", prefix + ".html", prefix + ".csv"],
            )
            for path in written:
                self.assertTrue(os.path.isfile(path))
            self.assertFalse(os.path.exists(prefix + ".pdf"))


if __name__ == "__main__":
    unittest.main()
