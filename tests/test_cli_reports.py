import os
import tempfile
import unittest
from contextlib import ExitStack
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
            with ExitStack() as stack:
                stack.enter_context(patch.object(techfoot_cli, "render_json", return_value='{"x": 1}'))
                stack.enter_context(patch.object(techfoot_cli, "render_markdown", return_value="# Scan"))
                stack.enter_context(patch.object(techfoot_cli, "render_html", return_value="<p>Scan</p>"))
                stack.enter_context(patch.object(techfoot_cli, "render_csv", return_value="x\\n1\\n"))
                stack.enter_context(patch.object(techfoot_cli, "render_pdf", return_value=False))
                written = techfoot_cli.write_reports(report, prefix)
            self.assertEqual(
                written,
                [prefix + ".json", prefix + ".md", prefix + ".html", prefix + ".csv"],
            )
            for path in written:
                self.assertTrue(os.path.isfile(path))
            self.assertFalse(os.path.exists(prefix + ".pdf"))


class CliEndToEndTests(unittest.TestCase):
    def _run_cli(self, scan_side_effect=None, report_side_effect=None):
        argv = [
            "techfoot", "--url", "https://example.com",
            "--no-cve", "--no-dns", "--no-subdomains", "--no-whois",
            "--no-tls", "--no-favicon", "--no-headers", "--no-probe",
            "--output", "unused-report",
        ]
        report = {"risk_summary": {"level": "LOW", "score": 0}, "total_cves": 0}
        with ExitStack() as stack:
            stack.enter_context(patch("sys.argv", argv))
            stack.enter_context(patch.object(techfoot_cli, "configure_logging"))
            stack.enter_context(patch.object(techfoot_cli, "resolve_nvd_api_key", return_value=None))
            stack.enter_context(patch.object(techfoot_cli, "validate_target_url", side_effect=lambda value, **kwargs: value))
            scan = stack.enter_context(patch.object(
                techfoot_cli, "scan_target", side_effect=scan_side_effect or [report]
            ))
            writer = stack.enter_context(patch.object(
                techfoot_cli, "write_reports", side_effect=report_side_effect or [["unused-report.json"]]
            ))
            stack.enter_context(patch.object(techfoot_cli, "safe_print"))
            result = techfoot_cli.main()
        return result, scan, writer

    def test_cli_success_scans_and_writes_reports(self):
        result, scan, writer = self._run_cli()
        self.assertEqual(result, 0)
        scan.assert_called_once()
        writer.assert_called_once()

    def test_cli_scan_failure_returns_nonzero_and_skips_report_write(self):
        result, scan, writer = self._run_cli(scan_side_effect=RuntimeError("simulated scan failure"))
        self.assertEqual(result, 1)
        scan.assert_called_once()
        writer.assert_not_called()

    def test_cli_report_write_failure_returns_nonzero_without_logging_exception_text(self):
        with patch.object(techfoot_cli, "log_event") as event:
            result, scan, writer = self._run_cli(
                report_side_effect=OSError("secret-bearing disk error")
            )
        self.assertEqual(result, 1)
        scan.assert_called_once()
        writer.assert_called_once()
        self.assertNotIn("error", event.call_args.kwargs)

    def test_cli_scans_multiple_targets_and_writes_each_report(self):
        report = {"risk_summary": {"level": "LOW", "score": 0}, "total_cves": 0}
        with tempfile.TemporaryDirectory() as directory:
            target_file = os.path.join(directory, "targets.txt")
            with open(target_file, "w", encoding="utf-8") as stream:
                stream.write("https://one.example\\nhttps://two.example\\n")
            argv = [
                "techfoot", "--file", target_file, "--workers", "2",
                "--no-cve", "--no-dns", "--no-subdomains", "--no-whois",
                "--no-tls", "--no-favicon", "--no-headers", "--no-probe",
                "--output", os.path.join(directory, "scan"),
            ]
            with ExitStack() as stack:
                stack.enter_context(patch("sys.argv", argv))
                stack.enter_context(patch.object(techfoot_cli, "configure_logging"))
                stack.enter_context(patch.object(techfoot_cli, "resolve_nvd_api_key", return_value=None))
                stack.enter_context(patch.object(techfoot_cli, "validate_target_url", side_effect=lambda value, **kwargs: value))
                scan = stack.enter_context(patch.object(techfoot_cli, "scan_target", return_value=report))
                writer = stack.enter_context(patch.object(techfoot_cli, "write_reports", return_value=["report.json"]))
                stack.enter_context(patch.object(techfoot_cli, "safe_print"))
                result = techfoot_cli.main()
            self.assertEqual(result, 0)
            self.assertEqual(scan.call_count, 2)
            self.assertEqual(writer.call_count, 2)


if __name__ == "__main__":
    unittest.main()
