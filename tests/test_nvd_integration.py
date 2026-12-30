import unittest
from unittest.mock import patch

from techfoot.cve_engine import NVDClient


class NVDResponseIntegrationTests(unittest.TestCase):
    def test_parses_cve_description_cvss_and_references(self):
        payload = {"vulnerabilities": [{"cve": {
            "id": "CVE-2024-12345",
            "descriptions": [{"lang": "en", "value": "Example vulnerability"}],
            "published": "2024-01-02T00:00:00.000",
            "metrics": {"cvssMetricV31": [{
                "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}
            }]},
            "references": [{"url": "https://example.test/advisory"}]
        }}]}
        result = NVDClient()._parse_cve_response(payload, match_type="cpe")
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].cve_id, "CVE-2024-12345")
        self.assertEqual(result[0].description, "Example vulnerability")
        self.assertEqual(result[0].cvss_score, 9.8)
        self.assertEqual(result[0].severity, "CRITICAL")
        self.assertEqual(result[0].match_type, "cpe")
        self.assertEqual(result[0].references, ["https://example.test/advisory"])

    def test_empty_or_missing_vulnerability_payload_is_safe(self):
        client = NVDClient()
        self.assertEqual(client._parse_cve_response(None, "keyword"), [])
        self.assertEqual(client._parse_cve_response({}, "keyword"), [])

    def test_cpe_resolution_requires_requested_version(self):
        payload = {"products": [{"cpe": {"cpeName":
            "cpe:2.3:a:vendor:product:2.0:*:*:*:*:*:*:*"}}]}
        client = NVDClient()
        with patch.object(client, "_request", return_value=payload), patch(
            "techfoot.cve_engine.time.sleep"
        ):
            self.assertIsNone(client.resolve_cpe("product", "1.0"))

    def test_retries_transient_server_error_then_succeeds(self):
        from urllib.error import HTTPError
        from io import BytesIO

        response = type("Response", (), {
            "__enter__": lambda self: self,
            "__exit__": lambda self, *args: False,
            "read": lambda self: b'{"ok": true}'
        })()
        error = HTTPError("https://nvd.test", 503, "unavailable", {}, BytesIO())
        client = NVDClient(max_retries=2)
        with patch("techfoot.cve_engine.urllib.request.urlopen",
                   side_effect=[error, response]), patch("techfoot.cve_engine.time.sleep"):
            self.assertEqual(client._request("https://nvd.test"), {"ok": True})

    def test_does_not_retry_permanent_client_error(self):
        from urllib.error import HTTPError
        from io import BytesIO

        error = HTTPError("https://nvd.test", 403, "forbidden", {}, BytesIO())
        client = NVDClient(max_retries=3)
        with patch("techfoot.cve_engine.urllib.request.urlopen", side_effect=error) as request:
            self.assertIsNone(client._request("https://nvd.test"))
            self.assertEqual(request.call_count, 1)


if __name__ == "__main__":
    unittest.main()
