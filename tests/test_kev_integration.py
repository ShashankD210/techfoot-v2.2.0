import json
import unittest
from unittest.mock import patch

from techfoot import kev_check


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False
    def read(self):
        return json.dumps(self.payload).encode("utf-8")


class CISAKEVResponseIntegrationTests(unittest.TestCase):
    def setUp(self):
        kev_check._cache["data"] = None

    def tearDown(self):
        kev_check._cache["data"] = None

    def test_loads_catalog_and_matches_requested_cve(self):
        payload = {
            "catalogVersion": "2026.01",
            "dateReleased": "2026-01-02",
            "vulnerabilities": [{
                "cveID": "CVE-2024-12345", "vendorProject": "Example",
                "product": "Example Server", "vulnerabilityName": "RCE",
                "dateAdded": "2026-01-01", "shortDescription": "Test entry",
                "requiredAction": "Apply vendor updates", "dueDate": "2026-02-01",
                "knownRansomwareCampaignUse": "Unknown"
            }]
        }
        with patch("techfoot.kev_check.urllib.request.urlopen",
                   return_value=FakeResponse(payload)):
            result = kev_check.check_kev(["CVE-2024-12345", "CVE-2020-00000"])
        self.assertTrue(result["available"])
        self.assertEqual(result["catalog_count"], 1)
        self.assertIn("CVE-2024-12345", result["matches"])
        self.assertNotIn("CVE-2020-00000", result["matches"])

    def test_unavailable_feed_is_reported_without_raising(self):
        with patch("techfoot.kev_check.urllib.request.urlopen",
                   side_effect=OSError("offline")):
            result = kev_check.check_kev(["CVE-2024-12345"])
        self.assertFalse(result["available"])
        self.assertEqual(result["matches"], {})
        self.assertIsNone(result["catalog_count"])

    def test_malformed_feed_is_not_cached_as_empty_catalog(self):
        with patch("techfoot.kev_check.urllib.request.urlopen",
                   return_value=FakeResponse({"unexpected": []})):
            result = kev_check.check_kev(["CVE-2024-12345"])
        self.assertFalse(result["available"])
        self.assertIsNone(kev_check._cache["data"])


if __name__ == "__main__":
    unittest.main()
