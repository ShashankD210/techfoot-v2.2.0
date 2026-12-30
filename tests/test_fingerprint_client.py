import unittest
from unittest.mock import patch
import socket

from techfoot.fingerprint import TechFingerprinter
from techfoot.target_validation import TargetValidationError


class FingerprinterClientTests(unittest.TestCase):
    def test_public_target_initializes_without_undefined_allow_private(self):
        with patch("techfoot.target_validation.socket.getaddrinfo", return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ]):
            client = TechFingerprinter("https://example.test")
        self.assertFalse(client.allow_private)
        self.assertEqual(client.target_url, "https://example.test")

    def test_private_target_requires_explicit_opt_in(self):
        with self.assertRaises(TargetValidationError):
            TechFingerprinter("https://10.0.0.8")

    def test_private_target_is_available_when_explicitly_allowed(self):
        client = TechFingerprinter("https://10.0.0.8", allow_private=True)
        self.assertTrue(client.allow_private)
        self.assertEqual(client.target_url, "https://10.0.0.8")


if __name__ == "__main__":
    unittest.main()
