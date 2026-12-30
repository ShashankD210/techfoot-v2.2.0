import socket
import unittest
import urllib.request
from unittest.mock import patch

from techfoot.target_validation import (
    SafeRedirectHandler, TargetValidationError, validate_target_url,
)


class TargetValidationTests(unittest.TestCase):
    def test_adds_https_scheme(self):
        with patch("techfoot.target_validation.socket.getaddrinfo", return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ]):
            self.assertEqual(validate_target_url("example.test"), "https://example.test")

    def test_rejects_non_http_scheme(self):
        with self.assertRaises(TargetValidationError):
            validate_target_url("file:///etc/passwd")

    def test_rejects_embedded_credentials(self):
        with self.assertRaises(TargetValidationError):
            validate_target_url("https://user:pass@example.com")

    def test_blocks_private_dns_answers(self):
        with patch("techfoot.target_validation.socket.getaddrinfo", return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", 443))
        ]):
            with self.assertRaises(TargetValidationError):
                validate_target_url("internal.example")

    def test_blocks_mixed_public_and_private_dns_answers(self):
        with patch("techfoot.target_validation.socket.getaddrinfo", return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", 443)),
        ]):
            with self.assertRaises(TargetValidationError):
                validate_target_url("mixed.example")

    def test_private_dns_requires_explicit_opt_in(self):
        with patch("techfoot.target_validation.socket.getaddrinfo", return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", 443))
        ]):
            self.assertEqual(
                validate_target_url("internal.example", allow_private=True),
                "https://internal.example",
            )

    def test_blocks_loopback_literal(self):
        with self.assertRaises(TargetValidationError):
            validate_target_url("http://127.0.0.1")

    def test_rejects_bad_port(self):
        with self.assertRaises(TargetValidationError):
            validate_target_url("https://example.com:99999")

    def test_redirect_to_loopback_is_rejected(self):
        handler = SafeRedirectHandler()
        request = urllib.request.Request("https://public.example")
        with self.assertRaises(TargetValidationError):
            handler.redirect_request(request, None, 302, "Found", {}, "http://127.0.0.1/")


if __name__ == "__main__":
    unittest.main()
