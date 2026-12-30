"""Validate scan targets and guard HTTP redirects against SSRF-style pivots."""
import ipaddress
import socket
import urllib.request
from urllib.parse import urlsplit


class TargetValidationError(ValueError):
    """Raised when a target URL is malformed or resolves to a disallowed address."""


def validate_target_url(url, allow_private=False):
    """Return a normalized HTTP(S) URL after validating every resolved address."""
    if not isinstance(url, str) or not url.strip():
        raise TargetValidationError("Target URL must be a non-empty string.")
    candidate = url.strip()
    if "://" not in candidate:
        candidate = "https://" + candidate
    try:
        parsed = urlsplit(candidate)
        port = parsed.port
    except ValueError as exc:
        raise TargetValidationError("Target URL contains an invalid port or authority.") from exc
    if parsed.scheme.lower() not in ("http", "https"):
        raise TargetValidationError("Only http:// and https:// targets are supported.")
    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise TargetValidationError("Target URL must include a hostname and must not contain credentials.")
    if parsed.fragment:
        candidate = candidate.split("#", 1)[0]
    host = parsed.hostname.rstrip(".")
    if not host:
        raise TargetValidationError("Target hostname is empty.")
    port = port or (443 if parsed.scheme.lower() == "https" else 80)
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            resolved = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise TargetValidationError("Target hostname could not be resolved.") from exc
        addresses = []
        for item in resolved:
            try:
                addresses.append(ipaddress.ip_address(item[4][0].split("%", 1)[0]))
            except ValueError:
                continue
    if not addresses:
        raise TargetValidationError("Target hostname did not resolve to an IP address.")
    for address in addresses:
        if address.is_multicast or address.is_unspecified or address.is_reserved:
            raise TargetValidationError("Multicast, unspecified, and reserved IP ranges are never valid scan targets.")
        if address.is_global:
            continue
        explicitly_allowed = allow_private and (
            address.is_private or address.is_loopback or address.is_link_local
        )
        if not explicitly_allowed:
            raise TargetValidationError(
                "Target resolves to a non-public address; use --allow-private-targets "
                "only for systems you own or are explicitly authorized to assess."
            )
    return candidate


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Revalidate every redirect destination before following it."""
    def __init__(self, allow_private=False):
        super().__init__()
        self.allow_private = allow_private

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_target_url(newurl, allow_private=self.allow_private)
        return super().redirect_request(req, fp, code, msg, headers, newurl)
