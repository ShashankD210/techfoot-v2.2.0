"""Structured logging helpers for TechFoot CLI."""

import json
import logging
import sys
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit


def redact_target(value):
    """Remove URL query/fragment data so tokens and signed URLs aren't logged."""
    if not isinstance(value, str):
        return value
    try:
        parts = urlsplit(value)
        if parts.scheme and parts.netloc:
            host = parts.hostname or ""
            if parts.port:
                host = "{}:{}".format(host, parts.port)
            return urlunsplit((parts.scheme, host, parts.path, "", ""))
    except ValueError:
        pass
    return value


class JsonFormatter(logging.Formatter):
    def format(self, record):
        payload = {
            "timestamp": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key in ("event", "target", "duration_seconds", "risk", "cve_count", "error_type"):
            value = getattr(record, key, None)
            if value is not None:
                payload[key] = redact_target(value) if key == "target" else value
        return json.dumps(payload, ensure_ascii=False, sort_keys=True)


def configure_logging(log_format="text", log_file=None):
    handler = logging.FileHandler(log_file, encoding="utf-8") if log_file else logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonFormatter() if log_format == "json" else
                         logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger = logging.getLogger("techfoot")
    logger.handlers.clear()
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False


def log_event(logger, level, event, **fields):
    if "target" in fields:
        fields["target"] = redact_target(fields["target"])
    # Exception messages may contain request URLs or other sensitive values;
    # keep the exception class in structured logs and leave detail to stderr.
    fields.pop("error", None)
    logger.log(level, event, extra={"event": event, **fields})
