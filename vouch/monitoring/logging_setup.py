"""Structured JSON logging with request/correlation context.

Uses structlog over the Python standard library logging module. Sensitive keys
are scrubbed before a record is emitted.
"""

from __future__ import annotations

import logging
import re
import sys
from typing import Any

import structlog

SENSITIVE_KEYS = frozenset(
    {
        "authorization",
        "cookie",
        "cookies",
        "set-cookie",
        "token",
        "access_token",
        "refresh_token",
        "token_hash",
        "secret",
        "client_secret",
        "password",
        "session_secret",
        "hash_pepper",
        "api_key",
        "ip",
        "raw_ip",
        "client_ip",
        "remote_addr",
        "fingerprint",
        "raw_fingerprint",
        "fingerprint_hash",
        "ip_hash",
        "subnet_hash",
        "device_hash",
        "browser_hash",
        "session_hash",
        "signals",
        "evidence",
        # Cloudflare / proxy headers and credentials are never logged.
        "cf_connecting_ip",
        "cf-connecting-ip",
        "cf_connecting_ipv6",
        "cf-connecting-ipv6",
        "x_forwarded_for",
        "x-forwarded-for",
        "forwarded",
        "x_real_ip",
        "x-real-ip",
        "true_client_ip",
        "true-client-ip",
        "cf_access_jwt_assertion",
        "cf-access-jwt-assertion",
        "turnstile_token",
        "turnstile_secret_key",
        "cloudflare_api_token",
    }
)

_REDACTED = "[redacted]"
_configured = False
_current_format_json = True

# Defense in depth: raw addresses never reach logs or error tracking.
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_IPV6_RE = re.compile(
    r"(?:(?:[0-9A-Fa-f]{1,4}:){3,7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|::(?:[0-9A-Fa-f]{1,4}:){1,6}[0-9A-Fa-f]{1,4})"
)


def redact_ip_literals(value: str) -> str:
    """Replace literal IPv4 and common IPv6 forms with [ip]."""
    if not isinstance(value, str) or not value:
        return value
    redacted = _IPV4_RE.sub("[ip]", value)
    return _IPV6_RE.sub("[ip]", redacted)


def _scrub_value(value: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "[truncated]"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if str(key).lower() in SENSITIVE_KEYS:
                out[str(key)] = _REDACTED
            else:
                out[str(key)] = _scrub_value(item, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_scrub_value(item, depth + 1) for item in value[:50]]
    if isinstance(value, str):
        return redact_ip_literals(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_ip_literals(str(value)[:500])


def _scrub_processor(logger: Any, method_name: str, event_dict: dict[str, Any]) -> dict[str, Any]:
    for key in list(event_dict.keys()):
        if str(key).lower() in SENSITIVE_KEYS:
            event_dict[key] = _REDACTED
        elif isinstance(event_dict[key], (dict, list, tuple)):
            event_dict[key] = _scrub_value(event_dict[key])
        elif isinstance(event_dict[key], str):
            event_dict[key] = redact_ip_literals(event_dict[key])
    return event_dict


class _ContextFilter(logging.Filter):
    """Attach structlog context vars to plain stdlib log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            ctx = structlog.contextvars.get_contextvars()
        except Exception:
            ctx = {}
        for key, value in ctx.items():
            if not hasattr(record, key):
                setattr(record, key, value)
        return True


def configure_logging(*, level: str = "INFO", json_output: bool = True) -> None:
    """Configure stdlib logging + structlog. Safe to call more than once."""
    global _configured, _current_format_json
    numeric = getattr(logging, str(level or "INFO").upper(), logging.INFO)
    _current_format_json = bool(json_output)

    shared_processors: list[Any] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        _scrub_processor,
    ]
    renderer: Any = structlog.processors.JSONRenderer() if json_output else structlog.dev.ConsoleRenderer(colors=False)
    formatter = structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=shared_processors,
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            structlog.processors.format_exc_info,
            renderer,
        ],
    )
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)
    handler.addFilter(_ContextFilter())

    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(numeric)

    structlog.configure(
        processors=[
            *shared_processors,
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=False,
    )
    _configured = True


def get_logger(name: str = "vouch") -> Any:
    return structlog.get_logger(name)


def bind_request_context(request_id: str, correlation_id: str, **extra: Any) -> None:
    """Bind request identifiers to all log records in the current task."""
    values = {"request_id": request_id, "correlation_id": correlation_id}
    values.update({k: v for k, v in extra.items() if k not in SENSITIVE_KEYS})
    try:
        structlog.contextvars.bind_contextvars(**values)
    except Exception:
        pass


def clear_request_context() -> None:
    try:
        structlog.contextvars.clear_contextvars()
    except Exception:
        pass
