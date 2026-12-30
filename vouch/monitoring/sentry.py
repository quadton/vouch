"""Optional Sentry error tracking with sensitive-data scrubbing.

Sentry stays optional: without a DSN this module is a no-op. Events never carry
raw IP addresses, authorization headers, cookies, tokens or raw fingerprints.
"""

from __future__ import annotations

from typing import Any

from .logging_setup import SENSITIVE_KEYS, get_logger, redact_ip_literals

log = get_logger("vouch.sentry")
_initialized = False

_DROP_HEADERS = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-csrf-token",
    "x-monitoring-token",
    "proxy-authorization",
    "x-api-key",
    # Proxy and Cloudflare headers carry client addresses or identity tokens.
    "cf-connecting-ip",
    "cf-connecting-ipv6",
    "true-client-ip",
    "x-forwarded-for",
    "forwarded",
    "x-real-ip",
    "cf-access-jwt-assertion",
    "cf-turnstile-response",
}


def _scrub_mapping(data: Any) -> Any:
    if not isinstance(data, dict):
        return data
    cleaned: dict[str, Any] = {}
    for key, value in data.items():
        lower = str(key).lower()
        if lower in SENSITIVE_KEYS or lower in _DROP_HEADERS:
            cleaned[key] = "[redacted]"
        elif lower in ("headers", "request_headers") and isinstance(value, dict):
            cleaned[key] = {
                hk: (
                    "[redacted]"
                    if str(hk).lower() in _DROP_HEADERS
                    else redact_ip_literals(hv)
                    if isinstance(hv, str)
                    else hv
                )
                for hk, hv in value.items()
            }
        elif isinstance(value, dict):
            cleaned[key] = _scrub_mapping(value)
        elif isinstance(value, (list, tuple)):
            cleaned[key] = [
                _scrub_mapping(item)
                if isinstance(item, dict)
                else "[redacted]"
                if isinstance(item, str) and "@" in item and "." in item
                else redact_ip_literals(item)
                if isinstance(item, str)
                else item
                for item in value[:50]
            ]
        else:
            cleaned[key] = redact_ip_literals(value) if isinstance(value, str) else value
    return cleaned


def scrub_event(event: dict[str, Any], hint: dict[str, Any] | None = None) -> dict[str, Any]:
    """Remove sensitive data from a Sentry event before sending."""
    if not isinstance(event, dict):
        return event
    event.pop("user", None)
    request = event.get("request")
    if isinstance(request, dict):
        request.pop("cookies", None)
        request.pop("query_string", None)
        request.pop("data", None)
        if isinstance(request.get("url"), str):
            request["url"] = redact_ip_literals(request["url"])
        headers = request.get("headers")
        if isinstance(headers, dict):
            request["headers"] = {
                k: (
                    "[redacted]"
                    if str(k).lower() in _DROP_HEADERS
                    else redact_ip_literals(v)
                    if isinstance(v, str)
                    else v
                )
                for k, v in headers.items()
            }
        env = request.get("env")
        if isinstance(env, dict):
            request["env"] = {
                k: (
                    "[redacted]"
                    if str(k).lower() in ("remote_addr", "server_name", "http_cf_connecting_ip", "http_x_forwarded_for")
                    else redact_ip_literals(v)
                    if isinstance(v, str)
                    else v
                )
                for k, v in env.items()
            }
    for field_name in ("message", "logentry"):
        target = event.get(field_name)
        if isinstance(target, str):
            event[field_name] = redact_ip_literals(target)
        elif isinstance(target, dict):
            event[field_name] = _scrub_mapping(target)
    for section in ("extra", "contexts", "tags"):
        if isinstance(event.get(section), dict):
            event[section] = _scrub_mapping(event[section])
    breadcrumbs = event.get("breadcrumbs")
    if isinstance(breadcrumbs, dict) and isinstance(breadcrumbs.get("values"), list):
        for crumb in breadcrumbs["values"]:
            if isinstance(crumb, dict):
                crumb.pop("data", None)
    return event


def init_sentry(settings: Any) -> bool:
    """Initialize Sentry when enabled and configured. Returns True if active."""
    global _initialized
    dsn = str(getattr(settings, "sentry_dsn", "") or "").strip()
    environment = str(getattr(settings, "environment", "production") or "production")
    enabled = bool(getattr(settings, "sentry_enabled", True))
    if not dsn or not enabled or environment == "test":
        return False
    try:
        import sentry_sdk

        traces_rate = float(getattr(settings, "sentry_traces_sample_rate", 0.05) or 0.0)
        profiles_rate = float(getattr(settings, "sentry_profiles_sample_rate", 0.0) or 0.0)
        sentry_sdk.init(
            dsn=dsn,
            environment=environment,
            release=f"vouch@{getattr(settings, 'release', '1.0.0')}",
            traces_sample_rate=max(0.0, min(1.0, traces_rate)),
            profile_session_sample_rate=max(0.0, min(1.0, profiles_rate)),
            # PII collection is disabled in the SDK and scrubbed again before send.
            data_collection={
                "user_info": False,
                "cookies": False,
                "http_bodies": [],
                "url_query_params": False,
            },
            before_send=scrub_event,
        )
        _initialized = True
        log.info("sentry_initialized", environment=environment)
        return True
    except Exception as exc:
        # Never log the DSN or exception values that might carry it.
        log.warning("sentry_init_failed", error_type=type(exc).__name__)
        return False


def capture_exception(exc: BaseException) -> None:
    if not _initialized:
        return
    try:
        import sentry_sdk

        sentry_sdk.capture_exception(exc)
    except Exception:
        pass
