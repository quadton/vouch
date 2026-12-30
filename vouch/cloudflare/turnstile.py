"""Cloudflare Turnstile server-side validation.

Flow: the browser runs a Turnstile widget with an explicit action. The server
validates the token with Siteverify and checks: success, expected hostname,
expected action, challenge age (expiry) and single use (replay cache).
Tokens are never logged or stored in raw form. A Siteverify outage is handled
by the configured policy: ``reject`` (default, safe) returns a retryable 503;
``allow`` explicitly skips only the challenge while every other Vouch control
(rate limits, CSRF, OAuth, anti-alt checks) stays enforced.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import threading
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from .metrics_proxy import record_turnstile_result

SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
MAX_TOKEN_LENGTH = 2048
REPLAY_TTL_SECONDS = 600.0
MAX_REPLAY_ENTRIES = 10000
MAX_FUTURE_SKEW_SECONDS = 60.0
UTC = dt.timezone.utc

MESSAGES = {
    "missing": "Complete the security check and try again.",
    "invalid": "The security check failed. Reload the page and try again.",
    "expired": "The security check expired. Reload the page and try again.",
    "replay": "This security check was already used. Reload the page and try again.",
    "hostname_mismatch": "The security check did not match this site. Reload the page and try again.",
    "action_mismatch": "The security check did not match this action. Reload the page and try again.",
    "unavailable": "The security check is temporarily unavailable. Try again in a moment.",
    "misconfigured": "The security check is not configured correctly. Try again later.",
}


@dataclass(frozen=True)
class TurnstileDecision:
    ok: bool
    outcome: str
    message: str = ""
    status_code: int = 200


class _ReplayCache:
    """Bounded in-memory set of token digests with expiry."""

    def __init__(self) -> None:
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def mark_if_new(self, token: str, ttl: float = REPLAY_TTL_SECONDS) -> bool:
        digest = hashlib.sha256(token.encode("utf-8", "ignore")).hexdigest()
        now = time.monotonic()
        with self._lock:
            if len(self._seen) > MAX_REPLAY_ENTRIES // 2:
                self._seen = {key: exp for key, exp in self._seen.items() if exp > now}
            if len(self._seen) >= MAX_REPLAY_ENTRIES:
                # Fail closed: an oversized cache must not allow reuse.
                return False
            expiry = self._seen.get(digest)
            if expiry is not None and expiry > now:
                return False
            self._seen[digest] = now + max(1.0, float(ttl))
            return True

    def clear(self) -> None:
        with self._lock:
            self._seen.clear()


_REPLAY = _ReplayCache()


def reset_replay_cache() -> None:
    """Test helper: clear the Turnstile replay cache."""
    _REPLAY.clear()


def turnstile_enabled(settings: Any) -> bool:
    """Turnstile is active only when both the site key and secret are set."""
    return bool(
        str(getattr(settings, "turnstile_site_key", "") or "").strip()
        and str(getattr(settings, "turnstile_secret_key", "") or "").strip()
    )


def expected_hostname(settings: Any) -> str:
    configured = str(getattr(settings, "turnstile_expected_hostname", "") or "").strip().lower().rstrip(".")
    if configured:
        return configured
    base = str(getattr(settings, "public_base_url", "") or "").strip()
    try:
        host = (urlparse(base).hostname or "").lower().rstrip(".")
    except ValueError:
        host = ""
    return host


def _valid_token_shape(token: str) -> bool:
    if not token or len(token) > MAX_TOKEN_LENGTH:
        return False
    return all(33 <= ord(ch) <= 126 and not ch.isspace() for ch in token)


def _parse_challenge_ts(value: Any) -> dt.datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _decision(outcome: str, *, ok: bool = False) -> TurnstileDecision:
    record_turnstile_result(outcome)
    if ok:
        return TurnstileDecision(True, outcome)
    status = 503 if outcome in ("unavailable", "misconfigured") else 400
    return TurnstileDecision(False, outcome, MESSAGES.get(outcome, MESSAGES["invalid"]), status)


async def verify_turnstile_token(
    token: str,
    *,
    expected_action: str,
    settings: Any,
    client: Any | None = None,
    now: dt.datetime | None = None,
) -> TurnstileDecision:
    """Validate one Turnstile token server-side with Siteverify.

    ``client`` is an optional httpx.AsyncClient used by tests. The server
    secret is sent only in the POST body to Cloudflare Siteverify.
    """
    if not turnstile_enabled(settings):
        return TurnstileDecision(True, "disabled")

    value = str(token or "").strip()
    if not _valid_token_shape(value):
        return _decision("missing" if not value else "invalid")

    hostname = expected_hostname(settings)
    if not hostname or not str(expected_action or "").strip():
        return _decision("misconfigured")

    # Mark before the network call so two concurrent requests cannot both use
    # the same token. Only a digest is kept.
    if not _REPLAY.mark_if_new(value):
        return _decision("replay")

    secret = str(getattr(settings, "turnstile_secret_key", "") or "").strip()
    url = str(getattr(settings, "turnstile_verify_url", SITEVERIFY_URL) or SITEVERIFY_URL)
    timeout = max(0.5, float(getattr(settings, "turnstile_timeout_seconds", 4.0) or 4.0))
    owned = client is None
    payload: Any = None
    try:
        import httpx

        if owned:
            client = httpx.AsyncClient(
                timeout=httpx.Timeout(timeout, connect=2.5),
                follow_redirects=False,
                limits=httpx.Limits(max_connections=10, max_keepalive_connections=4),
            )
        assert client is not None
        try:
            # No remoteip is sent: Vouch does not forward raw client addresses
            # to additional third parties.
            response = await client.post(
                url,
                data={"secret": secret, "response": value},
                headers={"Accept": "application/json"},
            )
        finally:
            if owned:
                await client.aclose()
        if response.status_code != 200:
            raise ValueError("siteverify returned a non-200 status")
        payload = response.json()
    except Exception as exc:
        from ..monitoring.logging_setup import get_logger

        get_logger("vouch.cloudflare.turnstile").warning("turnstile_unavailable", error_type=type(exc).__name__)
        policy = str(getattr(settings, "turnstile_unavailable_policy", "reject") or "reject").strip().lower()
        if policy == "allow":
            from ..monitoring.logging_setup import get_logger as _logger

            _logger("vouch.cloudflare.turnstile").warning(
                "turnstile_unavailable_explicit_allow",
                note="TURNSTILE_UNAVAILABLE_POLICY=allow; other Vouch controls remain enforced",
            )
            return _decision("unavailable_allowed", ok=True)
        return _decision("unavailable")

    if not isinstance(payload, dict) or payload.get("success") is not True:
        codes: list[str] = []
        if isinstance(payload, dict) and isinstance(payload.get("error-codes"), list):
            codes = [str(code) for code in payload.get("error-codes", []) if isinstance(code, str)]
        if any(code in ("timeout-or-duplicate", "internal-error") for code in codes):
            return _decision("expired")
        return _decision("invalid")

    action = str(payload.get("action") or "")
    if action != str(expected_action):
        return _decision("action_mismatch")

    returned_host = str(payload.get("hostname") or "").lower().rstrip(".")
    if returned_host != hostname:
        return _decision("hostname_mismatch")

    challenge_ts = _parse_challenge_ts(payload.get("challenge_ts"))
    if challenge_ts is None:
        return _decision("invalid")
    current = now or dt.datetime.now(UTC)
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    age = (current.astimezone(UTC) - challenge_ts).total_seconds()
    max_age = max(1, int(getattr(settings, "turnstile_max_age_seconds", 300) or 300))
    if age > max_age:
        return _decision("expired")
    if age < -MAX_FUTURE_SKEW_SECONDS:
        return _decision("invalid")

    return _decision("verified", ok=True)
