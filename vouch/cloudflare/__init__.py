"""Cloudflare edge security integration.

Free-plan only: trusted client-IP extraction from verified Cloudflare ranges,
Turnstile server-side validation, optional security-event polling through the
GraphQL Analytics API, and rule builders for the apply/rollback script.
"""

from .ip_ranges import (
    BUNDLED_IPV4,
    BUNDLED_IPV6,
    cloudflare_networks,
    is_cloudflare_ip,
    parse_ip_ranges,
    refresh_cloudflare_ip_ranges,
)
from .turnstile import (
    TurnstileDecision,
    reset_replay_cache,
    turnstile_enabled,
    verify_turnstile_token,
)

__all__ = [
    "BUNDLED_IPV4",
    "BUNDLED_IPV6",
    "TurnstileDecision",
    "cloudflare_networks",
    "is_cloudflare_ip",
    "parse_ip_ranges",
    "refresh_cloudflare_ip_ranges",
    "reset_replay_cache",
    "turnstile_enabled",
    "verify_turnstile_token",
]
