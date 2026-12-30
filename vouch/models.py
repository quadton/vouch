"""Shared data shapes and constants."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

# Verification row statuses
STATUS_PENDING = "pending"  # token issued, member has not signed in yet
STATUS_VERIFYING = "verifying"  # OAuth done, waiting for the check request
STATUS_APPROVED = "approved"  # passed or mod-approved
STATUS_REVIEW = "review"  # held for a moderator
STATUS_BLOCKED = "blocked"  # blocked (not retryable)
STATUS_RETRY = "retry"  # legacy status; prohibited connections are now rejected immediately
STATUS_BANNED = "banned"  # mod confirmed alt
STATUS_EXPIRED = "expired"  # token or review card expired

HASH_KIND_IP = "ip"
HASH_KIND_SUBNET = "subnet"
HASH_KIND_FINGERPRINT = "fingerprint"

HASH_STATUS_VERIFIED = "verified"
HASH_STATUS_BANNED = "banned"

# How many accounts from the same IP hash inside IP_CLUSTER_WINDOW_MINUTES fire
# the ip_multi_account signal. Must be >= 3 (counting the current account).
IP_CLUSTER_WINDOW_MINUTES = 15
IP_CLUSTER_MIN_ACCOUNTS = 3

# How many joins with the same invite code inside JOIN_BURST_WINDOW_MINUTES fire
# the join_burst_invite signal.
JOIN_BURST_WINDOW_MINUTES = 10
JOIN_BURST_MIN_JOINS = 5


LOCATION_CARD_FIELDS = ("ip_country", "ip_city", "ip_asn", "ip_organization")
ALT_REVIEW_DECISIONS = frozenset({"SUSPICIOUS", "HIGH_RISK", "MANUAL_REVIEW"})


def effective_clean_pct(
    clean_pct: Any,
    *,
    status: str = "",
    points: Any = 0,
    alt_decision: str = "",
    alt_confidence: Any = 0.0,
) -> int:
    """Return the clean percentage that matches the final outcome.

    The score percentage is the base. A blocked or banned account is never
    shown as clean. A clean score (0 points) that is held or approved with
    correlation evidence is capped so it is not shown as 100% clean.
    """
    try:
        pct = max(0, min(100, int(clean_pct)))
    except (TypeError, ValueError):
        pct = 100
    try:
        points_value = max(0, int(points or 0))
    except (TypeError, ValueError):
        points_value = 0
    try:
        confidence = max(0.0, min(1.0, float(alt_confidence or 0.0)))
    except (TypeError, ValueError):
        confidence = 0.0
    decision = str(alt_decision or "").upper()
    normalized_status = str(status or "").lower()
    if normalized_status in (STATUS_BLOCKED, STATUS_BANNED, "block"):
        return 0
    if normalized_status == STATUS_REVIEW and points_value == 0:
        risk_cap = 100 - int(round(confidence * 100))
        return min(pct, 50, risk_cap)
    if normalized_status == STATUS_APPROVED and decision in ALT_REVIEW_DECISIONS:
        risk_cap = 100 - int(round(confidence * 100))
        return min(pct, risk_cap)
    return pct


def strip_location_fields(card: Any) -> Any:
    """Remove stored location and network-name fields from a card dict."""
    if not isinstance(card, dict):
        return card
    if not any(name in card for name in LOCATION_CARD_FIELDS):
        return card
    return {key: value for key, value in card.items() if key not in LOCATION_CARD_FIELDS}


@dataclass
class ProfileCard:
    """Mod-facing profile card. Contains ONLY hashes and coarse data."""

    discord_id: int
    username: str
    display_name: str = ""
    account_age_days: float = 0.0
    account_created_at: str = ""
    avatar_status: str = "default"  # custom | default
    invite_code: str = ""
    join_method: str = ""  # invite | vanity | unknown
    ip_flags: list[str] = field(default_factory=list)  # tor, proxy, vpn, hosting
    signals: list[dict[str, Any]] = field(default_factory=list)  # {key,label,points,detail}
    linked_accounts: list[dict[str, Any]] = field(default_factory=list)
    points: int = 0
    clean_pct: int = 100
    verdict: str = "pass"
    review_reason: str = ""
    checked_at: str = ""
    flags_note: str = ""
    guild_name: str = ""
    rejection_code: str = ""
    enforced: bool = False
    security_status: str = "pending"  # clean | review | blocked | restricted | verified

    def to_dict(self) -> dict[str, Any]:
        return {
            "discord_id": self.discord_id,
            "username": self.username,
            "display_name": self.display_name,
            "account_age_days": round(self.account_age_days, 2),
            "account_created_at": self.account_created_at,
            "avatar_status": self.avatar_status,
            "invite_code": self.invite_code,
            "join_method": self.join_method,
            "ip_flags": list(self.ip_flags),
            "signals": list(self.signals),
            "linked_accounts": list(self.linked_accounts),
            "points": self.points,
            "clean_pct": self.clean_pct,
            "verdict": self.verdict,
            "review_reason": self.review_reason,
            "checked_at": self.checked_at,
            "flags_note": self.flags_note,
            "guild_name": self.guild_name,
            "rejection_code": self.rejection_code,
            "enforced": self.enforced,
            "security_status": self.security_status,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProfileCard":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in (data or {}).items() if k in known})


def utc_iso(ts: float | None = None) -> str:
    import datetime as _dt

    return _dt.datetime.fromtimestamp(ts if ts is not None else time.time(), _dt.timezone.utc).isoformat(
        timespec="seconds"
    )
