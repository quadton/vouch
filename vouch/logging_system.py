"""Structured event logging for CTA Verification.

Events are stored in the database first (log_events + audit_log) and delivered
to Discord by the bot process. Delivery failures never crash verification.
Payloads contain only coarse, non-sensitive fields: no raw IPs, no tokens,
no fingerprints and no provider credentials.
"""
from __future__ import annotations

import datetime as dt
import logging
import re
from typing import Any

log = logging.getLogger("vouch.events")

CATEGORY_VERIFICATION = "verification"
CATEGORY_SECURITY = "security"
CATEGORY_ADMIN = "admin"
CATEGORIES = (CATEGORY_VERIFICATION, CATEGORY_SECURITY, CATEGORY_ADMIN)
ALT_ALERT_EVENTS = frozenset({"security.alt_detected"})
ALT_ALERT_MAX_ROLES = 4

EVENT_CATALOG: dict[str, dict[str, Any]] = {
    "verification.started": {"category": "verification", "title": "Verification started", "color": 0x8A94A6, "icon": "🛡️"},
    "verification.completed": {"category": "verification", "title": "Verification completed", "color": 0x22C55E, "icon": "✅"},
    "verification.rejected": {"category": "verification", "title": "Verification rejected", "color": 0xEF4444, "icon": "⛔"},
    "verification.expired": {"category": "verification", "title": "Verification expired", "color": 0x6B7280, "icon": "⌛"},
    "verification.retried": {"category": "verification", "title": "Verification retried", "color": 0xF59E0B, "icon": "🔁"},
    "verification.failed": {"category": "verification", "title": "Verification failed", "color": 0xEF4444, "icon": "⚠️"},
    "security.vpn_detected": {"category": "security", "title": "VPN detected", "color": 0xEF4444, "icon": "🚫"},
    "security.proxy_detected": {"category": "security", "title": "Proxy detected", "color": 0xEF4444, "icon": "🚫"},
    "security.tor_detected": {"category": "security", "title": "Tor connection detected", "color": 0xB91C1C, "icon": "🚫"},
    "security.suspicious_hosting": {"category": "security", "title": "Hosting network detected", "color": 0xF97316, "icon": "🏢"},
    "security.suspicious_account": {"category": "security", "title": "Suspicious account", "color": 0xF59E0B, "icon": "🔎"},
    "security.account_age_restriction": {"category": "security", "title": "Account-age restriction triggered", "color": 0xF97316, "icon": "🎂"},
    "security.duplicate_account": {"category": "security", "title": "Duplicate account detected", "color": 0xEF4444, "icon": "👥"},
    "security.device_match": {"category": "security", "title": "Device match detected", "color": 0xF59E0B, "icon": "💻"},
    "security.alt_detected": {"category": "security", "title": "Alt account detected", "color": 0xF59E0B, "icon": "👥"},
    "security.repeated_attempts": {"category": "security", "title": "Repeated verification attempts", "color": 0xF59E0B, "icon": "🔁"},
    "security.potential_abuse": {"category": "security", "title": "Potential verification abuse", "color": 0xEF4444, "icon": "🚨"},
    "admin.config_changed": {"category": "admin", "title": "Configuration changed", "color": 0x8B5CF6, "icon": "⚙️"},
    "admin.panel_created": {"category": "admin", "title": "Verification panel created or updated", "color": 0x3B82F6, "icon": "📋"},
    "admin.roles_changed": {"category": "admin", "title": "Roles changed", "color": 0x3B82F6, "icon": "🎭"},
    "admin.logging_changed": {"category": "admin", "title": "Logging configuration changed", "color": 0x6366F1, "icon": "📝"},
    "admin.security_changed": {"category": "admin", "title": "Security settings changed", "color": 0x8B5CF6, "icon": "🔐"},
    "admin.moderator_action": {"category": "admin", "title": "Moderator action", "color": 0x0EA5E9, "icon": "🧑‍⚖️"},
    "admin.exemption_created": {"category": "admin", "title": "Exemption created", "color": 0x22C55E, "icon": "🎫"},
    "admin.exemption_removed": {"category": "admin", "title": "Exemption removed", "color": 0xF97316, "icon": "🎫"},
}

_SENSITIVE_KEY_RE = re.compile(r"(raw_ip|ip_address|fingerprint|token|secret|password|api_key|credential)", re.I)


def _scrub(value: Any, depth: int = 0) -> Any:
    if depth > 4:
        return None
    if isinstance(value, dict):
        clean: dict[str, Any] = {}
        for key, item in value.items():
            if _SENSITIVE_KEY_RE.search(str(key)):
                continue
            clean[str(key)[:64]] = _scrub(item, depth + 1)
        return clean
    if isinstance(value, (list, tuple)):
        return [_scrub(item, depth + 1) for item in value[:25]]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value[:500] if isinstance(value, str) else value
    return str(value)[:200]


def is_alt_alert(event_type: Any) -> bool:
    """True for events that notify the configured moderator roles."""
    return str(event_type or "") in ALT_ALERT_EVENTS


def alt_alert_role_ids(security_settings: Any) -> list[int]:
    """Return up to four role IDs from the guild security settings."""
    if not isinstance(security_settings, dict):
        return []
    raw = security_settings.get("alt_alert_role_ids")
    if not isinstance(raw, (list, tuple)):
        return []
    ids: list[int] = []
    for value in raw:
        try:
            role_id = int(value)
        except (TypeError, ValueError):
            continue
        if role_id > 0 and role_id not in ids:
            ids.append(role_id)
    return ids[:ALT_ALERT_MAX_ROLES]


def default_log_categories() -> dict[str, bool]:
    return {CATEGORY_VERIFICATION: True, CATEGORY_SECURITY: True, CATEGORY_ADMIN: True}


def normalize_log_categories(raw: Any, current: dict[str, Any] | None = None) -> dict[str, bool]:
    base = default_log_categories()
    if isinstance(current, dict):
        for cat in CATEGORIES:
            if cat in current:
                base[cat] = bool(current[cat]) if isinstance(current[cat], bool) else str(current[cat]).lower() in {"1", "true", "yes", "on"}
    if isinstance(raw, dict):
        for cat in CATEGORIES:
            if cat in raw:
                value = raw[cat]
                base[cat] = value if isinstance(value, bool) else str(value).lower() in {"1", "true", "yes", "on"}
    return base


async def emit_event(
    repo: Any,
    guild_id: int,
    event_type: str,
    *,
    dedupe_key: str | None = None,
    user_id: int | None = None,
    username: str = "",
    decision: str = "",
    detection: str = "",
    risk: str = "",
    moderator_id: int | None = None,
    moderator_name: str = "",
    summary: str = "",
    details: dict[str, Any] | None = None,
) -> bool:
    """Queue a structured log event. Never raises into the caller."""
    try:
        meta = EVENT_CATALOG.get(event_type)
        if meta is None:
            log.warning("Unknown log event type: %s", event_type)
            return False
        guild = await repo.get_guild(guild_id)
        payload = _scrub(
            {
                "user_id": user_id,
                "username": username,
                "decision": decision,
                "detection": detection,
                "risk": risk,
                "moderator_id": moderator_id,
                "moderator_name": moderator_name,
                "summary": summary,
                "details": details or {},
                "guild_id": guild_id,
                "guild_name": (guild or {}).get("name") or "",
                "occurred_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            }
        )
        enqueue = getattr(repo, "enqueue_log_event", None)
        if enqueue is not None:
            await enqueue(
                guild_id=guild_id,
                category=meta["category"],
                event_type=event_type,
                dedupe_key=dedupe_key,
                payload=payload,
            )
        else:
            await repo.add_audit(
                guild_id=guild_id,
                actor_id=moderator_id,
                actor_name=moderator_name or "cta",
                action=event_type,
                target_type="discord_user" if user_id else "guild",
                target_id=str(user_id or guild_id),
                details=payload,
            )
        return True
    except Exception:
        log.exception("Could not queue log event %s for guild %s", event_type, guild_id)
        return False


def build_log_embed(row: dict[str, Any]) -> Any:
    """Build a compact, readable Discord embed for a queued log event."""
    import discord

    event_type = str(row.get("event_type") or "")
    meta = EVENT_CATALOG.get(event_type, {"title": event_type, "color": 0x6B7280, "icon": "•", "category": row.get("category", "")})
    payload = dict(row.get("payload") or {})
    occurred = payload.get("occurred_at") or row.get("created_at")
    embed = discord.Embed(
        title=f"{meta.get('icon', '•')} {meta.get('title', event_type)}",
        color=int(meta.get("color", 0x6B7280)),
        timestamp=_parse_ts(occurred),
    )
    if payload.get("summary"):
        embed.description = str(payload["summary"])[:600]

    def add(name: str, value: Any) -> None:
        if value not in (None, "", []):
            embed.add_field(name=name, value=str(value)[:1024], inline=True)

    uid = payload.get("user_id")
    if uid:
        name = payload.get("username") or str(uid)
        add("User", f"{name} (`{uid}`)")
    risk = payload.get("risk")
    if risk:
        add("Risk", risk)
    detection = payload.get("detection")
    if detection:
        add("Detection", detection)
    decision = payload.get("decision")
    if decision:
        add("Decision", decision)
    moderator = payload.get("moderator_name") or payload.get("moderator_id")
    if moderator:
        add("Moderator", moderator)
    guild_name = payload.get("guild_name")
    footer = f"CTA Verification · {guild_name}" if guild_name else "CTA Verification"
    embed.set_footer(text=footer[:200])
    return embed


def _parse_ts(value: Any) -> dt.datetime:
    if isinstance(value, dt.datetime):
        return value
    if isinstance(value, str):
        try:
            return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            pass
    return dt.datetime.now(dt.timezone.utc)
