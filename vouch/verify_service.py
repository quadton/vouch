"""Verification orchestration: hash -> look up -> score -> build card -> store.

The raw IP and the raw fingerprint exist only inside this function's local
variables. They are hashed at the top and never written anywhere.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from typing import Any

from .crypto import fingerprint_hash as hash_fingerprint
from .crypto import ip_hashes, normalize_ip
from .intel.service import IntelService
from .models import (
    HASH_KIND_FINGERPRINT,
    HASH_KIND_IP,
    HASH_KIND_SUBNET,
    HASH_STATUS_BANNED,
    HASH_STATUS_VERIFIED,
    IP_CLUSTER_MIN_ACCOUNTS,
    IP_CLUSTER_WINDOW_MINUTES,
    JOIN_BURST_MIN_JOINS,
    JOIN_BURST_WINDOW_MINUTES,
    STATUS_APPROVED,
    STATUS_BLOCKED,
    STATUS_RETRY,
    STATUS_REVIEW,
    STATUS_VERIFYING,
    ProfileCard,
    utc_iso,
)
from .scoring import (
    DEFAULT_BLOCK_AT,
    DEFAULT_REVIEW_AT,
    VERDICT_BLOCK,
    VERDICT_PASS,
    VERDICT_REVIEW,
    CheckContext,
    score_context,
    timezone_mismatch,
)

DISCORD_EPOCH_MS = 1420070400000


def discord_account_created_at(discord_id: int) -> dt.datetime:
    """Discord IDs are snowflakes: (id >> 22) + Discord epoch in milliseconds."""
    ms = (int(discord_id) >> 22) + DISCORD_EPOCH_MS
    return dt.datetime.fromtimestamp(ms / 1000.0, dt.timezone.utc)


@dataclass
class CheckInput:
    raw_ip: str
    fingerprint: str
    browser_timezone: str | None = None


@dataclass
class CheckOutcome:
    verification: dict[str, Any]
    status: str
    verdict: str
    points: int
    clean_pct: int
    card: dict[str, Any]
    retryable: bool

    def public_payload(self) -> dict[str, Any]:
        """What the browser is allowed to see. Never contains hashes or raw values."""
        card = self.card
        return {
            "verification_id": str(self.verification["id"]),
            "status": self.status,
            "verdict": self.verdict,
            "points": self.points,
            "clean_pct": self.clean_pct,
            "retryable": self.retryable,
            "checks": [
                {"key": s["key"], "label": s["label"], "points": s["points"]}
                for s in card.get("signals", [])
            ],
        }


def _safe_ip(raw_ip: str) -> str:
    try:
        return normalize_ip(raw_ip)
    except ValueError:
        return "0.0.0.0"


async def perform_check(
    repo: Any,
    settings: Any,
    intel: IntelService,
    verification: dict[str, Any],
    guild: dict[str, Any],
    user: dict[str, Any],
    inp: CheckInput,
) -> CheckOutcome:
    """Run all checks for a verification row. `user` has id, username, global_name, avatar (hash or None)."""
    now = dt.datetime.now(dt.timezone.utc)
    pepper = settings.hash_pepper
    if not pepper:
        raise RuntimeError("HASH_PEPPER is not configured")

    # 1. Hash immediately. Raw values stay in local variables only.
    raw_ip = _safe_ip(inp.raw_ip)
    ip_hash, subnet_hash = ip_hashes(pepper, raw_ip)
    fp_hash = hash_fingerprint(pepper, inp.fingerprint or "missing")

    # 2. IP intelligence (coarse data only)
    info = await intel.lookup(raw_ip)
    flags = set(info.flags)

    # 3. Hash lookups against banned / verified members
    discord_id = int(user["id"])
    linked: list[dict[str, Any]] = []
    seen_links: set[tuple[int, str]] = set()

    def collect(rows: list[dict[str, Any]], relation: str) -> None:
        for row in rows:
            other_id = int(row["discord_id"])
            if other_id == discord_id:
                continue
            key = (other_id, relation)
            if key in seen_links:
                continue
            seen_links.add(key)
            linked.append(
                {
                    "discord_id": other_id,
                    "name": row.get("discord_name") or str(other_id),
                    "relation": relation,
                    "status": row.get("status") or "",
                }
            )

    ip_matches = await repo.find_hash_matches(guild["id"], HASH_KIND_IP, ip_hash)
    subnet_matches = await repo.find_hash_matches(guild["id"], HASH_KIND_SUBNET, subnet_hash)
    fp_matches = await repo.find_hash_matches(guild["id"], HASH_KIND_FINGERPRINT, fp_hash)

    banned_ip = any(m["status"] == HASH_STATUS_BANNED for m in ip_matches)
    banned_fp = any(m["status"] == HASH_STATUS_BANNED for m in fp_matches)
    banned_subnet = any(m["status"] == HASH_STATUS_BANNED for m in subnet_matches)
    verified_ip = any(m["status"] == HASH_STATUS_VERIFIED for m in ip_matches)
    verified_fp = any(m["status"] == HASH_STATUS_VERIFIED for m in fp_matches)

    collect([m for m in ip_matches if m["status"] == HASH_STATUS_BANNED], "shares IP address")
    collect([m for m in fp_matches if m["status"] == HASH_STATUS_BANNED], "shares device fingerprint")
    collect([m for m in subnet_matches if m["status"] == HASH_STATUS_BANNED], "shares /24 subnet")
    collect([m for m in ip_matches if m["status"] == HASH_STATUS_VERIFIED], "shares IP address")
    collect([m for m in fp_matches if m["status"] == HASH_STATUS_VERIFIED], "shares device fingerprint")
    collect([m for m in ip_matches if m["status"] == "review"], "shares IP address (pending review)")
    collect([m for m in fp_matches if m["status"] == "review"], "shares device fingerprint (pending review)")

    banned_names = await repo.banned_names(guild["id"], exclude_discord_id=discord_id)

    since_ip = now - dt.timedelta(minutes=IP_CLUSTER_WINDOW_MINUTES)
    prior_ip_accounts = await repo.recent_ip_accounts(guild["id"], ip_hash, since_ip)
    recent_ip_accounts = int(prior_ip_accounts) + 1

    invite_code = verification.get("invite_code") or ""
    recent_joins = 0
    if invite_code:
        since_join = now - dt.timedelta(minutes=JOIN_BURST_WINDOW_MINUTES)
        recent_joins = await repo.recent_join_count(guild["id"], invite_code, since_join)

    created_at = discord_account_created_at(discord_id)
    age_days = max(0.0, (now - created_at).total_seconds() / 86400.0)
    avatar = user.get("avatar")
    is_default_avatar = not avatar

    ctx = CheckContext(
        ip_hash=ip_hash,
        subnet_hash=subnet_hash,
        fingerprint_hash=fp_hash,
        username=user.get("username") or "",
        account_age_days=age_days,
        default_avatar=is_default_avatar,
        invite_code=invite_code or None,
        browser_timezone=inp.browser_timezone,
        ip_timezone=info.timezone,
        ip_country=info.country,
        flags=flags,
        banned_ip_match=banned_ip,
        banned_fingerprint_match=banned_fp,
        banned_subnet_match=banned_subnet,
        verified_ip_match=verified_ip,
        verified_fingerprint_match=verified_fp,
        banned_names=banned_names,
        recent_ip_accounts=recent_ip_accounts,
        recent_invite_joins=recent_joins,
    )

    result = score_context(
        ctx,
        weights=guild.get("weights") or {},
        review_at=int(guild.get("review_threshold", DEFAULT_REVIEW_AT)),
        block_at=int(guild.get("block_threshold", DEFAULT_BLOCK_AT)),
        ip_cluster_min=IP_CLUSTER_MIN_ACCOUNTS,
        join_burst_min=JOIN_BURST_MIN_JOINS,
    )

    # 4. Decide status
    retryable = False
    if result.verdict == VERDICT_PASS:
        status = STATUS_APPROVED
    elif result.verdict == VERDICT_REVIEW:
        status = STATUS_REVIEW
    else:
        status = STATUS_BLOCKED
        if result.retryable_vpn:
            status = STATUS_RETRY
            retryable = True

    review_reason = ""
    if status == STATUS_REVIEW:
        review_reason = "Score in the review band"
        if linked:
            review_reason = "Linked to an existing account"
    elif status == STATUS_BLOCKED and not retryable:
        review_reason = "Score in the block band"

    # 5. Profile card (mod-facing, hashes and coarse data only)
    card = ProfileCard(
        discord_id=discord_id,
        username=user.get("username") or "",
        display_name=user.get("global_name") or "",
        account_age_days=age_days,
        account_created_at=utc_iso(created_at.timestamp()),
        avatar_status="default" if is_default_avatar else "custom",
        invite_code=invite_code,
        join_method=verification.get("join_method") or "unknown",
        ip_country=info.country,
        ip_city=info.city,
        ip_asn=info.asn,
        ip_organization=info.organization,
        ip_flags=sorted(flags),
        signals=[
            {"key": h.key, "label": h.label, "points": h.points, "detail": h.detail}
            for h in result.hits
        ],
        linked_accounts=linked,
        points=result.points,
        clean_pct=result.clean_pct,
        verdict=result.verdict,
        review_reason=review_reason,
        checked_at=utc_iso(now.timestamp()),
    )
    card_dict = card.to_dict()

    # 6. Persist. Hashes are kept for pass/review; retry/block attempts store
    #    no hash rows (they are only on the verification row for inheritance).
    retention_days = int(guild.get("review_retention_days", 30))
    coarse_expires = now + dt.timedelta(days=retention_days)
    hash_expires = now + dt.timedelta(days=int(guild.get("hash_retention_days", 90)))
    hashes = {
        HASH_KIND_IP: ip_hash,
        HASH_KIND_SUBNET: subnet_hash,
        HASH_KIND_FINGERPRINT: fp_hash,
    }

    if status in (STATUS_APPROVED, STATUS_REVIEW):
        hash_status = HASH_STATUS_VERIFIED if status == STATUS_APPROVED else "review"
        await repo.upsert_hashes(
            guild["id"], discord_id, user.get("username") or "", verification["id"], hashes, hash_status, hash_expires
        )
    elif status == STATUS_RETRY:
        # Keep a retry row alive for another attempt, short expiry.
        pass

    update_fields: dict[str, Any] = {
        "username": user.get("username") or "",
        "display_name": user.get("global_name") or "",
        "status": status,
        "verdict": result.verdict,
        "points": result.points,
        "clean_pct": result.clean_pct,
        "card": card_dict,
        "ip_hash": ip_hash,
        "subnet_hash": subnet_hash,
        "fingerprint_hash": fp_hash,
        "review_reason": review_reason,
        "attempts": int(verification.get("attempts") or 0) + 1,
        "coarse_expires_at": coarse_expires,
        "expires_at": coarse_expires if status != STATUS_APPROVED else coarse_expires,
    }
    if status == STATUS_APPROVED:
        update_fields["decided_at"] = now
    updated = await repo.update_verification(verification["id"], update_fields) or {
        **verification,
        **update_fields,
    }

    # 7. Audit log (card snapshot for the audit trail; stripped after retention)
    action = {
        STATUS_APPROVED: "verification.passed",
        STATUS_REVIEW: "verification.review_queued",
        STATUS_BLOCKED: "verification.blocked",
        STATUS_RETRY: "verification.vpn_retry",
    }.get(status, "verification.checked")
    await repo.add_audit(
        guild_id=guild["id"],
        actor_id=None,
        actor_name="vouch",
        action=action,
        target_type="discord_user",
        target_id=str(discord_id),
        details={
            "verification_id": str(verification["id"]),
            "points": result.points,
            "clean_pct": result.clean_pct,
            "verdict": result.verdict,
            "signals": [h.key for h in result.hits],
            "card": card_dict,
        },
    )

    return CheckOutcome(
        verification=updated,
        status=status,
        verdict=result.verdict,
        points=result.points,
        clean_pct=result.clean_pct,
        card=card_dict,
        retryable=retryable,
    )
