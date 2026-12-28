"""Verification orchestration: hash -> look up -> score -> enforce -> store.

The raw IP and the raw fingerprint exist only inside this function's local
variables. They are hashed at the top and never written anywhere.

Confirmed VPN, proxy and Tor connections are rejected immediately. They do not
get a retry page, a review bypass, a verified role or hash registration.
Provider outages and uncertain classifications do not trigger this rule:
only flags explicitly confirmed by an intelligence provider do.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from typing import Any

from .crypto import device_fingerprint_hash
from .crypto import fingerprint_hash as hash_fingerprint
from .crypto import ip_hashes, normalize_ip
from .intel.service import IntelService
from .logging_system import emit_event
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
    STATUS_REVIEW,
    ProfileCard,
    utc_iso,
)
from .scoring import (
    ACCOUNT_AGE_LT_7D,
    ACCOUNT_AGE_LT_30D,
    DEFAULT_AVATAR,
    DEFAULT_BLOCK_AT,
    DEFAULT_REVIEW_AT,
    FINGERPRINT_MATCH_BANNED,
    FINGERPRINT_MATCH_PENDING,
    FINGERPRINT_MATCH_VERIFIED,
    IP_HOSTING,
    IP_MATCH_BANNED,
    IP_MATCH_PENDING,
    IP_MATCH_VERIFIED,
    IP_MULTI_ACCOUNT,
    IP_PROXY,
    IP_TOR,
    IP_VPN,
    JOIN_BURST_INVITE,
    NAME_SIMILARITY_BANNED,
    PROHIBITED_CONNECTION_FLAGS,
    SUBNET_MATCH_BANNED,
    SUBNET_MATCH_VERIFIED,
    TIMEZONE_MISMATCH,
    VERDICT_BLOCK,
    VERDICT_PASS,
    VERDICT_REVIEW,
    CheckContext,
    ScoreResult,
    score_context,
    timezone_mismatch,
)

DISCORD_EPOCH_MS = 1420070400000

USER_MESSAGES = {
    "approved": "Verification complete. Your verified role will appear in the server shortly.",
    "exempt": "This account is exempt from verification. Your server role is on its way.",
    "review": "Your account is held for moderator review. A moderator will decide soon.",
    "blocked": "We could not verify this account. If you think this is a mistake, contact a moderator.",
    "prohibited_connection": (
        "Verification ended. Your current network connection is not supported. "
        "Disconnect from any VPN, proxy or Tor service, then ask a moderator for a new link."
    ),
    "account_age": "Your Discord account is too new for this server. Ask a moderator for help after your account is older.",
}


def discord_account_created_at(discord_id: int) -> dt.datetime:
    """Discord IDs are snowflakes: (id >> 22) + Discord epoch in milliseconds."""
    ms = (int(discord_id) >> 22) + DISCORD_EPOCH_MS
    return dt.datetime.fromtimestamp(ms / 1000.0, dt.timezone.utc)


@dataclass
class CheckInput:
    raw_ip: str
    fingerprint: str
    browser_timezone: str | None = None
    device_fingerprint: str = ""


@dataclass
class CheckOutcome:
    verification: dict[str, Any]
    status: str
    verdict: str
    points: int
    clean_pct: int
    card: dict[str, Any]
    retryable: bool
    reason_code: str = ""
    message: str = ""

    def public_payload(self) -> dict[str, Any]:
        """What the browser is allowed to see. Never contains hashes or raw values."""
        card = self.card
        return {
            "verification_id": str(self.verification["id"]),
            "status": self.status,
            "verdict": self.verdict,
            "points": self.points,
            "clean_pct": self.clean_pct,
            "retryable": False,
            "reason_code": self.reason_code,
            "message": self.message or USER_MESSAGES.get(self.reason_code, USER_MESSAGES["blocked"]),
            "enforced": bool(card.get("enforced")),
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


def _risk_label(result: ScoreResult, prohibited: bool, age_blocked: bool) -> str:
    if prohibited:
        return "restricted"
    if age_blocked or result.verdict == VERDICT_BLOCK:
        return "high"
    if result.verdict == VERDICT_REVIEW:
        return "medium"
    return "low"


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
    guild_id = int(guild["id"])
    verification_id = verification["id"]
    discord_id = int(user["id"])
    username = user.get("username") or ""

    # 1. Hash immediately. Raw values stay in local variables only.
    raw_ip = _safe_ip(inp.raw_ip)
    ip_hash, subnet_hash = ip_hashes(pepper, raw_ip)
    fp_hash = hash_fingerprint(pepper, inp.fingerprint or "missing")
    device_hash = device_fingerprint_hash(pepper, inp.device_fingerprint) if inp.device_fingerprint else ""

    # 2. Network intelligence (coarse data only). Only provider-confirmed flags
    #    are used. A provider error yields an empty flag set, not a rejection.
    info = await intel.lookup(raw_ip)
    flags = {f for f in set(info.flags) if f in {"vpn", "proxy", "tor", "hosting"}}
    confirmed_prohibited = sorted(flags & PROHIBITED_CONNECTION_FLAGS)

    # 3. Hash lookups against banned / verified members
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

    ip_matches = await repo.find_hash_matches(guild_id, HASH_KIND_IP, ip_hash)
    subnet_matches = await repo.find_hash_matches(guild_id, HASH_KIND_SUBNET, subnet_hash)
    # Match both the legacy fingerprint hash and the stable device fingerprint
    # hash, so browser updates or orientation changes do not hide a device match.
    fp_matches: list[dict[str, Any]] = []
    seen_fp_rows: set[tuple[int, str]] = set()
    for fp_candidate in (fp_hash, device_hash):
        if not fp_candidate:
            continue
        for row in await repo.find_hash_matches(guild_id, HASH_KIND_FINGERPRINT, fp_candidate):
            key = (int(row["discord_id"]), str(row.get("status") or ""))
            if key in seen_fp_rows:
                continue
            seen_fp_rows.add(key)
            fp_matches.append(row)

    def other_with_status(rows: list[dict[str, Any]], status: str) -> bool:
        """A match from a different account (a member never matches themself)."""
        return any(
            m.get("status") == status and int(m["discord_id"]) != discord_id
            for m in rows
        )

    banned_ip = any(m["status"] == HASH_STATUS_BANNED for m in ip_matches)
    banned_fp = any(m["status"] == HASH_STATUS_BANNED for m in fp_matches)
    banned_subnet = any(m["status"] == HASH_STATUS_BANNED for m in subnet_matches)
    verified_ip = other_with_status(ip_matches, HASH_STATUS_VERIFIED)
    verified_fp = other_with_status(fp_matches, HASH_STATUS_VERIFIED)
    verified_subnet = other_with_status(subnet_matches, HASH_STATUS_VERIFIED)
    pending_ip = other_with_status(ip_matches, "review")
    pending_fp = other_with_status(fp_matches, "review")

    collect([m for m in ip_matches if m["status"] == HASH_STATUS_BANNED], "shares network with a banned account")
    collect([m for m in fp_matches if m["status"] == HASH_STATUS_BANNED], "shares device with a banned account")
    collect([m for m in subnet_matches if m["status"] == HASH_STATUS_BANNED], "shares network range with a banned account")
    collect([m for m in ip_matches if m["status"] == HASH_STATUS_VERIFIED], "shares network with a verified member")
    collect([m for m in fp_matches if m["status"] == HASH_STATUS_VERIFIED], "shares device with a verified member")
    collect([m for m in subnet_matches if m["status"] == HASH_STATUS_VERIFIED], "shares network range with a verified member")
    collect([m for m in ip_matches if m["status"] == "review"], "shares network with a pending review")
    collect([m for m in fp_matches if m["status"] == "review"], "shares device with a pending review")

    banned_names = await repo.banned_names(guild_id, exclude_discord_id=discord_id)

    since_ip = now - dt.timedelta(minutes=IP_CLUSTER_WINDOW_MINUTES)
    prior_ip_accounts = await repo.recent_ip_accounts(guild_id, ip_hash, since_ip)
    recent_ip_accounts = int(prior_ip_accounts) + 1

    invite_code = verification.get("invite_code") or ""
    recent_joins = 0
    if invite_code:
        since_join = now - dt.timedelta(minutes=JOIN_BURST_WINDOW_MINUTES)
        recent_joins = await repo.recent_join_count(guild_id, invite_code, since_join)

    created_at = discord_account_created_at(discord_id)
    age_days = max(0.0, (now - created_at).total_seconds() / 86400.0)
    avatar = user.get("avatar")
    is_default_avatar = not avatar

    ctx = CheckContext(
        ip_hash=ip_hash,
        subnet_hash=subnet_hash,
        fingerprint_hash=fp_hash,
        username=username,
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
        verified_subnet_match=verified_subnet,
        ip_match_pending=pending_ip,
        fingerprint_match_pending=pending_fp,
        display_name=user.get("global_name") or "",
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

    # 4. Decide status. Confirmed prohibited connections always reject, with no
    #    score override, no review queue and no retry.
    attempts = int(verification.get("attempts") or 0) + 1
    is_exempt = False
    is_exempt_fn = getattr(repo, "is_exempt", None)
    if is_exempt_fn is not None:
        try:
            is_exempt = bool(await is_exempt_fn(guild_id, discord_id))
        except Exception:
            is_exempt = False

    min_age_days = int(guild.get("min_account_age_days") or 0)
    prohibited = bool(confirmed_prohibited)
    age_blocked = (not prohibited) and min_age_days > 0 and age_days < min_age_days
    review_reason = ""
    rejection_code = ""
    enforced = False
    retryable = False

    if is_exempt and not prohibited:
        status = STATUS_APPROVED
        verdict = VERDICT_PASS
        reason_code = "exempt"
        review_reason = "Exempt member"
    elif prohibited:
        status = STATUS_BLOCKED
        verdict = VERDICT_BLOCK
        reason_code = "prohibited_connection"
        rejection_code = "prohibited_connection"
        enforced = True
        review_reason = "Confirmed VPN, proxy or Tor connection"
    elif age_blocked:
        status = STATUS_BLOCKED
        verdict = VERDICT_BLOCK
        reason_code = "account_age"
        rejection_code = "account_age"
        enforced = True
        review_reason = f"Account age below server minimum ({min_age_days} days)"
    elif result.verdict == VERDICT_PASS:
        status = STATUS_APPROVED
        verdict = result.verdict
        reason_code = "approved"
    elif result.verdict == VERDICT_REVIEW:
        status = STATUS_REVIEW
        verdict = result.verdict
        reason_code = "review"
        review_reason = "Score in the review band"
        if linked:
            review_reason = "Linked to an existing account"
    else:
        status = STATUS_BLOCKED
        verdict = result.verdict
        reason_code = "blocked"
        rejection_code = "blocked"
        review_reason = "Score in the block band"

    security_status = {
        STATUS_APPROVED: "verified" if reason_code == "approved" else "clean",
        STATUS_REVIEW: "review",
        STATUS_BLOCKED: "restricted" if prohibited or age_blocked else "blocked",
    }.get(status, "pending")
    risk = _risk_label(result, prohibited, age_blocked)

    # 5. Profile card (mod-facing, coarse data only, no raw values).
    card = ProfileCard(
        discord_id=discord_id,
        username=username,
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
        verdict=verdict,
        review_reason=review_reason,
        checked_at=utc_iso(now.timestamp()),
        guild_name=guild.get("name") or "",
        rejection_code=rejection_code,
        enforced=enforced,
        security_status=security_status,
    )
    card_dict = card.to_dict()

    # 6. Persist. Hashes are kept for pass/review; rejected attempts store no
    #    hash rows (no trusted-member fingerprint registration).
    retention_days = int(guild.get("review_retention_days", 30))
    coarse_expires = now + dt.timedelta(days=retention_days)
    hash_expires = now + dt.timedelta(days=int(guild.get("hash_retention_days", 90)))
    fp_hashes = [fp_hash] + ([device_hash] if device_hash else [])
    hashes = {
        HASH_KIND_IP: ip_hash,
        HASH_KIND_SUBNET: subnet_hash,
        HASH_KIND_FINGERPRINT: fp_hashes,
    }

    if status in (STATUS_APPROVED, STATUS_REVIEW):
        hash_status = HASH_STATUS_VERIFIED if status == STATUS_APPROVED else "review"
        await repo.upsert_hashes(
            guild_id, discord_id, username, verification_id, hashes, hash_status, hash_expires
        )

    update_fields: dict[str, Any] = {
        "username": username,
        "display_name": user.get("global_name") or "",
        "status": status,
        "verdict": verdict,
        "points": result.points,
        "clean_pct": result.clean_pct,
        "card": card_dict,
        "ip_hash": ip_hash,
        "subnet_hash": subnet_hash,
        "fingerprint_hash": fp_hash,
        "review_reason": review_reason,
        "attempts": attempts,
        "rejection_code": rejection_code,
        "enforced": enforced,
        "coarse_expires_at": coarse_expires,
        "expires_at": coarse_expires,
    }
    if status in (STATUS_APPROVED, STATUS_BLOCKED):
        update_fields["decided_at"] = now
    updated = await repo.update_verification(verification_id, update_fields) or {
        **verification,
        **update_fields,
    }

    if prohibited:
        # Invalidate every live link for this member in this server so a refresh
        # or another link cannot continue this verification.
        invalidate = getattr(repo, "invalidate_tokens_for_user", None)
        if invalidate is not None:
            try:
                await invalidate(guild_id, discord_id, now)
            except Exception:
                pass

    # 7. Audit + structured log events. Logging failures never break the check.
    action = {
        STATUS_APPROVED: "verification.exempt" if reason_code == "exempt" else "verification.passed",
        STATUS_REVIEW: "verification.review_queued",
        STATUS_BLOCKED: "verification.blocked",
    }.get(status, "verification.checked")
    await repo.add_audit(
        guild_id=guild_id,
        actor_id=None,
        actor_name="cta",
        action=action,
        target_type="discord_user",
        target_id=str(discord_id),
        details={
            "verification_id": str(verification_id),
            "points": result.points,
            "clean_pct": result.clean_pct,
            "verdict": verdict,
            "signals": [h.key for h in result.hits],
            "rejection_code": rejection_code,
            "card": card_dict,
        },
    )

    fired_keys = {h.key for h in result.hits}
    decision_text = {
        STATUS_APPROVED: "approved",
        STATUS_REVIEW: "held for review",
        STATUS_BLOCKED: "rejected",
    }.get(status, status)
    base_kwargs = dict(
        user_id=discord_id,
        username=username,
        decision=decision_text,
        risk=risk,
        summary=review_reason or USER_MESSAGES.get(reason_code, ""),
    )
    dedupe_base = f"verification:{verification_id}:attempt:{attempts}"
    if attempts > 1:
        await emit_event(
            repo, guild_id, "verification.retried",
            dedupe_key=f"{dedupe_base}:retried", detection="repeated_attempt", **base_kwargs,
        )
    if prohibited:
        flag_events = {
            "vpn": "security.vpn_detected",
            "proxy": "security.proxy_detected",
            "tor": "security.tor_detected",
        }
        for flag in confirmed_prohibited:
            await emit_event(
                repo, guild_id, flag_events[flag],
                dedupe_key=f"{dedupe_base}:{flag}",
                detection=flag, **base_kwargs,
            )
        await emit_event(
            repo, guild_id, "verification.rejected",
            dedupe_key=f"{dedupe_base}:rejected",
            detection="prohibited_connection", **base_kwargs,
        )
    elif age_blocked:
        await emit_event(
            repo, guild_id, "security.account_age_restriction",
            dedupe_key=f"{dedupe_base}:age",
            detection="account_age", **base_kwargs,
        )
        await emit_event(
            repo, guild_id, "verification.rejected",
            dedupe_key=f"{dedupe_base}:rejected",
            detection="account_age", **base_kwargs,
        )
    elif status == STATUS_APPROVED:
        await emit_event(
            repo, guild_id, "verification.completed",
            dedupe_key=f"{dedupe_base}:completed",
            detection="exempt" if reason_code == "exempt" else "checks_passed", **base_kwargs,
        )
    else:
        if "hosting" in flags:
            await emit_event(
                repo, guild_id, "security.suspicious_hosting",
                dedupe_key=f"{dedupe_base}:hosting",
                detection="hosting", **base_kwargs,
            )
        if status == STATUS_REVIEW:
            await emit_event(
                repo, guild_id, "security.suspicious_account",
                dedupe_key=f"{dedupe_base}:suspicious",
                detection="score_review", **base_kwargs,
            )
        await emit_event(
            repo, guild_id, "verification.rejected",
            dedupe_key=f"{dedupe_base}:rejected",
            detection=rejection_code or "blocked", **base_kwargs,
        )

    if fired_keys & {IP_VPN, IP_PROXY, IP_TOR, IP_HOSTING, IP_MULTI_ACCOUNT}:
        if "hosting" in flags and not prohibited:
            await emit_event(
                repo, guild_id, "security.suspicious_hosting",
                dedupe_key=f"{dedupe_base}:hosting2",
                detection="hosting", **base_kwargs,
            )
    if fired_keys & {IP_MATCH_BANNED, SUBNET_MATCH_BANNED, NAME_SIMILARITY_BANNED}:
        await emit_event(
            repo, guild_id, "security.duplicate_account",
            dedupe_key=f"{dedupe_base}:duplicate",
            detection="linked_banned_account", **base_kwargs,
        )
    if fired_keys & {
        FINGERPRINT_MATCH_BANNED,
        FINGERPRINT_MATCH_VERIFIED,
        FINGERPRINT_MATCH_PENDING,
    }:
        await emit_event(
            repo, guild_id, "security.device_match",
            dedupe_key=f"{dedupe_base}:device",
            detection="device_hash_match", **base_kwargs,
        )
    if fired_keys & {SUBNET_MATCH_BANNED, SUBNET_MATCH_VERIFIED}:
        await emit_event(
            repo, guild_id, "security.duplicate_account",
            dedupe_key=f"{dedupe_base}:subnet",
            detection="network_range_match", **base_kwargs,
        )
    # One alert per attempt when an alt is caught or the verification is not
    # approved. The bot pings the roles chosen with /cta logs config for these.
    alt_matches: set[str] = set()
    for key, label in (
        (IP_MATCH_BANNED, "shared network"),
        (IP_MATCH_VERIFIED, "shared network"),
        (IP_MATCH_PENDING, "shared network"),
        (SUBNET_MATCH_BANNED, "shared network range"),
        (SUBNET_MATCH_VERIFIED, "shared network range"),
        (FINGERPRINT_MATCH_BANNED, "shared device"),
        (FINGERPRINT_MATCH_VERIFIED, "shared device"),
        (FINGERPRINT_MATCH_PENDING, "shared device"),
        (NAME_SIMILARITY_BANNED, "similar name"),
    ):
        if key in fired_keys:
            alt_matches.add(label)
    if status != STATUS_APPROVED or alt_matches:
        await emit_event(
            repo, guild_id, "security.alt_detected",
            dedupe_key=f"{dedupe_base}:alt",
            detection="alt_match" if alt_matches else (rejection_code or status),
            details={"status": status, "matches": sorted(alt_matches)},
            **base_kwargs,
        )
    if attempts >= 3:
        await emit_event(
            repo, guild_id, "security.repeated_attempts",
            dedupe_key=f"{dedupe_base}:repeated",
            detection="repeated_attempts",
            details={"attempts": attempts},
            **base_kwargs,
        )
    if attempts >= 5 or (prohibited and attempts >= 2):
        await emit_event(
            repo, guild_id, "security.potential_abuse",
            dedupe_key=f"{dedupe_base}:abuse",
            detection="repeated_prohibited_attempts" if prohibited else "many_attempts",
            details={"attempts": attempts},
            **base_kwargs,
        )

    return CheckOutcome(
        verification=updated,
        status=status,
        verdict=verdict,
        points=result.points,
        clean_pct=result.clean_pct,
        card=card_dict,
        retryable=False,
        reason_code=reason_code,
        message=USER_MESSAGES.get(reason_code, USER_MESSAGES["blocked"]),
    )
