"""Verification orchestration: validate -> hash -> assess -> score -> enforce -> store.

The raw IP and the raw fingerprint exist only inside this function's local
variables. They are hashed at the top and never written anywhere.

Confirmed VPN, proxy and Tor connections are rejected immediately. They do not
get a retry page, a review bypass, a verified role, a moderator override or
hash registration. Provider outages and uncertain classifications do not
trigger this rule: only confirmed provider/feed evidence does. Missing
intelligence is held or retried according to the configured failure policy and
is never silently treated as clean.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import time
from dataclasses import dataclass
from typing import Any

from .alt_detection import AltInput, assess_alt
from .anti_alt.config import AntiAltConfig
from .anti_alt.correlation import (
    DECISION_HIGH_RISK,
    DECISION_MANUAL_REVIEW,
    DECISION_STRONG_ALT_EVIDENCE,
    DECISION_SUSPICIOUS,
)
from .anti_alt.fingerprint import (
    derive_fingerprint_hashes,
    parse_fingerprint_payload,
)
from .anti_alt.models import FingerprintObservation, NetworkObservation, RelationshipRecord
from .anti_alt.pipeline import build_current_observation, evaluate_anti_alt
from .anti_alt.retrieval import RetrievalOutcome, combine, degraded_sources, retrieve
from .monitoring.logging_setup import get_logger
from .monitoring.metrics import (
    ANTI_ALT_DURATION,
    record_anti_alt_degraded,
    record_anti_alt_similarity,
    record_background_task_failure,
    record_verification_outcome,
)
from .crypto import (
    device_fingerprint_hash,
    fingerprint_hash as hash_fingerprint,
    ip_hashes_with_policy,
    normalize_ip,
    versioned_fingerprint_hash,
)
from .intel.base import (
    PROBABLE_CLASSES,
    Assessment,
    IPInfo,
    IPProvider,
    ProviderResult,
    STATE_CONFIRMED_PROHIBITED,
    STATE_INVALID_INPUT,
    STATE_SUSPICIOUS,
    STATE_UNAVAILABLE,
    STATE_UNKNOWN,
    STATUS_UNAVAILABLE,
)
from .intel.classify import classify_results
from .intel.iputil import load_subnet_rules, subnet_policy_for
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
    STATUS_RETRY,
    STATUS_REVIEW,
    ProfileCard,
    effective_clean_pct,
    utc_iso,
)
from .scoring import (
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
    NAME_SIMILARITY_BANNED,
    PROHIBITED_CONNECTION_FLAGS,
    SUBNET_MATCH_BANNED,
    SUBNET_MATCH_VERIFIED,
    VERDICT_BLOCK,
    VERDICT_PASS,
    VERDICT_REVIEW,
    CheckContext,
    ScoreResult,
    name_similarity as score_name_similarity,
    score_context,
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
    "intel_unavailable": "The network check could not finish. Wait a moment and try again. No verified role was granted.",
    "invalid_input": "We could not read your network connection. Please try again later.",
    "anti_alt_unavailable": "The account check could not finish. Wait a moment and try again. No verified role was granted.",
}

log = get_logger("vouch.verify")

_INTEL_PENDING_STATES = (STATE_UNAVAILABLE, STATE_UNKNOWN)
_MOBILE_SUPPRESSED = frozenset({"mobile_carrier", "public_wifi"})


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
    user_agent: str = ""
    accept_language: str = ""
    fingerprint_version: str = ""
    fingerprint_data: Any = None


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
    review_reason: str = ""

    def public_payload(self) -> dict[str, Any]:
        """What the browser is allowed to see. Never contains hashes or raw values."""
        card = self.card
        return {
            "verification_id": str(self.verification["id"]),
            "status": self.status,
            "verdict": self.verdict,
            "points": self.points,
            "clean_pct": self.clean_pct,
            "retryable": bool(self.retryable),
            "reason_code": self.reason_code,
            "message": self.message or USER_MESSAGES.get(self.reason_code, USER_MESSAGES["blocked"]),
            "review_reason": self.review_reason,
            "enforced": bool(card.get("enforced")),
            "checks": [{"key": s["key"], "label": s["label"], "points": s["points"]} for s in card.get("signals", [])],
        }


def _safe_ip(raw_ip: str) -> str:
    try:
        return normalize_ip(raw_ip)
    except ValueError:
        # Sentinel address, not a bind address.
        return "0.0.0.0"  # nosec B104


class _LegacyProvider(IPProvider):
    """Adapts an old ``lookup(ip) -> IPInfo`` provider for classification."""

    def __init__(self, info: IPInfo) -> None:
        self.info = info
        self.name = info.source or "legacy"
        self.dataset_family = info.source or "legacy"

    async def lookup(self, ip: str, context: dict[str, Any] | None = None) -> IPInfo:
        return self.info


async def _assess_intelligence(intel: Any, raw_ip: str, inp: CheckInput) -> Assessment:
    context = {
        "user_agent": (inp.user_agent or "")[:256],
        "accept_language": (inp.accept_language or "")[:128],
    }
    assess = getattr(intel, "assess", None)
    if callable(assess):
        try:
            result = assess(raw_ip, context=context)
            if asyncio.iscoroutine(result):
                result = await result
            if isinstance(result, Assessment):
                return result
        except Exception as exc:
            return classify_results(
                [
                    ProviderResult(
                        provider="intel",
                        dataset_family="intel",
                        status=STATUS_UNAVAILABLE,
                        error=type(exc).__name__,
                        privacy_available=True,
                    )
                ]
            )
    lookup = getattr(intel, "lookup", None)
    if not callable(lookup):
        return classify_results(
            [
                ProviderResult(
                    provider="intel",
                    dataset_family="intel",
                    status=STATUS_UNAVAILABLE,
                    error="no intel service",
                    privacy_available=True,
                )
            ]
        )
    try:
        try:
            part = lookup(raw_ip, context=context)
        except TypeError:
            part = lookup(raw_ip)
        if asyncio.iscoroutine(part):
            part = await part
    except Exception as exc:
        return classify_results(
            [
                ProviderResult(
                    provider=getattr(intel, "name", "intel") or "intel",
                    dataset_family=getattr(intel, "dataset_family", "") or getattr(intel, "name", "intel") or "intel",
                    status=STATUS_UNAVAILABLE,
                    error=type(exc).__name__,
                    privacy_available=True,
                )
            ]
        )
    if isinstance(part, Assessment):
        return part
    if isinstance(part, ProviderResult):
        return classify_results([part])
    if isinstance(part, IPInfo):
        adapter = _LegacyProvider(part)
        result = adapter.lookup_result(raw_ip)
        if asyncio.iscoroutine(result):
            result = await result
        return classify_results([result])
    return classify_results(
        [
            ProviderResult(
                provider=getattr(intel, "name", "intel") or "intel",
                dataset_family=getattr(intel, "name", "intel") or "intel",
                status=STATUS_UNAVAILABLE,
                error="invalid intel result",
                privacy_available=True,
            )
        ]
    )


def public_review_explanation(review_reason: str, alt_decision: str = "") -> str:
    """Return a safe member-facing reason for a review hold.

    The weighted score and the anti-alt correlation engine are separate. A
    clean score can still be held for review, so the result page must say why
    without exposing linked account IDs or raw signals.
    """
    reason = (review_reason or "").strip().lower()
    decision = (alt_decision or "").strip().upper()
    if "conflicting" in reason or "uncertain" in reason:
        return (
            "Some browser signals were unclear or did not agree. "
            "A moderator will check this account before it is approved."
        )
    if "network intelligence" in reason:
        return "The connection type needs a manual check. A moderator will decide."
    if "account correlation" in reason and "could not" in reason:
        return (
            "The account correlation check could not finish. "
            "A moderator will check this account before it is approved."
        )
    if "weak network or name" in reason:
        return "Weak network or name evidence needs a moderator check."
    if "linked to an existing account" in reason:
        return "This account is linked to an existing account. A moderator will check it."
    if "correlated account evidence" in reason or "account correlation" in reason:
        return (
            "Some browser, device or account signals are similar to another account in this server. "
            "This is not proof of an alt account. A moderator will check it."
        )
    if reason and "score" in reason:
        return "The risk score placed this attempt in the review band. A moderator will check it."
    if decision == "MANUAL_REVIEW":
        return (
            "Some browser signals were unclear or did not agree. "
            "A moderator will check this account before it is approved."
        )
    if decision in {"SUSPICIOUS", "HIGH_RISK"}:
        return (
            "Some browser, device or account signals are similar to another account in this server. "
            "This is not proof of an alt account. A moderator will check it."
        )
    if reason:
        return "This hold needs a moderator check before the account is approved."
    return ""


def _has_reviewable_network_evidence(assessment: Assessment) -> bool:
    """True only when a privacy-capable provider reported probable evidence.

    The optional free ip-api lookup is context only. Its probable-proxy hint
    must stay advisory and must not hold an otherwise clean account for review.
    """
    if assessment.state != STATE_SUSPICIOUS:
        return False
    results = list(getattr(assessment, "provider_results", []) or [])
    if not results:
        return True
    privacy_providers = {
        str(getattr(result, "provider", "") or getattr(result, "dataset_family", "") or "")
        for result in results
        if bool(getattr(result, "privacy_available", False))
    }
    if not privacy_providers:
        return False
    for item in assessment.evidence:
        if item.category not in PROBABLE_CLASSES or item.freshness == "expired":
            continue
        source = str(item.source or "")
        family = str(item.provider_family or "")
        if source in privacy_providers or family in privacy_providers:
            return True
    return False


def _risk_label(result: ScoreResult, prohibited: bool, age_blocked: bool, intel_pending: bool = False) -> str:
    if prohibited:
        return "restricted"
    if intel_pending:
        return "unknown"
    if age_blocked or result.verdict == VERDICT_BLOCK:
        return "high"
    if result.verdict == VERDICT_REVIEW:
        return "medium"
    return "low"


def _dedupe_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[int, str]] = set()
    out: list[dict[str, Any]] = []
    for row in rows:
        key = (int(row["discord_id"]), str(row.get("status") or ""))
        if key in seen:
            continue
        seen.add(key)
        out.append(row)
    return out


async def perform_check(
    repo: Any,
    settings: Any,
    intel: Any,
    verification: dict[str, Any],
    guild: dict[str, Any],
    user: dict[str, Any],
    inp: CheckInput,
    *,
    claimed_attempt: int | None = None,
) -> CheckOutcome:
    """Run all checks for a verification row. `user` has id, username, global_name, avatar (hash or None)."""
    check_started = time.perf_counter()
    now = dt.datetime.now(dt.timezone.utc)
    pepper = settings.hash_pepper
    if not pepper:
        raise RuntimeError("HASH_PEPPER is not configured")
    query_timeout = max(0.1, float(getattr(settings, "anti_alt_query_timeout_seconds", 5.0) or 5.0))
    retrieval_outcomes: list[RetrievalOutcome] = []
    guild_id = int(guild["id"])
    verification_id = verification["id"]
    discord_id = int(user["id"])
    username = user.get("username") or ""

    # 1. Validate and hash immediately. Raw values stay local only.
    anti_config = AntiAltConfig.from_settings(settings)
    parsed_fp = parse_fingerprint_payload(
        inp.fingerprint_data,
        user_agent=inp.user_agent or "",
        accept_language=inp.accept_language or "",
        timezone=inp.browser_timezone,
        fingerprint_version=inp.fingerprint_version or "",
    )
    raw_ip_error = False
    try:
        raw_ip = normalize_ip(inp.raw_ip)
    except ValueError:
        raw_ip_error = True
        # Sentinel address, not a bind address.
        raw_ip = "0.0.0.0"  # nosec B104

    # 2. Network intelligence with explicit states.
    if raw_ip_error:
        assessment = Assessment(
            state=STATE_INVALID_INPUT,
            classifications=["unknown"],
            info=IPInfo(),
            notes=["invalid input address"],
        )
    else:
        assessment = await _assess_intelligence(intel, raw_ip, inp)

    info = assessment.info
    flags = {f for f in set(assessment.flags) if f in {"vpn", "proxy", "tor", "hosting"}}
    if assessment.state != STATE_CONFIRMED_PROHIBITED:
        flags -= PROHIBITED_CONNECTION_FLAGS
    confirmed_prohibited = sorted(flags & PROHIBITED_CONNECTION_FLAGS)
    # Local-only assessments (no privacy provider configured, or an
    # unsupported plan) are not an outage. They continue with local flags,
    # the same way the app worked before paid providers were added.
    intel_pending = assessment.state in _INTEL_PENDING_STATES and not bool(getattr(assessment, "local_only", False))
    intel_invalid = raw_ip_error or assessment.state == STATE_INVALID_INPUT

    # Network type context for subnet policy and alt matching.
    network_categories: set[str] = {
        item.category for item in assessment.evidence if item.confidence >= 0.65 and item.freshness != "expired"
    }
    if not network_categories and info.mobile_carrier:
        network_categories.add("mobile_carrier")
    subnet_rules = load_subnet_rules(getattr(settings, "subnet_rules", "") or None)
    subnet_policy = subnet_policy_for(network_categories, subnet_rules)
    suppress_network_matches = bool(network_categories & _MOBILE_SUPPRESSED)

    # Pepper rotation support: current pepper writes new hashes; previous
    # pepper is still accepted for lookups during a controlled rotation.
    peppers: list[str] = [pepper]
    previous_pepper = str(getattr(settings, "hash_pepper_previous", "") or "")
    if previous_pepper and previous_pepper != pepper:
        peppers.append(previous_pepper)

    ip_hash, subnet_hash = ip_hashes_with_policy(pepper, raw_ip, subnet_policy.prefix_v4, subnet_policy.prefix_v6)
    derived_fp: dict[str, Any] | None = None
    current_observation: FingerprintObservation | None = None
    structured_active = parsed_fp.weighted
    if structured_active:
        # The structured payload is validated, normalized and hashed
        # server-side. Client-submitted legacy fingerprint strings are not
        # trusted as authoritative for this path.
        derived_fp = derive_fingerprint_hashes(pepper, parsed_fp)
        current_observation = build_current_observation(
            pepper,
            parsed_fp,
            discord_id=discord_id,
            verification_id=verification_id,
            now=now,
            config=anti_config,
        )
        fp_hash = str(derived_fp["browser_hash"])
        device_hash = str(derived_fp["device_hash"])
        versioned_hash = ""
    else:
        fp_hash = hash_fingerprint(pepper, inp.fingerprint or "missing")
        device_hash = device_fingerprint_hash(pepper, inp.device_fingerprint) if inp.device_fingerprint else ""
        versioned_hash = (
            versioned_fingerprint_hash(pepper, inp.fingerprint, inp.fingerprint_version)
            if inp.fingerprint_version and inp.fingerprint
            else ""
        )

    ip_candidates: list[str] = []
    subnet_candidates: list[str] = []
    fp_candidates: list[str] = []
    for candidate_pepper in peppers:
        c_ip, c_subnet = ip_hashes_with_policy(
            candidate_pepper, raw_ip, subnet_policy.prefix_v4, subnet_policy.prefix_v6
        )
        if c_ip and c_ip not in ip_candidates:
            ip_candidates.append(c_ip)
        if c_subnet and c_subnet not in subnet_candidates:
            subnet_candidates.append(c_subnet)
        if structured_active:
            # Versioned structured identifiers are matched through observed
            # signal similarity, not through exact legacy hash matching.
            continue
        candidates = [
            hash_fingerprint(candidate_pepper, inp.fingerprint or "missing"),
        ]
        if inp.device_fingerprint:
            candidates.append(device_fingerprint_hash(candidate_pepper, inp.device_fingerprint))
        if inp.fingerprint_version and inp.fingerprint:
            candidates.append(versioned_fingerprint_hash(candidate_pepper, inp.fingerprint, inp.fingerprint_version))
        for value in candidates:
            if value and value not in fp_candidates:
                fp_candidates.append(value)

    # 3. Hash lookups against banned / verified / pending members.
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

    ip_matches: list[dict[str, Any]] = []
    subnet_matches: list[dict[str, Any]] = []
    fp_matches: list[dict[str, Any]] = []
    hash_outcomes: list[RetrievalOutcome] = []
    if not intel_invalid:
        for value in ip_candidates:
            outcome, rows = await retrieve(
                "hash_matches",
                repo.find_hash_matches,
                guild_id,
                HASH_KIND_IP,
                value,
                timeout=query_timeout,
            )
            hash_outcomes.append(outcome)
            ip_matches.extend(rows or [])
        if not suppress_network_matches:
            for value in subnet_candidates:
                outcome, rows = await retrieve(
                    "hash_matches",
                    repo.find_hash_matches,
                    guild_id,
                    HASH_KIND_SUBNET,
                    value,
                    timeout=query_timeout,
                )
                hash_outcomes.append(outcome)
                subnet_matches.extend(rows or [])
        for value in fp_candidates:
            outcome, rows = await retrieve(
                "hash_matches",
                repo.find_hash_matches,
                guild_id,
                HASH_KIND_FINGERPRINT,
                value,
                timeout=query_timeout,
            )
            hash_outcomes.append(outcome)
            fp_matches.extend(rows or [])
    if hash_outcomes:
        retrieval_outcomes.append(combine("hash_matches", hash_outcomes))
    ip_matches = _dedupe_rows(ip_matches)
    subnet_matches = _dedupe_rows(subnet_matches)
    fp_matches = _dedupe_rows(fp_matches)

    def other_with_status(rows: list[dict[str, Any]], status: str) -> bool:
        """A match from a different account (a member never matches themself)."""
        return any(m.get("status") == status and int(m["discord_id"]) != discord_id for m in rows)

    def any_banned(rows: list[dict[str, Any]]) -> bool:
        return any(m.get("status") == HASH_STATUS_BANNED and int(m["discord_id"]) != discord_id for m in rows)

    banned_ip = any_banned(ip_matches) and not suppress_network_matches
    banned_fp = any_banned(fp_matches)
    banned_subnet = any_banned(subnet_matches) and not suppress_network_matches
    verified_ip = other_with_status(ip_matches, HASH_STATUS_VERIFIED) and not suppress_network_matches
    verified_fp = other_with_status(fp_matches, HASH_STATUS_VERIFIED)
    verified_subnet = other_with_status(subnet_matches, HASH_STATUS_VERIFIED) and not suppress_network_matches
    pending_ip = other_with_status(ip_matches, STATUS_REVIEW) and not suppress_network_matches
    pending_fp = other_with_status(fp_matches, STATUS_REVIEW)

    if not suppress_network_matches:
        collect([m for m in ip_matches if m["status"] == HASH_STATUS_BANNED], "shares network with a banned account")
        collect(
            [m for m in subnet_matches if m["status"] == HASH_STATUS_BANNED],
            "shares network range with a banned account",
        )
        collect([m for m in ip_matches if m["status"] == HASH_STATUS_VERIFIED], "shares network with a verified member")
        collect(
            [m for m in subnet_matches if m["status"] == HASH_STATUS_VERIFIED],
            "shares network range with a verified member",
        )
        collect([m for m in ip_matches if m["status"] == STATUS_REVIEW], "shares network with a pending review")
    collect([m for m in fp_matches if m["status"] == HASH_STATUS_BANNED], "shares device with a banned account")
    collect([m for m in fp_matches if m["status"] == HASH_STATUS_VERIFIED], "shares device with a verified member")
    collect([m for m in fp_matches if m["status"] == STATUS_REVIEW], "shares device with a pending review")

    outcome, banned_name_rows = await retrieve(
        "banned_names",
        repo.banned_names,
        guild_id,
        exclude_discord_id=discord_id,
        timeout=query_timeout,
    )
    retrieval_outcomes.append(outcome)
    banned_names = banned_name_rows or []

    since_ip = now - dt.timedelta(minutes=IP_CLUSTER_WINDOW_MINUTES)
    if suppress_network_matches or intel_invalid:
        recent_ip_accounts = 1
    else:
        outcome, prior_ip_accounts = await retrieve(
            "recent_ip_accounts",
            repo.recent_ip_accounts,
            guild_id,
            ip_hash,
            since_ip,
            timeout=query_timeout,
        )
        retrieval_outcomes.append(outcome)
        recent_ip_accounts = int(prior_ip_accounts or 0) + 1

    invite_code = verification.get("invite_code") or ""
    recent_joins = 0
    if invite_code:
        since_join = now - dt.timedelta(minutes=JOIN_BURST_WINDOW_MINUTES)
        outcome, join_count = await retrieve(
            "invite_activity",
            repo.recent_join_count,
            guild_id,
            invite_code,
            since_join,
            timeout=query_timeout,
        )
        retrieval_outcomes.append(outcome)
        recent_joins = int(join_count or 0)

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

    # 3b. Provider-independent anti-alt engine. This evaluates internal
    # device, network, account-history and temporal evidence only. Retrieval
    # failures are explicit outcomes and never become empty evidence.
    anti_started = time.perf_counter()
    banned_rows: list[dict[str, Any]] = []
    list_banned_fn = getattr(repo, "list_banned", None)
    if callable(list_banned_fn):
        outcome, rows = await retrieve("banned_accounts", list_banned_fn, guild_id, limit=200, timeout=query_timeout)
        retrieval_outcomes.append(outcome)
        banned_rows = rows or []
    name_sim_map: dict[int, float] = {}
    for row in banned_rows or []:
        if not isinstance(row, dict):
            continue
        try:
            related_id = int(row.get("discord_id") or 0)
        except (TypeError, ValueError):
            continue
        if not related_id or related_id == discord_id:
            continue
        best_sim = 0.0
        for candidate_name in (username, user.get("global_name") or ""):
            if not candidate_name:
                continue
            for banned_name in (row.get("username") or "", row.get("display_name") or ""):
                if not banned_name:
                    continue
                value = score_name_similarity(candidate_name, banned_name)
                if value > best_sim:
                    best_sim = value
        if best_sim >= 0.85:
            name_sim_map[related_id] = round(best_sim, 4)

    prior_verifications = 0
    prior_blocks = 0
    prior_bans = 0
    list_ver_fn = getattr(repo, "list_verifications_by_discord", None)
    if callable(list_ver_fn):
        outcome, prior_rows = await retrieve(
            "account_history", list_ver_fn, discord_id, limit=20, timeout=query_timeout
        )
        retrieval_outcomes.append(outcome)
        for row in prior_rows or []:
            if not isinstance(row, dict) or int(row.get("guild_id") or 0) != guild_id:
                continue
            if str(row.get("id")) == str(verification_id):
                continue
            prior_verifications += 1
            if row.get("status") == STATUS_BLOCKED:
                prior_blocks += 1
            elif row.get("status") == "banned":
                prior_bans += 1

    candidate_observations: list[FingerprintObservation] = []
    if current_observation is not None and derived_fp is not None and not intel_invalid:
        finder = getattr(repo, "find_candidate_fingerprint_observations", None)
        if callable(finder):
            outcome, candidate_rows = await retrieve(
                "fingerprint_candidates",
                finder,
                guild_id,
                discord_id,
                derived_fp.get("signal_digests") or {},
                [str(derived_fp.get("device_hash") or "")],
                [str(derived_fp.get("browser_hash") or "")],
                now,
                anti_config.max_candidate_observations,
                timeout=query_timeout,
            )
            retrieval_outcomes.append(outcome)
            candidate_observations = [
                FingerprintObservation.from_row(row) for row in candidate_rows or [] if isinstance(row, dict)
            ]

    network_history: list[NetworkObservation] = []
    if not intel_invalid and not suppress_network_matches:
        net_hist_fn = getattr(repo, "find_network_overlap_observations", None)
        if callable(net_hist_fn):
            outcome, net_rows = await retrieve(
                "network_history",
                net_hist_fn,
                guild_id,
                discord_id,
                ip_hash,
                subnet_hash,
                now,
                200,
                timeout=query_timeout,
            )
            retrieval_outcomes.append(outcome)
            network_history = [NetworkObservation.from_row(row) for row in net_rows or [] if isinstance(row, dict)]

    relationship_history: list[RelationshipRecord] = []
    rel_list_fn = getattr(repo, "list_account_relationships", None)
    if callable(rel_list_fn):
        outcome, rel_rows = await retrieve(
            "relationships", rel_list_fn, guild_id, discord_id, now, timeout=query_timeout
        )
        retrieval_outcomes.append(outcome)
        relationship_history = [RelationshipRecord.from_row(row) for row in rel_rows or [] if isinstance(row, dict)]

    related_ids: set[int] = set()
    for observation in candidate_observations:
        if observation.discord_id:
            related_ids.add(int(observation.discord_id))
    for observation in network_history:
        if observation.discord_id:
            related_ids.add(int(observation.discord_id))
    for matches in (ip_matches, subnet_matches, fp_matches):
        for row in matches:
            try:
                related_id = int(row.get("discord_id") or 0)
            except (TypeError, ValueError):
                continue
            if related_id:
                related_ids.add(related_id)
    related_ids.update(int(key) for key in name_sim_map.keys() if int(key) > 0)
    related_ids.discard(discord_id)
    statuses_map: dict[int, str] = {}
    status_fn = getattr(repo, "get_account_statuses", None)
    if callable(status_fn) and related_ids:
        outcome, status_rows = await retrieve(
            "account_statuses", status_fn, guild_id, sorted(related_ids), timeout=query_timeout
        )
        retrieval_outcomes.append(outcome)
        statuses_map = {int(k): str(v) for k, v in (status_rows or {}).items()}

    legacy_fp_matches = [row for row in fp_matches if str(row.get("fingerprint_version") or "") != "3"]
    versioned_fp_matches = [row for row in fp_matches if str(row.get("fingerprint_version") or "") == "3"]
    degraded = degraded_sources(retrieval_outcomes)
    anti_eval = evaluate_anti_alt(
        config=anti_config,
        now=now,
        guild_id=guild_id,
        discord_id=discord_id,
        verification_id=verification_id,
        parsed=parsed_fp,
        current_observation=current_observation,
        candidate_observations=candidate_observations,
        statuses=statuses_map,
        legacy_device_matches=legacy_fp_matches,
        versioned_device_matches=versioned_fp_matches,
        ip_matches=ip_matches,
        subnet_matches=subnet_matches,
        network_history=network_history,
        relationships=relationship_history,
        name_similarity=name_sim_map,
        current_ip_hash=ip_hash,
        current_subnet_hash=subnet_hash,
        network_types=network_categories,
        dominant_network_type=sorted(network_categories)[0] if network_categories else "",
        account_age_days=age_days,
        default_avatar=is_default_avatar,
        repeated_attempts=int(verification.get("attempts") or 0),
        invite_burst=recent_joins,
        recent_ip_accounts=recent_ip_accounts,
        prior_verifications=prior_verifications,
        prior_blocks=prior_blocks,
        prior_bans=prior_bans,
        retrieval_failures=degraded,
    )
    ANTI_ALT_DURATION.observe(max(0.0, time.perf_counter() - anti_started))
    for link in anti_eval.device_links:
        if getattr(link, "similarity", 0) > 0:
            record_anti_alt_similarity(float(link.similarity))
    anti = anti_eval.result
    engine_blocks = anti.decision == DECISION_STRONG_ALT_EVIDENCE
    engine_manual = anti.decision == DECISION_MANUAL_REVIEW
    anti_degraded = bool(getattr(anti, "degraded", False))
    if anti_degraded:
        for source in degraded:
            record_anti_alt_degraded(source)

    # 4. Alt correlation and decision policy.
    fired_keys = {h.key for h in result.hits}
    alt = assess_alt(
        AltInput(
            banned_ip=banned_ip,
            banned_fingerprint=banned_fp,
            banned_subnet=banned_subnet,
            verified_ip=verified_ip,
            verified_fingerprint=verified_fp,
            verified_subnet=verified_subnet,
            pending_ip=pending_ip,
            pending_fingerprint=pending_fp,
            name_similar=NAME_SIMILARITY_BANNED in fired_keys,
            network_types=network_categories,
            recent_ip_accounts=recent_ip_accounts,
            account_age_days=age_days,
            default_avatar=is_default_avatar,
            repeated_attempts=int(verification.get("attempts") or 0),
            score_verdict=result.verdict,
            fired=fired_keys,
            linked_count=len(linked),
        )
    )

    raw_attempts = int(verification.get("attempts") or 0) + 1
    attempts = int(claimed_attempt) if claimed_attempt is not None else raw_attempts
    is_exempt = False
    is_exempt_fn = getattr(repo, "is_exempt", None)
    if is_exempt_fn is not None:
        try:
            is_exempt = bool(await is_exempt_fn(guild_id, discord_id))
        except Exception:
            is_exempt = False

    min_age_days = int(guild.get("min_account_age_days") or 0)
    prohibited = bool(confirmed_prohibited) and assessment.state == STATE_CONFIRMED_PROHIBITED
    age_blocked = (not prohibited) and min_age_days > 0 and age_days < min_age_days
    failure_policy = str(getattr(settings, "intel_failure_policy", "retry") or "retry").lower()
    if failure_policy not in {"retry", "review", "block"}:
        failure_policy = "retry"

    verdict = result.verdict
    review_reason = ""
    rejection_code = ""
    enforced = False
    retryable = False
    reason_code = ""

    if prohibited:
        status = STATUS_BLOCKED
        verdict = VERDICT_BLOCK
        reason_code = "prohibited_connection"
        rejection_code = "prohibited_connection"
        enforced = True
        review_reason = "Confirmed VPN, proxy or Tor connection"
    elif intel_invalid:
        # Invalid input is rejected safely without accusing the member of VPN
        # use and without storing hashes.
        status = STATUS_BLOCKED
        verdict = VERDICT_BLOCK
        reason_code = "invalid_input"
        rejection_code = "invalid_input"
        review_reason = "Could not read the network connection"
    elif intel_pending and not engine_blocks:
        if failure_policy == "block":
            status = STATUS_BLOCKED
            verdict = VERDICT_BLOCK
            reason_code = "intel_unavailable"
            rejection_code = "intel_unavailable"
            review_reason = "Network check could not complete"
        elif failure_policy == "review":
            status = STATUS_REVIEW
            verdict = VERDICT_REVIEW
            reason_code = "intel_unavailable"
            review_reason = "Network check could not complete"
        else:
            status = STATUS_RETRY
            verdict = VERDICT_REVIEW
            reason_code = "intel_unavailable"
            review_reason = "Network check is temporarily unavailable"
            retryable = True
    elif engine_blocks:
        # The provider-independent engine found strong independent evidence.
        # This works even when network intelligence is unavailable and cannot
        # be bypassed by an exemption.
        status = STATUS_BLOCKED
        verdict = VERDICT_BLOCK
        reason_code = "blocked"
        rejection_code = "blocked"
        review_reason = "Strong correlated account evidence"
    elif anti_degraded:
        # Critical anti-alt evidence could not be retrieved. Never report a
        # clean result and never auto-accuse because the database is degraded.
        retrieval_policy = str(getattr(settings, "anti_alt_retrieval_failure_policy", "retry") or "retry").lower()
        if retrieval_policy == "review":
            status = STATUS_REVIEW
            verdict = VERDICT_REVIEW
            reason_code = "anti_alt_unavailable"
            review_reason = "Account correlation check could not complete"
        else:
            status = STATUS_RETRY
            verdict = VERDICT_REVIEW
            reason_code = "anti_alt_unavailable"
            review_reason = "Account correlation check is temporarily unavailable"
            retryable = True
    elif is_exempt:
        status = STATUS_APPROVED
        verdict = VERDICT_PASS
        reason_code = "exempt"
        review_reason = "Exempt member"
    elif age_blocked:
        status = STATUS_BLOCKED
        verdict = VERDICT_BLOCK
        reason_code = "account_age"
        rejection_code = "account_age"
        enforced = True
        review_reason = f"Account age below server minimum ({min_age_days} days)"
    else:
        engine_review_reason = ""
        # Server-level anti-alt policy. Safe default: only strong evidence
        # blocks and uncertain evidence holds; suspicious/high-risk results
        # stay advisory. Owners can request a stricter review policy.
        alt_policy = str(guild.get("alt_policy") or "standard").strip().lower()
        if alt_policy not in {"standard", "high_risk_review", "strict"}:
            alt_policy = "standard"
        engine_hold = engine_manual
        policy_hold_reason = ""
        if not engine_hold:
            if anti.decision == DECISION_HIGH_RISK and alt_policy in {"high_risk_review", "strict"}:
                engine_hold = True
                policy_hold_reason = "High-risk account correlation needs manual review"
            elif anti.decision == DECISION_SUSPICIOUS and alt_policy == "strict":
                engine_hold = True
                policy_hold_reason = "Suspicious account correlation needs manual review"
        if verdict == VERDICT_BLOCK and alt.downgrade_block_to_review:
            verdict = VERDICT_REVIEW
        if verdict == VERDICT_BLOCK and engine_hold:
            verdict = VERDICT_REVIEW
            engine_review_reason = policy_hold_reason or "Conflicting or uncertain account evidence needs manual review"
        if verdict == VERDICT_PASS and engine_hold:
            # Strong evidence still blocks, uncertain or policy-selected
            # correlation results get a manual check.
            verdict = VERDICT_REVIEW
            engine_review_reason = policy_hold_reason or "Conflicting or uncertain account evidence needs manual review"
        network_review = _has_reviewable_network_evidence(assessment)
        if verdict == VERDICT_PASS and network_review:
            # A privacy-capable provider's probable VPN/proxy/residential proxy
            # evidence follows the review policy, never a mandatory rejection.
            verdict = VERDICT_REVIEW
            review_reason = "Network intelligence needs review"
        if verdict == VERDICT_PASS:
            status = STATUS_APPROVED
            reason_code = "approved"
        elif verdict == VERDICT_REVIEW:
            status = STATUS_REVIEW
            reason_code = "review"
            review_reason = "Score in the review band"
            if network_review and not result.hits:
                review_reason = "Network intelligence needs review"
            if alt.downgrade_block_to_review and alt.reason:
                review_reason = "Weak network or name evidence needs review"
            if linked:
                review_reason = "Linked to an existing account"
            if engine_review_reason:
                review_reason = engine_review_reason
        else:
            status = STATUS_BLOCKED
            reason_code = "blocked"
            rejection_code = "blocked"
            review_reason = "Score in the block band"

    intel_pending_decision = intel_pending or reason_code == "intel_unavailable" or intel_invalid
    security_status = {
        STATUS_APPROVED: "verified" if reason_code == "approved" else "clean",
        STATUS_REVIEW: "review",
        STATUS_BLOCKED: "restricted" if prohibited or age_blocked else "blocked",
        STATUS_RETRY: "pending",
    }.get(status, "pending")
    risk = _risk_label(result, prohibited, age_blocked, intel_pending=intel_pending)
    clean_pct = effective_clean_pct(
        result.clean_pct,
        status=status,
        points=result.points,
        alt_decision=anti.decision,
        alt_confidence=anti.correlation_confidence,
    )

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
        # Country is used in memory for the timezone check only. Location and
        # network-name fields are not stored on the card.
        ip_flags=sorted(flags),
        signals=[{"key": h.key, "label": h.label, "points": h.points, "detail": h.detail} for h in result.hits],
        linked_accounts=linked,
        points=result.points,
        clean_pct=clean_pct,
        verdict=verdict,
        review_reason=review_reason,
        checked_at=utc_iso(now.timestamp()),
        guild_name=guild.get("name") or "",
        rejection_code=rejection_code,
        enforced=enforced,
        security_status=security_status,
        alt_decision=anti.decision,
        alt_confidence=round(float(anti.correlation_confidence), 4),
        alt_evidence=[record.to_dict() for record in anti.evidence],
    )
    card_dict = card.to_dict()

    # 6. Persist. Hashes are kept for pass/review and score-blocked cases.
    #    Prohibited/invalid/intel-failed attempts store no hashes and never
    #    enter the trusted-member index.
    retention_days = int(guild.get("review_retention_days", 30))
    coarse_expires = now + dt.timedelta(days=retention_days)
    hash_expires = now + dt.timedelta(days=int(guild.get("hash_retention_days", 90)))
    # Structured v3 identifiers live in versioned observations and are matched
    # through weighted similarity, never through exact legacy hash matching.
    fp_hashes = [] if structured_active else [value for value in (fp_hash, device_hash, versioned_hash) if value]
    hashes = {
        HASH_KIND_IP: ip_hash,
        HASH_KIND_SUBNET: subnet_hash,
        HASH_KIND_FINGERPRINT: fp_hashes,
    }

    if (
        status in (STATUS_APPROVED, STATUS_REVIEW)
        and not intel_pending_decision
        and not intel_pending
        and not anti_degraded
    ):
        hash_status = HASH_STATUS_VERIFIED if status == STATUS_APPROVED else STATUS_REVIEW
        await repo.upsert_hashes(guild_id, discord_id, username, verification_id, hashes, hash_status, hash_expires)

    update_fields: dict[str, Any] = {
        "username": username,
        "display_name": user.get("global_name") or "",
        "status": status,
        "verdict": verdict,
        "points": result.points,
        "clean_pct": clean_pct,
        "card": card_dict,
        "review_reason": review_reason,
        "attempts": attempts,
        "rejection_code": rejection_code,
        "enforced": enforced,
        "coarse_expires_at": coarse_expires,
        "expires_at": coarse_expires,
        "alt_decision": anti.decision,
        "alt_confidence": round(float(anti.correlation_confidence), 4),
        "alt_risk": int(anti.account_risk),
        "alt_evidence": [record.to_dict() for record in anti.evidence],
    }
    avoid_hashes = prohibited or intel_invalid or intel_pending_decision or anti_degraded
    if avoid_hashes:
        update_fields["ip_hash"] = None
        update_fields["subnet_hash"] = None
        update_fields["fingerprint_hash"] = None
    else:
        update_fields["ip_hash"] = ip_hash
        update_fields["subnet_hash"] = subnet_hash
        update_fields["fingerprint_hash"] = fp_hash
    if status in (STATUS_APPROVED, STATUS_BLOCKED) and not intel_pending:
        update_fields["decided_at"] = now
    updated = await repo.update_verification(verification_id, update_fields) or {
        **verification,
        **update_fields,
    }

    # 6b. Persist structured evidence and historical observations. A storage
    # failure must not crash the member check; the transaction keeps partial
    # writes out of the database.
    evidence_dicts = [record.to_dict() for record in anti.evidence]
    if avoid_hashes:
        save_evidence_fn = getattr(repo, "save_verification_evidence", None)
        if callable(save_evidence_fn):
            try:
                await save_evidence_fn(
                    guild_id,
                    verification_id,
                    discord_id,
                    anti.decision,
                    anti.correlation_confidence,
                    anti.account_risk,
                    evidence_dicts,
                )
            except Exception as exc:
                record_background_task_failure("anti_alt_persistence")
                log.exception(
                    "anti_alt_evidence_persist_failed",
                    verification_id=str(verification_id),
                    error_type=type(exc).__name__,
                )
    else:
        record_fn = getattr(repo, "record_anti_alt_result", None)
        if callable(record_fn):
            try:
                relationship_rows = anti_eval.relationship_upserts(
                    guild_id=guild_id,
                    discord_id=discord_id,
                    verification_id=verification_id,
                    now=now,
                )
                await record_fn(
                    guild_id=guild_id,
                    discord_id=discord_id,
                    verification_id=verification_id,
                    fingerprint_observation=current_observation,
                    network_observation=anti_eval.network_observation,
                    relationships=relationship_rows,
                    decision=anti.decision,
                    correlation_confidence=anti.correlation_confidence,
                    account_risk=anti.account_risk,
                    evidence=evidence_dicts,
                    now=now,
                )
            except Exception as exc:
                record_background_task_failure("anti_alt_record")
                log.exception(
                    "anti_alt_record_failed",
                    verification_id=str(verification_id),
                    error_type=type(exc).__name__,
                )

    if prohibited:
        # Invalidate every live link for this member in this server so a refresh
        # or another link cannot continue this verification.
        invalidate = getattr(repo, "invalidate_tokens_for_user", None)
        if invalidate is not None:
            try:
                await invalidate(guild_id, discord_id, now)
            except Exception as exc:
                record_background_task_failure("token_invalidate")
                log.exception(
                    "token_invalidate_failed",
                    verification_id=str(verification_id),
                    error_type=type(exc).__name__,
                )

    # 7. Audit + structured log events. Logging failures never break the check.
    action = {
        STATUS_APPROVED: "verification.exempt" if reason_code == "exempt" else "verification.passed",
        STATUS_REVIEW: "verification.review_queued",
        STATUS_BLOCKED: "verification.blocked",
        STATUS_RETRY: "verification.failed",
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
            "clean_pct": clean_pct,
            "verdict": verdict,
            "signals": [h.key for h in result.hits],
            "rejection_code": rejection_code,
            "alt_decision": anti.decision,
            "alt_confidence": round(float(anti.correlation_confidence), 4),
            "card": card_dict,
        },
    )

    decision_text = {
        STATUS_APPROVED: "approved",
        STATUS_REVIEW: "held for review",
        STATUS_BLOCKED: "rejected",
        STATUS_RETRY: "retry pending",
    }.get(status, status)
    base_kwargs = dict(
        user_id=discord_id,
        username=username,
        decision=decision_text,
        risk=risk,
        summary=review_reason or USER_MESSAGES.get(reason_code, ""),
    )
    dedupe_base = f"verification:{verification_id}:attempt:{attempts}"
    if attempts > 1 and not intel_pending:
        await emit_event(
            repo,
            guild_id,
            "verification.retried",
            dedupe_key=f"{dedupe_base}:retried",
            detection="repeated_attempt",
            **base_kwargs,
        )
    if prohibited:
        flag_events = {
            "vpn": "security.vpn_detected",
            "proxy": "security.proxy_detected",
            "tor": "security.tor_detected",
        }
        for flag in confirmed_prohibited:
            await emit_event(
                repo,
                guild_id,
                flag_events[flag],
                dedupe_key=f"{dedupe_base}:{flag}",
                detection=flag,
                **base_kwargs,
            )
        await emit_event(
            repo,
            guild_id,
            "verification.rejected",
            dedupe_key=f"{dedupe_base}:rejected",
            detection="prohibited_connection",
            **base_kwargs,
        )
    elif age_blocked:
        await emit_event(
            repo,
            guild_id,
            "security.account_age_restriction",
            dedupe_key=f"{dedupe_base}:age",
            detection="account_age",
            **base_kwargs,
        )
        await emit_event(
            repo,
            guild_id,
            "verification.rejected",
            dedupe_key=f"{dedupe_base}:rejected",
            detection="account_age",
            **base_kwargs,
        )
    elif status == STATUS_APPROVED:
        await emit_event(
            repo,
            guild_id,
            "verification.completed",
            dedupe_key=f"{dedupe_base}:completed",
            detection="exempt" if reason_code == "exempt" else "checks_passed",
            **base_kwargs,
        )
    elif reason_code in ("intel_unavailable", "invalid_input"):
        await emit_event(
            repo,
            guild_id,
            "verification.failed",
            dedupe_key=f"{dedupe_base}:failed",
            detection=reason_code,
            **base_kwargs,
        )
    else:
        if "hosting" in flags:
            await emit_event(
                repo,
                guild_id,
                "security.suspicious_hosting",
                dedupe_key=f"{dedupe_base}:hosting",
                detection="hosting",
                **base_kwargs,
            )
        if status == STATUS_REVIEW:
            await emit_event(
                repo,
                guild_id,
                "security.suspicious_account",
                dedupe_key=f"{dedupe_base}:suspicious",
                detection="score_review",
                **base_kwargs,
            )
        else:
            await emit_event(
                repo,
                guild_id,
                "verification.rejected",
                dedupe_key=f"{dedupe_base}:rejected",
                detection=rejection_code or "blocked",
                **base_kwargs,
            )

    if fired_keys & {IP_VPN, IP_PROXY, IP_TOR, IP_HOSTING, IP_MULTI_ACCOUNT}:
        if "hosting" in flags and not prohibited:
            await emit_event(
                repo,
                guild_id,
                "security.suspicious_hosting",
                dedupe_key=f"{dedupe_base}:hosting2",
                detection="hosting",
                **base_kwargs,
            )
    if fired_keys & {IP_MATCH_BANNED, SUBNET_MATCH_BANNED, NAME_SIMILARITY_BANNED} and not suppress_network_matches:
        await emit_event(
            repo,
            guild_id,
            "security.duplicate_account",
            dedupe_key=f"{dedupe_base}:duplicate",
            detection="linked_banned_account",
            **base_kwargs,
        )
    if fired_keys & {
        FINGERPRINT_MATCH_BANNED,
        FINGERPRINT_MATCH_VERIFIED,
        FINGERPRINT_MATCH_PENDING,
    }:
        await emit_event(
            repo,
            guild_id,
            "security.device_match",
            dedupe_key=f"{dedupe_base}:device",
            detection="device_hash_match",
            **base_kwargs,
        )
    if fired_keys & {SUBNET_MATCH_BANNED, SUBNET_MATCH_VERIFIED} and not suppress_network_matches:
        await emit_event(
            repo,
            guild_id,
            "security.duplicate_account",
            dedupe_key=f"{dedupe_base}:subnet",
            detection="network_range_match",
            **base_kwargs,
        )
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
        if key in fired_keys and not (
            suppress_network_matches
            and key
            in {
                IP_MATCH_BANNED,
                IP_MATCH_VERIFIED,
                IP_MATCH_PENDING,
                SUBNET_MATCH_BANNED,
                SUBNET_MATCH_VERIFIED,
            }
        ):
            alt_matches.add(label)
    has_alt_evidence = bool(
        status == "banned"
        or alt_matches
        or anti.decision == DECISION_STRONG_ALT_EVIDENCE
        or (
            anti.decision in (DECISION_HIGH_RISK, DECISION_SUSPICIOUS, DECISION_MANUAL_REVIEW)
            and not anti_degraded
            and bool(getattr(anti, "has_relation", False))
        )
    )
    if status != STATUS_APPROVED and has_alt_evidence:
        await emit_event(
            repo,
            guild_id,
            "security.alt_detected",
            dedupe_key=f"{dedupe_base}:alt",
            detection="alt_match" if alt_matches else (rejection_code or status),
            details={
                "status": status,
                "matches": sorted(alt_matches),
                "decision": anti.decision,
            },
            **base_kwargs,
        )
    if attempts >= 3 and not intel_pending:
        await emit_event(
            repo,
            guild_id,
            "security.repeated_attempts",
            dedupe_key=f"{dedupe_base}:repeated",
            detection="repeated_attempts",
            details={"attempts": attempts},
            **base_kwargs,
        )
    if attempts >= 5 or (prohibited and attempts >= 2):
        await emit_event(
            repo,
            guild_id,
            "security.potential_abuse",
            dedupe_key=f"{dedupe_base}:abuse",
            detection="repeated_prohibited_attempts" if prohibited else "many_attempts",
            details={"attempts": attempts},
            **base_kwargs,
        )

    record_verification_outcome(
        status=status,
        reason_code=reason_code,
        duration=time.perf_counter() - check_started,
        intel_pending=intel_pending,
        degraded=anti_degraded,
        anti_decision=anti.decision,
        anti_confidence=anti.correlation_confidence,
        evidence=evidence_dicts,
        expired_evidence=int(getattr(anti, "stale_or_expired", 0) or 0),
    )

    return CheckOutcome(
        verification=updated,
        status=status,
        verdict=verdict,
        points=result.points,
        clean_pct=clean_pct,
        card=card_dict,
        retryable=retryable,
        reason_code=reason_code,
        message=USER_MESSAGES.get(reason_code, USER_MESSAGES["blocked"]),
        review_reason=(public_review_explanation(review_reason, anti.decision) if status == STATUS_REVIEW else ""),
    )
