"""Fresh anti-alt scan for an existing verification record.

The scan rebuilds the correlation evidence from scratch with the hashes and
device observation stored by the member's last verification. It reads the
current guild data (banned accounts, observations, relationships) and runs the
same anti-alt engine as a normal check. It cannot see a live IP address, VPN,
proxy, Tor connection or browser fingerprint, and it never changes roles or
the stored verification decision.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any

from .anti_alt.config import AntiAltConfig
from .anti_alt.correlation import (
    DECISION_HIGH_RISK,
    DECISION_MANUAL_REVIEW,
    DECISION_STRONG_ALT_EVIDENCE,
    DECISION_SUSPICIOUS,
)
from .anti_alt.fingerprint import ParsedFingerprint
from .anti_alt.models import FingerprintObservation, NetworkObservation, RelationshipRecord
from .anti_alt.pipeline import evaluate_anti_alt
from .anti_alt.retrieval import RetrievalOutcome, combine, degraded_sources, retrieve
from .models import (
    HASH_KIND_FINGERPRINT,
    HASH_KIND_IP,
    HASH_KIND_SUBNET,
    STATUS_APPROVED,
    STATUS_BANNED,
    STATUS_BLOCKED,
    STATUS_REVIEW,
    ProfileCard,
    effective_clean_pct,
    utc_iso,
)
from .scoring import name_similarity as score_name_similarity
from .verify_service import discord_account_created_at

UTC = dt.timezone.utc


@dataclass
class CatchResult:
    card: dict[str, Any]
    status: str
    verdict: str
    clean_pct: int
    points: int
    alt_decision: str
    alt_confidence: float
    account_risk: int
    evidence: list[dict[str, Any]]
    scan_state: str  # clear | advisory | review | strong | incomplete
    scan_label: str
    degraded: bool = False
    degradation: list[str] = field(default_factory=list)
    used_device: bool = False
    used_network: bool = False
    stored_status: str = ""
    stored_decision: str = ""


def _age_days(member_id: int, now: dt.datetime) -> float:
    created_at = discord_account_created_at(member_id)
    return max(0.0, (now - created_at).total_seconds() / 86400.0)


async def run_catch_scan(
    repo: Any,
    settings: Any,
    guild: dict[str, Any],
    verification: dict[str, Any],
    member: Any,
    *,
    now: dt.datetime | None = None,
) -> CatchResult:
    """Run a full anti-alt correlation scan from stored evidence."""
    now = now or dt.datetime.now(UTC)
    guild_id = int(guild["id"])
    verification_id = verification["id"]
    discord_id = int(member.id)
    row = verification
    card_base = ProfileCard.from_dict(row.get("card") or {}).to_dict()
    username = str(card_base.get("username") or row.get("username") or getattr(member, "name", ""))
    display_name = str(
        card_base.get("display_name")
        or row.get("display_name")
        or getattr(member, "global_name", "")
        or getattr(member, "display_name", "")
        or ""
    )
    stored_status = str(row.get("status") or "")
    stored_decision = str(row.get("alt_decision") or "")
    timeout = max(0.1, float(getattr(settings, "anti_alt_query_timeout_seconds", 5.0) or 5.0))
    config = AntiAltConfig.from_settings(settings)
    outcomes: list[RetrievalOutcome] = []

    # Stored subject evidence for this verification.
    fingerprint_row: dict[str, Any] | None = None
    get_fp = getattr(repo, "get_subject_fingerprint_observation", None)
    if callable(get_fp):
        outcome, data = await retrieve(
            "subject_fingerprint", get_fp, guild_id, discord_id, verification_id, timeout=timeout
        )
        outcomes.append(outcome)
        fingerprint_row = data if isinstance(data, dict) else None
    current_observation: FingerprintObservation | None = None
    if fingerprint_row is not None:
        obs = FingerprintObservation.from_row(fingerprint_row)
        expires = obs.expires_at
        if expires is not None and expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        if expires is None or expires > now:
            current_observation = obs

    network_row: dict[str, Any] | None = None
    get_net = getattr(repo, "get_subject_network_observation", None)
    if callable(get_net):
        outcome, data = await retrieve(
            "subject_network", get_net, guild_id, discord_id, verification_id, timeout=timeout
        )
        outcomes.append(outcome)
        network_row = data if isinstance(data, dict) else None

    current_ip_hash = str(row.get("ip_hash") or (network_row or {}).get("ip_hash") or "")
    current_subnet_hash = str(row.get("subnet_hash") or (network_row or {}).get("subnet_hash") or "")
    network_type = str((network_row or {}).get("network_type") or "")
    network_types = {network_type} if network_type else set()

    # Fresh guild-wide lookups.
    candidate_observations: list[FingerprintObservation] = []
    if current_observation is not None:
        finder = getattr(repo, "find_candidate_fingerprint_observations", None)
        if callable(finder):
            outcome, rows = await retrieve(
                "fingerprint_candidates",
                finder,
                guild_id,
                discord_id,
                current_observation.signal_map(),
                [current_observation.device_hash] if current_observation.device_hash else [],
                [current_observation.browser_hash] if current_observation.browser_hash else [],
                now,
                config.max_candidate_observations,
                timeout=timeout,
            )
            outcomes.append(outcome)
            candidate_observations = [
                FingerprintObservation.from_row(item) for item in (rows or []) if isinstance(item, dict)
            ]

    network_history: list[NetworkObservation] = []
    if current_ip_hash or current_subnet_hash:
        net_hist = getattr(repo, "find_network_overlap_observations", None)
        if callable(net_hist):
            outcome, rows = await retrieve(
                "network_history",
                net_hist,
                guild_id,
                discord_id,
                current_ip_hash,
                current_subnet_hash,
                now,
                200,
                timeout=timeout,
            )
            outcomes.append(outcome)
            network_history = [NetworkObservation.from_row(item) for item in (rows or []) if isinstance(item, dict)]

    relationships: list[RelationshipRecord] = []
    rel_fn = getattr(repo, "list_account_relationships", None)
    if callable(rel_fn):
        outcome, rows = await retrieve("relationships", rel_fn, guild_id, discord_id, now, timeout=timeout)
        outcomes.append(outcome)
        relationships = [RelationshipRecord.from_row(item) for item in (rows or []) if isinstance(item, dict)]

    ip_matches: list[dict[str, Any]] = []
    subnet_matches: list[dict[str, Any]] = []
    fp_matches: list[dict[str, Any]] = []
    hash_outcomes: list[RetrievalOutcome] = []
    find_hash = getattr(repo, "find_hash_matches", None)
    if callable(find_hash):
        for kind, value, bucket in (
            (HASH_KIND_IP, current_ip_hash, ip_matches),
            (HASH_KIND_SUBNET, current_subnet_hash, subnet_matches),
            (HASH_KIND_FINGERPRINT, str(row.get("fingerprint_hash") or ""), fp_matches),
        ):
            if not value:
                continue
            outcome, rows = await retrieve("hash_matches", find_hash, guild_id, kind, value, timeout=timeout)
            hash_outcomes.append(outcome)
            bucket.extend(item for item in (rows or []) if isinstance(item, dict))
    if hash_outcomes:
        outcomes.append(combine("hash_matches", hash_outcomes))

    banned_rows: list[dict[str, Any]] = []
    list_banned = getattr(repo, "list_banned", None)
    if callable(list_banned):
        outcome, rows = await retrieve("banned_accounts", list_banned, guild_id, limit=200, timeout=timeout)
        outcomes.append(outcome)
        banned_rows = [item for item in (rows or []) if isinstance(item, dict)]
    name_sim_map: dict[int, float] = {}
    for banned in banned_rows:
        try:
            related_id = int(banned.get("discord_id") or 0)
        except (TypeError, ValueError):
            continue
        if not related_id or related_id == discord_id:
            continue
        best = 0.0
        for candidate_name in (username, display_name):
            if not candidate_name:
                continue
            for banned_name in (banned.get("username") or "", banned.get("display_name") or ""):
                if not banned_name:
                    continue
                value = score_name_similarity(candidate_name, banned_name)
                if value > best:
                    best = value
        if best >= 0.85:
            name_sim_map[related_id] = round(best, 4)

    prior_verifications = 0
    prior_blocks = 0
    prior_bans = 0
    list_hist = getattr(repo, "list_verifications_by_discord", None)
    if callable(list_hist):
        outcome, rows = await retrieve("account_history", list_hist, discord_id, limit=20, timeout=timeout)
        outcomes.append(outcome)
        for item in rows or []:
            if not isinstance(item, dict) or int(item.get("guild_id") or 0) != guild_id:
                continue
            if str(item.get("id")) == str(verification_id):
                continue
            prior_verifications += 1
            if item.get("status") == STATUS_BLOCKED:
                prior_blocks += 1
            elif item.get("status") == STATUS_BANNED:
                prior_bans += 1

    related_ids: set[int] = set()
    for obs in candidate_observations:
        if obs.discord_id:
            related_ids.add(int(obs.discord_id))
    for obs in network_history:
        if obs.discord_id:
            related_ids.add(int(obs.discord_id))
    for rows in (ip_matches, subnet_matches, fp_matches):
        for item in rows:
            try:
                related_id = int(item.get("discord_id") or 0)
            except (TypeError, ValueError):
                continue
            if related_id:
                related_ids.add(related_id)
    related_ids.update(int(key) for key in name_sim_map if int(key) > 0)
    related_ids.discard(discord_id)
    statuses: dict[int, str] = {}
    get_statuses = getattr(repo, "get_account_statuses", None)
    if callable(get_statuses) and related_ids:
        outcome, data = await retrieve(
            "account_statuses", get_statuses, guild_id, sorted(related_ids), timeout=timeout
        )
        outcomes.append(outcome)
        statuses = {int(k): str(v) for k, v in (data or {}).items()}

    legacy_fp = [item for item in fp_matches if str(item.get("fingerprint_version") or "") != "3"]
    versioned_fp = [item for item in fp_matches if str(item.get("fingerprint_version") or "") == "3"]
    degraded = degraded_sources(outcomes)

    if current_observation is not None:
        parsed = ParsedFingerprint(
            present=True,
            valid=True,
            version=current_observation.algorithm_version,
            signals=current_observation.signal_map(),
            privacy_flags=set(current_observation.privacy_flags),
            automation_flags=set(current_observation.automation_flags),
        )
    else:
        parsed = ParsedFingerprint(present=False, valid=False, version="")

    default_avatar = str(card_base.get("avatar_status") or "") == "default" or not getattr(member, "avatar", None)
    anti_eval = evaluate_anti_alt(
        config=config,
        now=now,
        guild_id=guild_id,
        discord_id=discord_id,
        verification_id=verification_id,
        parsed=parsed,
        current_observation=current_observation,
        candidate_observations=candidate_observations,
        statuses=statuses,
        legacy_device_matches=legacy_fp,
        versioned_device_matches=versioned_fp,
        ip_matches=ip_matches,
        subnet_matches=subnet_matches,
        network_history=network_history,
        relationships=relationships,
        name_similarity=name_sim_map,
        current_ip_hash=current_ip_hash,
        current_subnet_hash=current_subnet_hash,
        network_types=network_types,
        dominant_network_type=network_type,
        account_age_days=_age_days(discord_id, now),
        default_avatar=default_avatar,
        repeated_attempts=int(row.get("attempts") or 0),
        prior_verifications=prior_verifications,
        prior_blocks=prior_blocks,
        prior_bans=prior_bans,
        retrieval_failures=degraded,
    )
    anti = anti_eval.result
    decision = str(anti.decision)
    confidence = round(float(anti.correlation_confidence), 4)
    evidence_dicts = [record.to_dict() for record in anti.evidence]
    anti_degraded = bool(getattr(anti, "degraded", False))

    policy = str(guild.get("alt_policy") or "standard").strip().lower()
    if policy not in {"standard", "high_risk_review", "strict"}:
        policy = "standard"

    status = stored_status or STATUS_APPROVED
    verdict = str(card_base.get("verdict") or "pass")
    review_reason = str(card_base.get("review_reason") or "")
    rejection_code = str(card_base.get("rejection_code") or "")
    enforced = bool(card_base.get("enforced"))
    security_status = str(card_base.get("security_status") or "")

    if anti_degraded or not (current_observation is not None or current_ip_hash or current_subnet_hash):
        scan_state = "incomplete"
        scan_label = "Scan could not finish" if anti_degraded else "No stored evidence to scan"
    elif decision == DECISION_STRONG_ALT_EVIDENCE:
        scan_state = "strong"
        scan_label = "Strong alt evidence found"
    elif decision == DECISION_MANUAL_REVIEW or (
        decision == DECISION_HIGH_RISK and policy in {"high_risk_review", "strict"}
    ) or (decision == DECISION_SUSPICIOUS and policy == "strict"):
        scan_state = "review"
        scan_label = "Needs manual review"
    elif decision in (DECISION_HIGH_RISK, DECISION_SUSPICIOUS):
        scan_state = "advisory"
        scan_label = "Advisory evidence only"
    else:
        scan_state = "clear"
        scan_label = "No alt evidence found"

    if scan_state == "strong":
        status = STATUS_BLOCKED
        verdict = "block"
        rejection_code = "blocked"
        enforced = False
        security_status = "blocked"
        review_reason = "Strong correlated account evidence"
    elif scan_state == "review":
        status = STATUS_REVIEW
        verdict = "review"
        rejection_code = ""
        enforced = False
        security_status = "review"
        review_reason = "High-risk account correlation needs manual review"
    elif scan_state == "incomplete" and anti_degraded:
        review_reason = review_reason or "Account correlation check could not complete"

    card = dict(card_base)
    card.update(
        {
            "discord_id": discord_id,
            "username": username,
            "display_name": display_name,
            "guild_name": str(guild.get("name") or card_base.get("guild_name") or ""),
            "verdict": verdict,
            "review_reason": review_reason,
            "rejection_code": rejection_code,
            "enforced": enforced,
            "security_status": security_status,
            "alt_decision": decision,
            "alt_confidence": confidence,
            "alt_evidence": evidence_dicts,
            "checked_at": utc_iso(now.timestamp()),
        }
    )
    points = int(card.get("points") or row.get("points") or 0)
    card["points"] = points
    clean_pct = effective_clean_pct(
        card.get("clean_pct", 100),
        status=status,
        points=points,
        alt_decision=decision,
        alt_confidence=confidence,
    )
    card["clean_pct"] = clean_pct

    return CatchResult(
        card=card,
        status=status,
        verdict=verdict,
        clean_pct=clean_pct,
        points=points,
        alt_decision=decision,
        alt_confidence=confidence,
        account_risk=int(anti.account_risk),
        evidence=evidence_dicts,
        scan_state=scan_state,
        scan_label=scan_label,
        degraded=anti_degraded,
        degradation=list(getattr(anti, "retrieval_failures", []) or degraded),
        used_device=current_observation is not None,
        used_network=bool(current_ip_hash or current_subnet_hash),
        stored_status=stored_status,
        stored_decision=stored_decision,
    )
