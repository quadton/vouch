"""Account correlation and alt-detection decision engine.

Combines network, device, name, age and account-history evidence. Network-only
matches are weak evidence; a shared device combined with a banned account is
strong evidence. Mobile carrier, public Wi-Fi and other shared networks never
create an automatic alt rejection from a network match alone.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .scoring import (
    FINGERPRINT_MATCH_BANNED,
    FINGERPRINT_MATCH_PENDING,
    FINGERPRINT_MATCH_VERIFIED,
    IP_MATCH_BANNED,
    IP_MATCH_PENDING,
    IP_MATCH_VERIFIED,
    NAME_SIMILARITY_BANNED,
    SUBNET_MATCH_BANNED,
    SUBNET_MATCH_VERIFIED,
    VERDICT_BLOCK,
)

OUTCOME_CLEAN = "clean"
OUTCOME_SUSPICIOUS = "suspicious"
OUTCOME_LINKED_VERIFIED = "linked_verified"
OUTCOME_STRONGLY_LINKED_BANNED = "strongly_linked_banned"
OUTCOME_CONFIRMED_ABUSE = "confirmed_abuse"

SHARED_NETWORK_TYPES = frozenset(
    {"mobile_carrier", "public_wifi", "education_network", "corporate_network"}
)

WEAK_BLOCK_SIGNALS = frozenset(
    {
        IP_MATCH_BANNED,
        SUBNET_MATCH_BANNED,
        NAME_SIMILARITY_BANNED,
        IP_MATCH_VERIFIED,
        SUBNET_MATCH_VERIFIED,
        IP_MATCH_PENDING,
        FINGERPRINT_MATCH_VERIFIED,
        FINGERPRINT_MATCH_PENDING,
    }
)


@dataclass
class AltInput:
    banned_ip: bool = False
    banned_fingerprint: bool = False
    banned_subnet: bool = False
    verified_ip: bool = False
    verified_fingerprint: bool = False
    verified_subnet: bool = False
    pending_ip: bool = False
    pending_fingerprint: bool = False
    name_similar: bool = False
    network_types: set[str] = field(default_factory=set)
    recent_ip_accounts: int = 0
    account_age_days: float = 365.0
    default_avatar: bool = False
    repeated_attempts: int = 0
    score_verdict: str = "pass"
    fired: set[str] = field(default_factory=set)
    linked_count: int = 0


@dataclass
class AltAssessment:
    outcome: str = OUTCOME_CLEAN
    evidence: list[dict[str, Any]] = field(default_factory=list)
    downgrade_block_to_review: bool = False
    reason: str = ""
    network_suppressed: bool = False

    @property
    def suspicious(self) -> bool:
        return self.outcome != OUTCOME_CLEAN


def assess_alt(inp: AltInput) -> AltAssessment:
    shared_network = bool(inp.network_types & SHARED_NETWORK_TYPES)
    mobile_or_wifi = bool(inp.network_types & {"mobile_carrier", "public_wifi"})
    network_suppressed = mobile_or_wifi

    banned_ip = inp.banned_ip and not network_suppressed
    banned_subnet = inp.banned_subnet and not network_suppressed
    verified_ip = inp.verified_ip and not network_suppressed
    verified_subnet = inp.verified_subnet and not network_suppressed
    pending_ip = inp.pending_ip and not network_suppressed

    evidence: list[dict[str, Any]] = []
    strengths: dict[str, str] = {}

    if inp.banned_fingerprint:
        strengths["device_banned"] = "strong"
        evidence.append({"signal": "device_matches_banned", "strength": "strong"})
    if inp.verified_fingerprint:
        strengths["device_verified"] = "medium"
        evidence.append({"signal": "device_matches_verified", "strength": "medium"})
    if inp.pending_fingerprint:
        strengths["device_pending"] = "medium"
        evidence.append({"signal": "device_matches_pending", "strength": "medium"})
    if banned_ip:
        strengths["ip_banned"] = "weak" if shared_network else "medium"
        evidence.append({"signal": "network_matches_banned", "strength": strengths["ip_banned"]})
    if banned_subnet:
        strengths["subnet_banned"] = "weak"
        evidence.append({"signal": "network_range_matches_banned", "strength": "weak"})
    if verified_ip:
        strengths["ip_verified"] = "weak"
        evidence.append({"signal": "network_matches_verified", "strength": "weak"})
    if verified_subnet:
        strengths["subnet_verified"] = "weak"
        evidence.append({"signal": "network_range_matches_verified", "strength": "weak"})
    if pending_ip:
        strengths["ip_pending"] = "weak"
        evidence.append({"signal": "network_matches_pending", "strength": "weak"})
    if inp.name_similar:
        # A weak username similarity never rejects an account on its own.
        strengths["name"] = "weak"
        evidence.append({"signal": "name_similarity", "strength": "weak"})

    # Contextual age and account signals are risk factors, not proof.
    if inp.account_age_days < 7:
        evidence.append({"signal": "new_account", "strength": "weak"})
    if inp.default_avatar:
        evidence.append({"signal": "default_avatar", "strength": "weak"})
    if inp.recent_ip_accounts >= 3 and not shared_network:
        evidence.append({"signal": "network_cluster", "strength": "medium"})
    if inp.repeated_attempts >= 3:
        evidence.append({"signal": "repeated_attempts", "strength": "weak"})

    outcome = OUTCOME_CLEAN
    reason = ""
    if inp.banned_fingerprint and (banned_ip or banned_subnet or inp.name_similar or inp.recent_ip_accounts >= 3):
        outcome = OUTCOME_CONFIRMED_ABUSE
        reason = "device and network evidence link this account to a banned account"
    elif inp.banned_fingerprint:
        outcome = OUTCOME_STRONGLY_LINKED_BANNED
        reason = "shared device with a banned account"
    elif inp.verified_fingerprint:
        outcome = OUTCOME_LINKED_VERIFIED
        reason = "shared device with a verified member"
    elif verified_ip or verified_subnet or inp.pending_fingerprint or pending_ip:
        outcome = OUTCOME_LINKED_VERIFIED if (verified_ip or verified_subnet) else OUTCOME_SUSPICIOUS
        reason = "network or pending-account match"
    elif banned_ip or banned_subnet or inp.name_similar:
        outcome = OUTCOME_SUSPICIOUS
        reason = "weak network or name evidence"

    # A score-block based only on weak network/name evidence is downgraded to
    # moderator review. Strong device evidence (or multiple independent weak
    # signals) keeps the block decision.
    downgrade = False
    if inp.score_verdict == VERDICT_BLOCK and not inp.banned_fingerprint:
        fired = set(inp.fired)
        if fired:
            only_weak_evidence = fired <= WEAK_BLOCK_SIGNALS
            fired_banned_ip = IP_MATCH_BANNED in fired and banned_ip
            fired_banned_subnet = SUBNET_MATCH_BANNED in fired and banned_subnet
            fired_name = NAME_SIMILARITY_BANNED in fired and inp.name_similar
            strong_combo = (
                (fired_banned_ip and fired_banned_subnet and fired_name)
                or (fired_banned_ip and fired_name)
                or (fired_banned_ip and inp.recent_ip_accounts >= 3 and not shared_network)
            )
        else:
            # Direct callers may omit fired signals. Keep the conservative
            # behaviour used by those inputs.
            only_weak_evidence = True
            strong_combo = (
                (banned_ip and banned_subnet and inp.name_similar)
                or (banned_ip and inp.name_similar)
                or (banned_ip and inp.recent_ip_accounts >= 3 and not shared_network)
            )
        if only_weak_evidence and not strong_combo:
            downgrade = True
            outcome = OUTCOME_SUSPICIOUS
            reason = reason or "weak network or name evidence needs moderator review"

    return AltAssessment(
        outcome=outcome,
        evidence=evidence,
        downgrade_block_to_review=downgrade,
        reason=reason,
        network_suppressed=network_suppressed,
    )
