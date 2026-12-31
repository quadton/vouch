"""Account correlation and evidence-based risk classification.

Device, network, account-history and temporal evidence are evaluated
independently. Correlated signals (screen size and viewport, WebGL renderer
and digest, exact IP and subnet) share category/group caps and are not
double-counted. A single shared IP or a single fingerprint similarity never
creates a confirmed alt decision.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any

from .config import AntiAltConfig
from .models import Evidence, RelationshipRecord
from .similarity import freshness_decay

UTC = dt.timezone.utc

DECISION_LOW_RISK = "LOW_RISK"
DECISION_SUSPICIOUS = "SUSPICIOUS"
DECISION_HIGH_RISK = "HIGH_RISK"
DECISION_STRONG_ALT_EVIDENCE = "STRONG_ALT_EVIDENCE"
DECISION_MANUAL_REVIEW = "MANUAL_REVIEW"

DECISION_SEVERITIES = (
    DECISION_LOW_RISK,
    DECISION_SUSPICIOUS,
    DECISION_HIGH_RISK,
    DECISION_STRONG_ALT_EVIDENCE,
    DECISION_MANUAL_REVIEW,
)

SHARED_NETWORK_TYPES = frozenset({"mobile_carrier", "public_wifi", "education_network", "corporate_network"})
MOBILE_WIFI_TYPES = frozenset({"mobile_carrier", "public_wifi"})

STRENGTH_WEAK = "weak"
STRENGTH_MODERATE = "moderate"
STRENGTH_STRONG = "strong"
STRENGTH_NONE = "none"


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, float(value)))


def _strength_from_confidence(confidence: float, config: AntiAltConfig) -> str:
    if confidence >= config.similarity.strong_threshold:
        return STRENGTH_STRONG
    if confidence >= config.similarity.moderate_threshold:
        return STRENGTH_MODERATE
    if confidence > 0:
        return STRENGTH_WEAK
    return STRENGTH_NONE


def _normalize_status(status: str) -> str:
    value = str(status or "unknown").lower()
    mapping = {
        "approved": "verified",
        "verified": "verified",
        "banned": "banned",
        "review": "review",
        "pending": "review",
        "blocked": "blocked",
        "expired": "unknown",
    }
    return mapping.get(value, value or "unknown")


@dataclass
class DeviceLink:
    """A probabilistic device/browser correlation to another account."""

    related_account_id: int
    status: str = "unknown"
    similarity: float = 0.0
    confidence: float = 0.0
    reliability: float = 0.60
    source: str = "weighted_similarity"  # weighted_similarity | legacy_exact | versioned_exact | version_mismatch
    matched_signals: list[str] = field(default_factory=list)
    common_matches: list[str] = field(default_factory=list)
    non_common_matches: list[str] = field(default_factory=list)
    contradictions: list[str] = field(default_factory=list)
    privacy_protected: bool = False
    historical: bool = False
    conflicts: bool = False
    observed_at: dt.datetime | None = None
    expires_at: dt.datetime | None = None
    fingerprint_version: str = ""
    observations: int = 1
    distinct_days: int = 1
    reason: str = ""
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class NetworkLink:
    """An internal network correlation to another account."""

    related_account_id: int
    status: str = "unknown"
    kind: str = "exact_ip"  # exact_ip | subnet | repeated_overlap
    confidence: float = 0.0
    reliability: float = 0.35
    observed_at: dt.datetime | None = None
    expires_at: dt.datetime | None = None
    historical: bool = False
    session_count: int = 1
    distinct_days: int = 1
    network_type: str = ""
    reason: str = ""
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class CorrelationInput:
    now: dt.datetime | None = None
    guild_id: int = 0
    discord_id: int = 0
    current_fingerprint_version: str = "3"
    device_links: list[DeviceLink] = field(default_factory=list)
    network_links: list[NetworkLink] = field(default_factory=list)
    relationships: list[RelationshipRecord] = field(default_factory=list)
    name_similarity: dict[int, float] = field(default_factory=dict)
    network_types: set[str] = field(default_factory=set)
    account_age_days: float = 365.0
    default_avatar: bool = False
    repeated_attempts: int = 0
    invite_burst: int = 0
    recent_ip_accounts: int = 0
    prior_verifications: int = 0
    prior_blocks: int = 0
    prior_bans: int = 0
    manipulation_flags: set[str] = field(default_factory=set)
    privacy_flags: set[str] = field(default_factory=set)
    expired_evidence_count: int = 0


@dataclass
class AntiAltResult:
    decision: str = DECISION_LOW_RISK
    evidence: list[Evidence] = field(default_factory=list)
    correlation_confidence: float = 0.0
    account_risk: int = 0
    evidence_strength: str = STRENGTH_NONE
    reasons: list[str] = field(default_factory=list)
    category_confidence: dict[str, float] = field(default_factory=dict)
    related_accounts: dict[int, str] = field(default_factory=dict)
    related_banned: bool = False
    related_verified: bool = False
    network_suppressed: bool = False
    conflicts: bool = False
    manipulated: bool = False
    version_mismatch: bool = False
    temporal_recurrences: int = 0
    stale_or_expired: int = 0
    has_relation: bool = False
    strong_independent_categories: list[str] = field(default_factory=list)
    requires_block: bool = False
    requires_review: bool = False
    degraded: bool = False
    retrieval_failures: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "correlation_confidence": round(self.correlation_confidence, 4),
            "account_risk": int(self.account_risk),
            "evidence_strength": self.evidence_strength,
            "reasons": list(self.reasons),
            "category_confidence": {k: round(v, 4) for k, v in self.category_confidence.items()},
            "related_accounts": {str(k): v for k, v in self.related_accounts.items()},
            "related_banned": self.related_banned,
            "related_verified": self.related_verified,
            "network_suppressed": self.network_suppressed,
            "conflicts": self.conflicts,
            "manipulated": self.manipulated,
            "version_mismatch": self.version_mismatch,
            "temporal_recurrences": self.temporal_recurrences,
            "stale_or_expired": self.stale_or_expired,
            "has_relation": self.has_relation,
            "strong_independent_categories": list(self.strong_independent_categories),
            "requires_block": self.requires_block,
            "requires_review": self.requires_review,
            "degraded": self.degraded,
            "retrieval_failures": list(self.retrieval_failures),
            "evidence": [record.to_dict() for record in self.evidence],
        }


def _expired(expires_at: dt.datetime | None, now: dt.datetime) -> bool:
    if expires_at is None:
        return False
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    return expires_at <= now


def evaluate_correlation(inp: CorrelationInput, config: AntiAltConfig | None = None) -> AntiAltResult:
    cfg = config or AntiAltConfig()
    now = inp.now or dt.datetime.now(UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    result = AntiAltResult()
    evidence: list[Evidence] = []
    related_statuses: dict[int, str] = {}
    network_types = set(inp.network_types or set())
    network_suppressed = bool(network_types & MOBILE_WIFI_TYPES)
    result.network_suppressed = network_suppressed
    shared_network = bool(network_types & SHARED_NETWORK_TYPES)
    stale = int(inp.expired_evidence_count)
    temporal_recurrences = 0

    device_conf = 0.0
    network_conf = 0.0
    temporal_conf = 0.0
    account_conf = 0.0
    name_conf = 0.0
    device_conflicts = False
    version_mismatch_only = False
    current_device_meaningful = False
    active_device_links = 0
    active_network_links = 0
    name_related_emitted = False

    # ------------------------------------------------------------------ device
    for link in inp.device_links:
        if _expired(link.expires_at, now):
            stale += 1
            continue
        if link.confidence <= 0 and link.source != "version_mismatch":
            continue
        source = link.source or "weighted_similarity"
        is_version_mismatch = source == "version_mismatch"
        if not is_version_mismatch:
            active_device_links += 1
        related = int(link.related_account_id or 0)
        status = _normalize_status(link.status)
        if related:
            related_statuses[related] = status
        base_conf = _clamp(link.confidence if link.confidence > 0 else link.similarity)
        historical = bool(link.historical)
        conflicts = bool(link.conflicts or link.contradictions)
        confidence = base_conf
        reliability = _clamp(link.reliability or 0.60)
        evidence_type = "device_signal_similarity"
        reason = ""

        if source == "legacy_exact":
            # Legacy full-vector hashes are old, broad identifiers. They stay
            # visible for compatibility but are capped so they cannot establish
            # a strong current-algorithm correlation on their own.
            confidence = min(confidence, cfg.legacy_device_cap)
            reliability = min(reliability, 0.45)
            historical = True
            evidence_type = "legacy_device_hash"
            reason = "legacy fingerprint hash matches another account; old scheme is weaker evidence"
        elif source == "version_mismatch":
            confidence = min(base_conf or cfg.version_mismatch_confidence, cfg.version_mismatch_confidence)
            reliability = min(reliability, 0.25)
            historical = True
            evidence_type = "fingerprint_version_mismatch"
            reason = "fingerprint came from a different algorithm version and is not mixed with current signals"
            result.version_mismatch = True
        elif source == "versioned_exact":
            confidence = min(confidence, 0.80)
            evidence_type = "versioned_device_hash"
            reason = "versioned device hash matches; this is probabilistic, not a hardware identifier"
        else:
            evidence_type = "device_signal_similarity"
            reason = "weighted device-signal similarity is probabilistic, not proof of a physical device"

        if conflicts:
            confidence *= cfg.conflict_device_multiplier
            device_conflicts = True
        if inp.manipulation_flags or link.details.get("manipulated"):
            confidence = min(confidence, cfg.manipulation_confidence_cap)
        confidence = _clamp(confidence)
        strength = _strength_from_confidence(confidence, cfg)
        if conflicts and strength == STRENGTH_STRONG:
            strength = STRENGTH_MODERATE

        if confidence > 0:
            evidence.append(
                Evidence(
                    evidence_type=evidence_type,
                    source="fingerprint",
                    category="device",
                    strength=strength,
                    confidence=confidence,
                    reliability=reliability,
                    observed_at=link.observed_at,
                    related_account_id=related or None,
                    fingerprint_version=link.fingerprint_version or inp.current_fingerprint_version,
                    historical=historical,
                    conflicts=conflicts,
                    expires_at=link.expires_at,
                    reason=link.reason or reason,
                    details={
                        "similarity": round(link.similarity, 4),
                        "raw_confidence": round(base_conf, 4),
                        "matched_signals": list(link.matched_signals)[:32],
                        "common_matches": list(link.common_matches)[:32],
                        "non_common_matches": list(link.non_common_matches)[:32],
                        "contradictions": list(link.contradictions)[:16],
                        "observations": int(link.observations),
                        "distinct_days": int(link.distinct_days),
                        "privacy_protected": bool(link.privacy_protected or inp.privacy_flags),
                        "related_status": status,
                        "source": source,
                    },
                )
            )
            if conflicts:
                evidence.append(
                    Evidence(
                        evidence_type="conflicting_device_signals",
                        source="fingerprint",
                        category="device",
                        strength=STRENGTH_WEAK,
                        confidence=_clamp(0.25),
                        reliability=0.50,
                        observed_at=link.observed_at,
                        related_account_id=related or None,
                        fingerprint_version=link.fingerprint_version or inp.current_fingerprint_version,
                        historical=historical,
                        conflicts=True,
                        expires_at=link.expires_at,
                        reason="contradictory device characteristics reduce correlation confidence",
                        details={"contradictions": list(link.contradictions)[:16]},
                    )
                )
            if source != "version_mismatch":
                current_device_meaningful = current_device_meaningful or confidence >= cfg.meaningful_category
            if is_version_mismatch:
                version_mismatch_only = version_mismatch_only or (
                    confidence < cfg.meaningful_category and not current_device_meaningful
                )
            else:
                if confidence > device_conf:
                    device_conf = confidence
                if status in ("banned", "verified"):
                    result.related_accounts[related] = status
                temporal_recurrences += max(0, int(link.distinct_days or 1) - 1)

    # ----------------------------------------------------------------- network
    if network_suppressed:
        evidence.append(
            Evidence(
                evidence_type="network_match_suppressed",
                source="network",
                category="network",
                strength=STRENGTH_NONE,
                confidence=0.0,
                reliability=0.20,
                observed_at=now,
                reason="mobile carrier or public Wi-Fi network suppresses shared-network correlation",
                details={"network_types": sorted(network_types)},
            )
        )
    else:
        for link in inp.network_links:
            if _expired(link.expires_at, now):
                stale += 1
                continue
            active_network_links += 1
            related = int(link.related_account_id or 0)
            status = _normalize_status(link.status)
            if related:
                related_statuses[related] = status
            kind = link.kind or "exact_ip"
            base = cfg.network_subnet_confidence if kind == "subnet" else cfg.network_exact_confidence
            if kind == "repeated_overlap":
                base = cfg.network_exact_confidence
            factor = cfg.shared_network_factor if shared_network else 1.0
            confidence = _clamp(base * factor)
            sessions = max(1, int(link.session_count or 1))
            days = max(1, int(link.distinct_days or 1))
            # Repeated overlap is temporal evidence, not extra network points.
            if sessions >= 2 or days >= 2:
                recurrences = max(sessions if sessions > 1 else 0, days)
                temporal_value = cfg.temporal_base + cfg.temporal_per_repeat * max(0, recurrences - 1)
                temporal_value = min(cfg.temporal_max, temporal_value)
                decay = freshness_decay(
                    link.observed_at,
                    now,
                    half_life_days=cfg.history_half_life_days,
                    max_age_days=cfg.history_max_age_days,
                )
                if link.observed_at is not None and decay <= 0:
                    stale += 1
                else:
                    effective = _clamp(temporal_value * (decay if link.observed_at is not None else 1.0))
                    if effective > 0:
                        temporal_conf = max(temporal_conf, effective)
                        temporal_recurrences = max(temporal_recurrences, recurrences)
                        evidence.append(
                            Evidence(
                                evidence_type="repeated_network_overlap",
                                source="network_history",
                                category="temporal",
                                strength=_strength_from_confidence(effective, cfg),
                                confidence=effective,
                                reliability=0.40,
                                observed_at=link.observed_at or now,
                                related_account_id=related or None,
                                historical=bool(link.historical and decay < 0.75),
                                expires_at=link.expires_at,
                                reason="repeated network overlap across sessions is supporting evidence, not proof of identity",
                                details={
                                    "kind": kind,
                                    "sessions": sessions,
                                    "distinct_days": days,
                                    "shared_network_type": shared_network,
                                    "related_status": status,
                                },
                            )
                        )
            if confidence <= 0:
                continue
            evidence_type = "network_exact_shared" if kind != "subnet" else "network_subnet_shared"
            reason = (
                "shared network address is weak evidence and does not prove the same person"
                if kind != "subnet"
                else "shared network range is weaker evidence and does not prove the same person"
            )
            if shared_network:
                reason += "; shared network type reduces confidence"
            strength = STRENGTH_MODERATE if confidence >= cfg.similarity.moderate_threshold else STRENGTH_WEAK
            evidence.append(
                Evidence(
                    evidence_type=evidence_type,
                    source="network",
                    category="network",
                    strength=strength,
                    confidence=confidence,
                    reliability=0.35 if kind != "subnet" else 0.25,
                    observed_at=link.observed_at,
                    related_account_id=related or None,
                    historical=bool(link.historical),
                    expires_at=link.expires_at,
                    reason=reason,
                    details={
                        "kind": kind,
                        "sessions": sessions,
                        "distinct_days": days,
                        "network_type": link.network_type or "",
                        "shared_network_type": shared_network,
                        "related_status": status,
                    },
                )
            )
            if confidence > network_conf:
                network_conf = confidence
            if status in ("banned", "verified"):
                result.related_accounts[related] = status

    # ----------------------------------------------------------- relationships
    for record in inp.relationships:
        if not record.is_current:
            continue
        if _expired(record.expires_at, now):
            stale += 1
            continue
        last_seen = record.last_seen_at or record.first_seen_at
        decay = freshness_decay(
            last_seen,
            now,
            half_life_days=cfg.history_half_life_days,
            max_age_days=cfg.history_max_age_days,
        )
        if last_seen is not None and decay <= 0:
            stale += 1
            continue
        related = int(record.related_discord_id or 0)
        status = related_statuses.get(related, "unknown")
        if related and related not in result.related_accounts and status in ("banned", "verified"):
            result.related_accounts[related] = status
        if int(record.occurrences or 1) < 2:
            # Single old relationship records are kept for context only and
            # never become strong evidence without current corroboration.
            continue
        effective = _clamp(float(record.confidence or 0.0) * (decay if last_seen is not None else 1.0))
        if effective <= 0:
            continue
        temporal_recurrences = max(temporal_recurrences, int(record.occurrences))
        if effective > temporal_conf:
            temporal_conf = effective
        evidence.append(
            Evidence(
                evidence_type="historical_relationship_recurrence",
                source="history",
                category="temporal",
                strength=_strength_from_confidence(effective, cfg),
                confidence=effective,
                reliability=_clamp(record.reliability or 0.35),
                observed_at=last_seen,
                related_account_id=related or None,
                fingerprint_version=record.fingerprint_version,
                historical=True,
                expires_at=record.expires_at,
                reason="repeated historical relationship; aged evidence is decayed and needs current corroboration",
                details={
                    "relationship_type": record.relationship_type,
                    "category": record.category,
                    "occurrences": int(record.occurrences),
                    "decay": round(decay, 4),
                },
            )
        )

    # --------------------------------------------------------- account context
    account_context = 0.0
    for related, score in (inp.name_similarity or {}).items():
        try:
            value = float(score)
        except (TypeError, ValueError):
            continue
        if value < 0.80:
            continue
        rel = int(related or 0)
        status = related_statuses.get(rel, "unknown")
        name_value = _clamp(min(cfg.name_similarity_max, value * cfg.name_similarity_max))
        name_conf = max(name_conf, name_value)
        name_related_emitted = True
        if rel and status in ("banned", "verified"):
            result.related_accounts[rel] = status
        evidence.append(
            Evidence(
                evidence_type="account_name_similarity",
                source="account",
                category="account",
                strength=_strength_from_confidence(name_value, cfg),
                confidence=name_value,
                reliability=0.40,
                observed_at=now,
                related_account_id=rel or None,
                reason="username similarity is supporting evidence only, never proof of identity",
                details={"similarity": round(value, 4), "related_status": status},
            )
        )

    age = max(0.0, float(inp.account_age_days))
    context_records = [
        (
            "account_age_pattern",
            0.15 if age < 7 else (0.08 if age < 30 else 0.0),
            f"Discord account is {age:.1f} days old",
            {"account_age_days": round(age, 2)},
        ),
        ("default_avatar", 0.05 if inp.default_avatar else 0.0, "account has the default avatar", {}),
        (
            "repeated_attempts",
            min(0.15, 0.05 * max(0, inp.repeated_attempts - 2)) if inp.repeated_attempts >= 3 else 0.0,
            "repeated verification attempts are a weak behavior pattern",
            {"attempts": int(inp.repeated_attempts)},
        ),
        (
            "invite_burst",
            0.08 if inp.invite_burst >= 5 else 0.0,
            "multiple joins from the same invite",
            {"joins": int(inp.invite_burst)},
        ),
        (
            "recent_network_cluster",
            0.08 if (inp.recent_ip_accounts >= 3 and not network_suppressed and not shared_network) else 0.0,
            "several accounts recently used this network",
            {"accounts": int(inp.recent_ip_accounts)},
        ),
        (
            "prior_outcome_pattern",
            0.12 if inp.prior_blocks > 0 or inp.prior_bans > 0 else 0.0,
            "account has prior restricted verification outcomes",
            {"prior_blocks": int(inp.prior_blocks), "prior_bans": int(inp.prior_bans)},
        ),
    ]
    for evidence_type, value, reason, details in context_records:
        if value <= 0:
            continue
        account_context += value
        evidence.append(
            Evidence(
                evidence_type=evidence_type,
                source="account",
                category="account",
                strength=STRENGTH_WEAK,
                confidence=_clamp(value),
                reliability=0.35,
                observed_at=now,
                reason=reason + "; context only, not independent proof of identity",
                details=details,
            )
        )
    account_conf = _clamp(min(cfg.account_cap, name_conf + account_context * 0.6))

    # ---------------------------------------------- privacy and manipulation
    if inp.privacy_flags:
        evidence.append(
            Evidence(
                evidence_type="privacy_protection_context",
                source="fingerprint",
                category="uncertainty",
                strength=STRENGTH_NONE,
                confidence=0.0,
                reliability=0.50,
                observed_at=now,
                reason="browser privacy protections detected; rendering signals are reduced and not treated as identity",
                details={"flags": sorted(inp.privacy_flags)[:16]},
            )
        )
    if inp.manipulation_flags:
        result.manipulated = True
        evidence.append(
            Evidence(
                evidence_type="manipulation_or_inconsistency",
                source="client_validation",
                category="uncertainty",
                strength=STRENGTH_WEAK,
                confidence=0.20,
                reliability=0.25,
                observed_at=now,
                reason="inconsistent, missing or automated client signals are treated as uncertainty, not proof",
                details={"flags": sorted(inp.manipulation_flags)[:16]},
            )
        )

    # --------------------------------------------------------- category merge
    if inp.manipulation_flags:
        device_conf = min(device_conf, cfg.manipulation_confidence_cap)
    # Conflicts already reduce each device link confidence once above.
    # Do not apply the same penalty again to the merged category value.
    if version_mismatch_only and device_conf < cfg.meaningful_category:
        device_conf = min(device_conf, cfg.version_mismatch_confidence)
    result.conflicts = device_conflicts
    device_conf = _clamp(device_conf)
    network_conf = _clamp(network_conf)
    temporal_conf = _clamp(temporal_conf)
    account_conf = _clamp(account_conf)
    result.category_confidence = {
        "device": round(device_conf, 4),
        "network": round(network_conf, 4),
        "temporal": round(temporal_conf, 4),
        "account": round(account_conf, 4),
    }

    correlation = device_conf * 1.0 + network_conf * 0.55 + temporal_conf * 0.35 + account_conf * 0.20
    if device_conflicts:
        correlation *= 0.85
    correlation = _clamp(correlation)
    result.correlation_confidence = correlation

    has_device = device_conf > 0 or active_device_links > 0
    has_network = (not network_suppressed) and (network_conf > 0 or active_network_links > 0)
    has_name = name_conf > 0 or name_related_emitted
    has_relation = bool(has_device or has_network or has_name)
    result.has_relation = has_relation

    related_banned = any(status == "banned" for status in related_statuses.values()) or any(
        status == "banned" for status in result.related_accounts.values()
    )
    related_verified = any(status == "verified" for status in related_statuses.values()) or any(
        status == "verified" for status in result.related_accounts.values()
    )
    result.related_banned = related_banned
    result.related_verified = related_verified

    meaningful = cfg.meaningful_category
    device_meaningful = device_conf >= meaningful
    network_meaningful = network_conf >= meaningful
    temporal_meaningful = temporal_conf >= meaningful
    account_relation_meaningful = name_conf >= cfg.account_support_min
    account_support_meaningful = account_relation_meaningful or (
        account_conf >= cfg.account_support_min and (inp.prior_bans > 0 or inp.prior_blocks > 0)
    )

    independent: list[str] = []
    if device_meaningful:
        independent.append("device")
    if network_meaningful:
        independent.append("network")
    if temporal_meaningful:
        independent.append("temporal")
    if account_support_meaningful:
        independent.append("account")
    result.strong_independent_categories = independent

    strong_gate = (
        device_conf >= cfg.strong_device_min
        and device_meaningful
        and correlation >= cfg.strong_threshold
        and len(independent) >= 2
        and not device_conflicts
        and not inp.manipulation_flags
    )

    # ------------------------------------------------------------- decision
    decision = DECISION_LOW_RISK
    reasons: list[str] = []
    if not has_relation:
        decision = DECISION_LOW_RISK
        reasons.append("no relationship evidence above noise threshold")
    elif (
        device_conflicts
        and has_relation
        and (
            correlation >= cfg.high_risk_threshold
            or (inp.manipulation_flags and device_conf >= cfg.strong_device_min)
        )
    ):
        decision = DECISION_MANUAL_REVIEW
        reasons.append("conflicting device evidence needs manual review")
    elif inp.manipulation_flags and has_relation and correlation >= cfg.high_risk_threshold:
        decision = DECISION_MANUAL_REVIEW
        reasons.append("inconsistent or manipulated signals reduce confidence; manual review required")
    elif strong_gate:
        decision = DECISION_STRONG_ALT_EVIDENCE
        reasons.append(
            "multiple independent evidence categories meet the strong correlation threshold: " + ", ".join(independent)
        )
    elif correlation >= cfg.high_risk_threshold:
        decision = DECISION_HIGH_RISK
        if device_meaningful and len(independent) < 2:
            reasons.append("device correlation is present but lacks a second independent meaningful category")
        else:
            reasons.append("correlation confidence is in the high-risk band")
    elif correlation >= cfg.suspicious_threshold or has_relation:
        decision = DECISION_SUSPICIOUS
        reasons.append("relationship evidence is weak or shared-network only")
    else:
        decision = DECISION_LOW_RISK
        reasons.append("evidence is below the suspicious threshold")

    # ------------------------------------------------------------- risk value
    # Account risk is separate from correlation confidence and from decision
    # severity. A risky network context alone does not create alt confidence.
    risk = correlation * 60.0
    if related_banned:
        if device_meaningful:
            risk += 18.0
        elif network_meaningful or temporal_meaningful:
            risk += 8.0
    elif related_verified and (device_meaningful or network_meaningful):
        risk += 4.0
    risk += min(10.0, account_context * 15.0)
    if device_conflicts:
        risk -= 8.0
    if inp.manipulation_flags:
        risk -= 4.0
    if not has_relation:
        risk = min(20.0, account_context * 20.0)
    account_risk = int(round(max(0.0, min(100.0, risk))))

    if inp.manipulation_flags and decision == DECISION_STRONG_ALT_EVIDENCE:
        decision = DECISION_MANUAL_REVIEW
        reasons.append("manipulation uncertainty prevents an automatic strong determination")

    # Evidence strength is the strongest single piece, separate from decision.
    ordered = [STRENGTH_STRONG, STRENGTH_MODERATE, STRENGTH_WEAK]
    evidence_strength = STRENGTH_NONE
    for candidate in ordered:
        if any(record.strength == candidate for record in evidence):
            evidence_strength = candidate
            break

    result.decision = decision if decision in DECISION_SEVERITIES else DECISION_LOW_RISK
    result.evidence = evidence[: cfg.max_evidence_records]
    result.reasons = reasons
    result.account_risk = account_risk
    result.evidence_strength = evidence_strength
    result.related_accounts = {k: v for k, v in result.related_accounts.items() if k}
    result.temporal_recurrences = temporal_recurrences
    result.stale_or_expired = stale
    result.requires_block = result.decision == DECISION_STRONG_ALT_EVIDENCE
    result.requires_review = (
        result.decision
        in (
            DECISION_SUSPICIOUS,
            DECISION_HIGH_RISK,
            DECISION_MANUAL_REVIEW,
        )
        and has_relation
    )
    return result
