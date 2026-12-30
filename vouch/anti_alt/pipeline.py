"""Build anti-alt correlation inputs from internal records and run the engine.

This module is provider-independent: it only uses device fingerprints,
internal network hashes/observations and account history.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any

from .config import AntiAltConfig
from .correlation import (
    AntiAltResult,
    CorrelationInput,
    DeviceLink,
    NetworkLink,
    evaluate_correlation,
)
from .fingerprint import (
    CURRENT_FINGERPRINT_VERSION,
    ParsedFingerprint,
    WEIGHTED_FINGERPRINT_VERSIONS,
    build_fingerprint_observation,
)
from .models import FingerprintObservation, NetworkObservation, RelationshipRecord
from .similarity import HistorySummary, evaluate_history

UTC = dt.timezone.utc


def _dt(value: Any) -> dt.datetime | None:
    if value is None:
        return None
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    try:
        parsed = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    except Exception:
        return None


def _status_rank(status: str) -> int:
    return {"banned": 4, "verified": 3, "review": 2, "blocked": 1}.get(str(status or "").lower(), 0)


def _better_status(current: str, candidate: str) -> str:
    return candidate if _status_rank(candidate) > _status_rank(current) else current


@dataclass
class AntiAltEvaluation:
    result: AntiAltResult
    config: AntiAltConfig
    current_observation: FingerprintObservation | None = None
    history: HistorySummary = field(default_factory=HistorySummary)
    device_links: list[DeviceLink] = field(default_factory=list)
    network_links: list[NetworkLink] = field(default_factory=list)
    network_observation: NetworkObservation | None = None

    def relationship_upserts(
        self,
        *,
        guild_id: int,
        discord_id: int,
        verification_id: Any,
        now: dt.datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Build relationship rows from explainable evidence records."""
        current = now or dt.datetime.now(UTC)
        ttl = dt.timedelta(days=self.config.relationship_ttl_days)
        rows: list[dict[str, Any]] = []
        skip_types = {
            "conflicting_device_signals",
            "network_match_suppressed",
            "privacy_protection_context",
            "manipulation_or_inconsistency",
        }
        for record in self.result.evidence:
            if record.related_account_id is None or record.confidence <= 0:
                continue
            if record.evidence_type in skip_types or record.category == "uncertainty":
                continue
            rows.append(
                {
                    "guild_id": int(guild_id),
                    "discord_id": int(discord_id),
                    "related_discord_id": int(record.related_account_id),
                    "relationship_type": record.evidence_type,
                    "category": record.category,
                    "strength": record.strength,
                    "confidence": float(record.confidence),
                    "reliability": float(record.reliability),
                    "reason": record.reason,
                    "fingerprint_version": record.fingerprint_version,
                    "evidence": dict(record.details),
                    "occurrences": 1,
                    "first_seen_at": record.observed_at or current,
                    "last_seen_at": record.observed_at or current,
                    "expires_at": record.expires_at or (current + ttl),
                    "is_current": True,
                    "verification_id": str(verification_id) if verification_id else None,
                }
            )
        return rows


def build_current_observation(
    pepper: str,
    parsed: ParsedFingerprint,
    *,
    discord_id: int,
    verification_id: Any,
    now: dt.datetime,
    config: AntiAltConfig,
) -> FingerprintObservation | None:
    """Create the current observation for weighted versions only."""
    if not parsed.present or not parsed.valid or parsed.version not in WEIGHTED_FINGERPRINT_VERSIONS:
        return None
    expires = now + dt.timedelta(days=config.fingerprint_observation_ttl_days)
    return build_fingerprint_observation(
        pepper,
        parsed,
        discord_id=discord_id,
        verification_id=str(verification_id) if verification_id else None,
        observed_at=now,
        expires_at=expires,
    )


def _device_links_from_hash_matches(
    legacy_rows: list[dict[str, Any]],
    versioned_rows: list[dict[str, Any]],
    statuses: dict[int, str],
    exclude_discord_id: int = 0,
) -> list[DeviceLink]:
    grouped: dict[int, DeviceLink] = {}
    for source, rows, base_conf, reliability in (
        ("legacy_exact", legacy_rows, 0.85, 0.45),
        ("versioned_exact", versioned_rows, 0.80, 0.55),
    ):
        for row in rows or []:
            related = int(row.get("discord_id") or 0)
            if not related or related == int(exclude_discord_id or 0):
                continue
            status = str(row.get("status") or statuses.get(related, "unknown"))
            version = str(
                row.get("fingerprint_version") or ("1" if source == "legacy_exact" else CURRENT_FINGERPRINT_VERSION)
            )
            existing = grouped.get(related)
            confidence = base_conf
            if existing is not None:
                if existing.confidence >= confidence:
                    existing.status = _better_status(existing.status, status)
                    continue
                existing.confidence = confidence
                existing.similarity = confidence
                existing.source = source
                existing.reliability = reliability
                existing.fingerprint_version = version
                existing.status = _better_status(existing.status, status)
                existing.observed_at = _dt(row.get("created_at")) or existing.observed_at
                existing.expires_at = _dt(row.get("expires_at")) or existing.expires_at
                continue
            grouped[related] = DeviceLink(
                related_account_id=related,
                status=status,
                similarity=confidence,
                confidence=confidence,
                reliability=reliability,
                source=source,
                matched_signals=["legacy_hash"] if source == "legacy_exact" else ["versioned_hash"],
                fingerprint_version=version,
                observed_at=_dt(row.get("created_at")),
                expires_at=_dt(row.get("expires_at")),
                historical=False,
                observations=1,
                distinct_days=1,
                details={"status": status},
            )
    return list(grouped.values())


def _network_links(
    ip_rows: list[dict[str, Any]],
    subnet_rows: list[dict[str, Any]],
    network_history: list[NetworkObservation],
    current_ip_hash: str,
    current_subnet_hash: str,
    statuses: dict[int, str],
    exclude_discord_id: int = 0,
) -> list[NetworkLink]:
    grouped: dict[int, dict[str, Any]] = {}

    def entry(related: int, status: str) -> dict[str, Any]:
        data = grouped.setdefault(
            related,
            {
                "status": status,
                "exact": False,
                "subnet": False,
                "observed_at": None,
                "expires_at": None,
                "sessions": set(),
                "days": set(),
            },
        )
        data["status"] = _better_status(data["status"], status)
        return data

    for kind, rows in (("exact", ip_rows), ("subnet", subnet_rows)):
        for row in rows or []:
            related = int(row.get("discord_id") or 0)
            if not related or related == int(exclude_discord_id or 0):
                continue
            status = str(row.get("status") or statuses.get(related, "unknown"))
            data = entry(related, status)
            data[kind] = True
            observed = _dt(row.get("created_at"))
            expires = _dt(row.get("expires_at"))
            if observed and (data["observed_at"] is None or observed > data["observed_at"]):
                data["observed_at"] = observed
            if expires and (data["expires_at"] is None or expires > data["expires_at"]):
                data["expires_at"] = expires
            if row.get("verification_id"):
                data["sessions"].add(str(row["verification_id"]))
            if observed:
                data["days"].add(observed.date())

    # Historical network observations from other accounts that overlap the
    # current exact IP or subnet. These provide temporal recurrence evidence.
    for observation in network_history or []:
        related = int(observation.discord_id or 0)
        if not related or related == int(exclude_discord_id or 0):
            continue
        overlaps_exact = bool(current_ip_hash and observation.ip_hash == current_ip_hash)
        overlaps_subnet = bool(current_subnet_hash and observation.subnet_hash == current_subnet_hash)
        if not (overlaps_exact or overlaps_subnet):
            continue
        status = str(statuses.get(related, "unknown"))
        data = entry(related, status)
        if overlaps_exact:
            data["exact"] = True
        elif overlaps_subnet:
            data["subnet"] = True
        if observation.verification_id:
            data["sessions"].add(str(observation.verification_id))
        elif observation.observed_at:
            data["sessions"].add(observation.observed_at.isoformat())
        if observation.observed_at:
            data["days"].add(observation.observed_at.date())
            if data["observed_at"] is None or observation.observed_at > data["observed_at"]:
                data["observed_at"] = observation.observed_at
        if observation.expires_at and (data["expires_at"] is None or observation.expires_at > data["expires_at"]):
            data["expires_at"] = observation.expires_at

    links: list[NetworkLink] = []
    for related, data in grouped.items():
        if data["exact"]:
            kind = "exact_ip"
        elif data["subnet"]:
            kind = "subnet"
        elif len(data["sessions"]) >= 2 or len(data["days"]) >= 2:
            kind = "repeated_overlap"
        else:
            kind = "exact_ip"
        observed_at = data["observed_at"]
        historical = bool(observed_at and (dt.datetime.now(UTC) - observed_at).total_seconds() > 86400)
        links.append(
            NetworkLink(
                related_account_id=related,
                status=data["status"],
                kind=kind,
                reliability=0.35 if kind != "subnet" else 0.25,
                observed_at=observed_at,
                expires_at=data["expires_at"],
                historical=historical,
                session_count=max(1, len(data["sessions"])) if data["sessions"] else 1,
                distinct_days=max(1, len(data["days"])) if data["days"] else 1,
                details={"status": data["status"]},
            )
        )
    return links


def evaluate_anti_alt(
    *,
    config: AntiAltConfig,
    now: dt.datetime,
    guild_id: int,
    discord_id: int,
    verification_id: Any,
    parsed: ParsedFingerprint,
    current_observation: FingerprintObservation | None,
    candidate_observations: list[FingerprintObservation] | None = None,
    statuses: dict[int, str] | None = None,
    legacy_device_matches: list[dict[str, Any]] | None = None,
    versioned_device_matches: list[dict[str, Any]] | None = None,
    ip_matches: list[dict[str, Any]] | None = None,
    subnet_matches: list[dict[str, Any]] | None = None,
    network_history: list[NetworkObservation] | None = None,
    relationships: list[RelationshipRecord] | None = None,
    name_similarity: dict[int, float] | None = None,
    current_ip_hash: str = "",
    current_subnet_hash: str = "",
    network_types: set[str] | None = None,
    dominant_network_type: str = "",
    account_age_days: float = 365.0,
    default_avatar: bool = False,
    repeated_attempts: int = 0,
    invite_burst: int = 0,
    recent_ip_accounts: int = 0,
    prior_verifications: int = 0,
    prior_blocks: int = 0,
    prior_bans: int = 0,
    extra_conflicts: int = 0,
    retrieval_failures: list[str] | None = None,
) -> AntiAltEvaluation:
    status_map = {int(k): str(v) for k, v in (statuses or {}).items()}
    device_links: list[DeviceLink] = []
    history = HistorySummary()

    if current_observation is not None:
        history = evaluate_history(
            current_observation,
            candidate_observations or [],
            config.similarity,
            now=now,
            half_life_days=config.history_half_life_days,
            max_age_days=config.history_max_age_days,
        )
        history_ids: set[int] = set()
        for match in history.matches:
            # Negligible/common-only similarity is noise, not a relationship.
            if match.best_confidence < config.similarity.weak_threshold:
                continue
            related = int(match.related_account_id or 0)
            if not related:
                continue
            non_common = [s for s in match.matched_signals if s not in set(match.common_matches)]
            device_links.append(
                DeviceLink(
                    related_account_id=related,
                    status=status_map.get(related, "unknown"),
                    similarity=match.best_similarity,
                    confidence=match.best_confidence,
                    reliability=0.65,
                    source="weighted_similarity",
                    matched_signals=list(match.matched_signals),
                    common_matches=list(match.common_matches),
                    non_common_matches=non_common,
                    contradictions=list(match.contradictions),
                    privacy_protected=match.privacy_protected,
                    historical=match.historical,
                    conflicts=bool(match.conflicts),
                    observed_at=match.latest_at,
                    expires_at=(match.latest_at + dt.timedelta(days=config.fingerprint_observation_ttl_days))
                    if match.latest_at
                    else None,
                    fingerprint_version=match.fingerprint_version,
                    observations=match.observations,
                    distinct_days=match.distinct_days,
                )
            )
            history_ids.add(related)
        # Older-version observations are never silently mixed. They become a
        # low-confidence mismatch signal when no current-version link exists.
        for related in sorted(history.version_mismatch_accounts):
            if related in history_ids:
                continue
            device_links.append(
                DeviceLink(
                    related_account_id=related,
                    status=status_map.get(related, "unknown"),
                    similarity=0.0,
                    confidence=config.version_mismatch_confidence,
                    reliability=0.25,
                    source="version_mismatch",
                    fingerprint_version=",".join(sorted(history.incompatible_versions)) or "older",
                    historical=True,
                    observations=1,
                    distinct_days=1,
                    details={"incompatible_versions": sorted(history.incompatible_versions)},
                )
            )

    hash_links = _device_links_from_hash_matches(
        legacy_device_matches or [],
        versioned_device_matches or [],
        status_map,
        exclude_discord_id=int(discord_id),
    )
    # Merge hash links with weighted links per related account. Hash links
    # remain separate evidence sources; both are capped in the engine.
    device_links.extend(hash_links)

    network_links = _network_links(
        ip_matches or [],
        subnet_matches or [],
        network_history or [],
        current_ip_hash,
        current_subnet_hash,
        status_map,
        exclude_discord_id=int(discord_id),
    )

    manipulation = set(parsed.automation_flags) | set(parsed.anomalies)
    privacy = set(parsed.privacy_flags)
    if parsed.issues:
        manipulation.update(
            f"issue:{issue}"
            for issue in parsed.issues
            if issue.startswith("invalid") or issue.startswith("unsupported") or issue.startswith("payload")
        )

    network_obs = None
    if current_ip_hash:
        ttl = dt.timedelta(days=config.network_observation_ttl_days)
        network_obs = NetworkObservation(
            discord_id=int(discord_id),
            verification_id=str(verification_id) if verification_id else None,
            ip_hash=current_ip_hash,
            subnet_hash=current_subnet_hash,
            network_type=dominant_network_type,
            observed_at=now,
            expires_at=now + ttl,
        )

    inp = CorrelationInput(
        now=now,
        guild_id=int(guild_id),
        discord_id=int(discord_id),
        current_fingerprint_version=parsed.version or CURRENT_FINGERPRINT_VERSION,
        device_links=device_links,
        network_links=network_links,
        relationships=list(relationships or []),
        name_similarity=dict(name_similarity or {}),
        network_types=set(network_types or set()),
        account_age_days=account_age_days,
        default_avatar=default_avatar,
        repeated_attempts=repeated_attempts,
        invite_burst=invite_burst,
        recent_ip_accounts=recent_ip_accounts,
        prior_verifications=prior_verifications,
        prior_blocks=prior_blocks,
        prior_bans=prior_bans,
        manipulation_flags=manipulation,
        privacy_flags=privacy,
        expired_evidence_count=history.expired + history.stale + extra_conflicts,
    )
    result = evaluate_correlation(inp, config)
    failures = sorted({str(item)[:64] for item in (retrieval_failures or []) if item})
    if failures:
        # Critical evidence could not be retrieved. Keep whatever evidence was
        # retrieved, but never let a failed retrieval look like a clean result.
        from .models import Evidence as AntiAltEvidence

        result.degraded = True
        result.retrieval_failures = failures
        result.evidence = (
            list(result.evidence)
            + [
                AntiAltEvidence(
                    evidence_type="evidence_retrieval_failure",
                    source="anti_alt_retrieval",
                    category="uncertainty",
                    strength="weak",
                    confidence=0.0,
                    reliability=0.10,
                    observed_at=now,
                    reason="critical anti-alt evidence retrieval failed; the assessment is degraded and must not be treated as clean",
                    details={"sources": failures[:16]},
                )
            ][: config.max_evidence_records]
        )
        if result.decision != "STRONG_ALT_EVIDENCE":
            # Uncertain outcome: manual review is the floor. The verification
            # pipeline applies the retry/review failure policy, never a block
            # and never a clean approval.
            result.decision = "MANUAL_REVIEW"
            result.reasons = list(result.reasons) + [
                "evidence retrieval failed; result is degraded and needs manual review or retry"
            ]
        result.requires_block = result.decision == "STRONG_ALT_EVIDENCE"
        result.requires_review = result.decision in ("SUSPICIOUS", "HIGH_RISK", "MANUAL_REVIEW") and (
            result.has_relation or result.degraded
        )
        result.has_relation = bool(result.has_relation or result.degraded)
    return AntiAltEvaluation(
        result=result,
        config=config,
        current_observation=current_observation,
        history=history,
        device_links=device_links,
        network_links=network_links,
        network_observation=network_obs,
    )
