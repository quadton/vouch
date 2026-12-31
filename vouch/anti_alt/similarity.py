"""Weighted fingerprint similarity and historical comparison.

The comparison is probabilistic. A result never means "confirmed same
physical device". It measures how much independent, non-standardized signal
agreement exists between two observations.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Iterable

from .config import SimilarityConfig
from .fingerprint import SIGNAL_SPECS, WEIGHTED_FINGERPRINT_VERSIONS, digest_equals
from .models import FingerprintObservation

UTC = dt.timezone.utc


@dataclass
class SimilarityResult:
    confidence: float = 0.0
    raw_points: float = 0.0
    penalty: float = 0.0
    version_compatible: bool = False
    shared_version: str = ""
    matched_signals: list[str] = field(default_factory=list)
    common_matches: list[str] = field(default_factory=list)
    contradictions: list[str] = field(default_factory=list)
    category_points: dict[str, float] = field(default_factory=dict)
    category_scores: dict[str, float] = field(default_factory=dict)
    matched_weight_total: float = 0.0
    non_common_matches: list[str] = field(default_factory=list)
    privacy_protected: bool = False
    uncertainty: list[str] = field(default_factory=list)
    strength: str = "none"
    reason: str = ""

    @property
    def conflicts(self) -> bool:
        return bool(self.contradictions)

    def to_dict(self) -> dict:
        return {
            "confidence": round(self.confidence, 4),
            "raw_points": round(self.raw_points, 3),
            "penalty": round(self.penalty, 3),
            "version_compatible": self.version_compatible,
            "shared_version": self.shared_version,
            "matched_signals": list(self.matched_signals),
            "common_matches": list(self.common_matches),
            "non_common_matches": list(self.non_common_matches),
            "contradictions": list(self.contradictions),
            "category_scores": {k: round(v, 4) for k, v in self.category_scores.items()},
            "matched_weight_total": round(self.matched_weight_total, 3),
            "privacy_protected": self.privacy_protected,
            "uncertainty": list(self.uncertainty),
            "strength": self.strength,
            "reason": self.reason,
        }


def _strength_for(confidence: float, config: SimilarityConfig) -> str:
    if confidence >= config.strong_threshold:
        return "strong"
    if confidence >= config.moderate_threshold:
        return "moderate"
    if confidence >= config.weak_threshold:
        return "weak"
    return "negligible"


def compare_fingerprints(
    current: FingerprintObservation,
    previous: FingerprintObservation,
    config: SimilarityConfig | None = None,
) -> SimilarityResult:
    cfg = config or SimilarityConfig()
    current_version = current.algorithm_version or "1"
    previous_version = previous.algorithm_version or "1"
    result = SimilarityResult(
        privacy_protected=bool(current.privacy_flags or previous.privacy_flags),
    )
    if current_version not in WEIGHTED_FINGERPRINT_VERSIONS or previous_version not in WEIGHTED_FINGERPRINT_VERSIONS:
        result.reason = "legacy_version_not_comparable"
        result.uncertainty.append("legacy_fingerprint_version")
        return result
    if current_version != previous_version:
        result.reason = "fingerprint_version_mismatch"
        result.shared_version = ""
        result.uncertainty.append("fingerprint_version_mismatch")
        return result
    result.version_compatible = True
    result.shared_version = current_version
    if current.privacy_flags:
        for flag in current.privacy_flags:
            result.uncertainty.append(f"privacy:{flag}")
    if previous.privacy_flags:
        for flag in previous.privacy_flags:
            result.uncertainty.append(f"privacy:{flag}")

    if current.automation_flags or previous.automation_flags:
        result.uncertainty.append("manipulated_or_inconsistent_signals")
    if current.automation_flags:
        for flag in current.automation_flags:
            result.uncertainty.append(f"automation:{flag}")

    privacy_protected = bool(current.privacy_flags or previous.privacy_flags)
    if privacy_protected and "privacy_protected" not in result.uncertainty:
        result.uncertainty.append("privacy_protected")

    # Evaluate strongest-calibrated signals first so caps prioritize them.
    ordered_keys = sorted(
        SIGNAL_SPECS,
        key=lambda key: -(SIGNAL_SPECS[key].base_weight * SIGNAL_SPECS[key].reliability),
    )
    group_used: dict[str, float] = {}
    category_used: dict[str, float] = {}
    matched_weight_total = 0.0

    for key in ordered_keys:
        spec = SIGNAL_SPECS[key]
        cur = current.signals.get(key)
        prev = previous.signals.get(key)
        if cur is None or prev is None or not cur.digest or not prev.digest:
            # Missing signals contribute nothing; no fabricated confidence.
            continue
        equal = digest_equals(cur.digest, prev.digest)
        if not equal:
            if spec.contradiction_penalty > 0 and not spec.privacy_sensitive:
                result.contradictions.append(key)
                result.penalty += spec.contradiction_penalty * cfg.contradiction_scale
            continue

        matched_weight_total += spec.base_weight * spec.reliability
        result.matched_signals.append(key)
        is_common = bool(cur.common or prev.common or spec.common_default)
        if is_common:
            result.common_matches.append(key)
        else:
            result.non_common_matches.append(key)
        factor = cfg.common_factor if is_common else 1.0
        if spec.privacy_sensitive and privacy_protected:
            factor *= cfg.privacy_factor
        weight = spec.base_weight * spec.reliability
        if key in cfg.signal_weight_overrides:
            try:
                weight = max(0.0, float(cfg.signal_weight_overrides[key]))
            except (TypeError, ValueError):
                pass
        contribution = weight * factor
        # Group cap first, then category cap. This prevents double-counting
        # correlated signals such as screen size and session viewport.
        group_cap = float(cfg.group_caps.get(spec.group, 1e9))
        group_room = max(0.0, group_cap - group_used.get(spec.group, 0.0))
        if group_room <= 0:
            continue
        contribution = min(contribution, group_room)
        category_cap = float(cfg.category_caps.get(spec.category, 1e9))
        category_room = max(0.0, category_cap - category_used.get(spec.category, 0.0))
        if category_room <= 0:
            continue
        contribution = min(contribution, category_room)
        group_used[spec.group] = group_used.get(spec.group, 0.0) + contribution
        category_used[spec.category] = category_used.get(spec.category, 0.0) + contribution
        result.raw_points += contribution
        result.category_points[spec.category] = result.category_points.get(spec.category, 0.0) + contribution

    total = max(0.0, result.raw_points - result.penalty)
    confidence = min(1.0, total / max(1.0, float(cfg.target_points)))
    if result.uncertainty and "manipulated_or_inconsistent_signals" in result.uncertainty:
        # Manipulated or contradictory client data is uncertainty, not proof.
        confidence *= 0.75
    result.matched_weight_total = matched_weight_total
    result.confidence = max(0.0, min(1.0, confidence))
    result.category_scores = {
        category: round(points / max(1.0, float(cfg.target_points)), 4)
        for category, points in result.category_points.items()
    }
    result.strength = _strength_for(result.confidence, cfg)
    if result.version_compatible:
        if result.confidence <= 0:
            result.reason = "no_meaningful_signal_agreement"
        elif result.contradictions:
            result.reason = "signal_agreement_with_contradictions"
        else:
            result.reason = "weighted_signal_agreement"
    return result


@dataclass
class HistoryMatch:
    related_account_id: int
    best_confidence: float
    best_similarity: float
    observations: int
    distinct_days: int
    first_seen_at: dt.datetime | None = None
    latest_at: dt.datetime | None = None
    matched_signals: list[str] = field(default_factory=list)
    common_matches: list[str] = field(default_factory=list)
    contradictions: list[str] = field(default_factory=list)
    historical: bool = True
    conflicts: bool = False
    privacy_protected: bool = False
    fingerprint_version: str = ""
    source: str = "weighted_similarity"
    sample: SimilarityResult | None = None

    def to_dict(self) -> dict:
        return {
            "related_account_id": self.related_account_id,
            "best_confidence": round(self.best_confidence, 4),
            "best_similarity": round(self.best_similarity, 4),
            "observations": self.observations,
            "distinct_days": self.distinct_days,
            "historical": self.historical,
            "conflicts": self.conflicts,
            "privacy_protected": self.privacy_protected,
            "fingerprint_version": self.fingerprint_version,
            "matched_signals": list(self.matched_signals),
            "common_matches": list(self.common_matches),
            "contradictions": list(self.contradictions),
            "reason": self.sample.reason if self.sample else "",
        }


@dataclass
class HistorySummary:
    matches: list[HistoryMatch] = field(default_factory=list)
    expired: int = 0
    stale: int = 0
    version_mismatches: int = 0
    version_mismatch_accounts: set[int] = field(default_factory=set)
    observations_considered: int = 0
    incompatible_versions: set[str] = field(default_factory=set)


def freshness_decay(
    observed_at: dt.datetime | None,
    now: dt.datetime | None = None,
    half_life_days: float = 45.0,
    max_age_days: float = 90.0,
) -> float:
    """Exponential decay for historical evidence. 0 means too old to use."""
    if observed_at is None:
        return 0.0
    current = now or dt.datetime.now(UTC)
    if observed_at.tzinfo is None:
        observed_at = observed_at.replace(tzinfo=UTC)
    age_days = max(0.0, (current - observed_at).total_seconds() / 86400.0)
    if age_days > max_age_days:
        return 0.0
    half_life = max(1.0, float(half_life_days))
    return max(0.0, min(1.0, 0.5 ** (age_days / half_life)))


def evaluate_history(
    current: FingerprintObservation,
    observations: Iterable[FingerprintObservation],
    config: SimilarityConfig | None = None,
    *,
    now: dt.datetime | None = None,
    half_life_days: float = 45.0,
    max_age_days: float = 90.0,
) -> HistorySummary:
    """Compare current signals with safe historical observations.

    Expired observations are ignored. Older algorithm versions are never
    silently compared with the current version. Observational confidence is
    decayed over time so stale records cannot dominate current decisions.
    """
    cfg = config or SimilarityConfig()
    current_time = now or dt.datetime.now(UTC)
    summary = HistorySummary()
    grouped: dict[int, dict] = {}
    for observation in observations:
        if current.discord_id and observation.discord_id == current.discord_id:
            continue
        summary.observations_considered += 1
        expires_at = observation.expires_at
        if expires_at is not None:
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=UTC)
            if expires_at <= current_time:
                summary.expired += 1
                continue
        observed_at = observation.observed_at
        if observed_at is not None and observed_at.tzinfo is None:
            observed_at = observed_at.replace(tzinfo=UTC)
        age_days = max(0.0, (current_time - observed_at).total_seconds() / 86400.0) if observed_at is not None else 0.0
        if age_days > max_age_days:
            summary.stale += 1
            continue
        if observation.algorithm_version != current.algorithm_version:
            summary.version_mismatches += 1
            if observation.discord_id:
                summary.version_mismatch_accounts.add(int(observation.discord_id))
            summary.incompatible_versions.add(observation.algorithm_version or "1")
            continue
        similarity = compare_fingerprints(current, observation, cfg)
        if not similarity.version_compatible or similarity.confidence <= 0:
            continue
        decay = freshness_decay(observed_at, current_time, half_life_days=half_life_days, max_age_days=max_age_days)
        if decay <= 0:
            summary.stale += 1
            continue
        effective = similarity.confidence * decay
        related = int(observation.discord_id or 0)
        entry = grouped.setdefault(
            related,
            {
                "best_confidence": 0.0,
                "best_similarity": 0.0,
                "observations": 0,
                "days": set(),
                "first": observed_at,
                "latest": observed_at,
                "matched": set(),
                "common": set(),
                "contradictions": set(),
                "conflicts": False,
                "privacy": False,
                "version": observation.algorithm_version,
                "sample": similarity,
                "historical": True,
            },
        )
        entry["observations"] += 1
        if observed_at is not None:
            entry["days"].add(observed_at.date())
            if entry["latest"] is None or observed_at > entry["latest"]:
                entry["latest"] = observed_at
            if entry["first"] is None or observed_at < entry["first"]:
                entry["first"] = observed_at
        if effective >= entry["best_confidence"]:
            entry["best_confidence"] = effective
            entry["best_similarity"] = similarity.confidence
            entry["sample"] = similarity
            # Keep signal agreement and contradictions from the observation
            # that drives the match confidence. Signals from another snapshot
            # of the same account must not create a conflict for this match.
            entry["matched"] = set(similarity.matched_signals)
            entry["common"] = set(similarity.common_matches)
            entry["contradictions"] = set(similarity.contradictions)
            entry["conflicts"] = bool(similarity.conflicts)
        entry["privacy"] = entry["privacy"] or similarity.privacy_protected
        if age_days <= 1.0:
            entry["historical"] = False

    for related, entry in grouped.items():
        sample = entry["sample"]
        match = HistoryMatch(
            related_account_id=related,
            best_confidence=round(float(entry["best_confidence"]), 4),
            best_similarity=round(float(entry["best_similarity"]), 4),
            observations=int(entry["observations"]),
            distinct_days=max(1, len(entry["days"])) if entry["days"] else 1,
            first_seen_at=entry["first"],
            latest_at=entry["latest"],
            matched_signals=sorted(entry["matched"]),
            common_matches=sorted(entry["common"]),
            contradictions=sorted(entry["contradictions"]),
            historical=bool(entry["historical"]),
            conflicts=bool(entry["conflicts"]),
            privacy_protected=bool(entry["privacy"]),
            fingerprint_version=str(entry["version"]),
            sample=sample,
        )
        summary.matches.append(match)
    summary.matches.sort(key=lambda item: item.best_confidence, reverse=True)
    return summary
