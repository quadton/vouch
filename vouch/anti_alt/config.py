"""Configurable calibration constants for the anti-alt engine.

Calibration summary (see also similarity.py for signal weights):

* Similarity is normalized against ``target_points``. Matching only common,
  standardized values (screen resolution, language, platform, common CPU/RAM)
  is multiplied by ``common_factor`` and can never approach the strong band.
* Device signals are the strongest available browser category, but a single
  device-similarity match is never enough for ``STRONG_ALT_EVIDENCE``. A second
  meaningful independent category is required.
* Network evidence is deliberately weaker than device evidence: a shared IP
  alone is weak evidence, a shared subnet is weaker, and mobile carrier or
  public Wi-Fi networks are suppressed.
* Historical evidence decays with ``history_half_life_days`` and is ignored
  after its stored expiry.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping


@dataclass(frozen=True)
class SimilarityConfig:
    """Weights and thresholds for weighted fingerprint similarity."""

    target_points: float = 60.0
    common_factor: float = 0.15
    privacy_factor: float = 0.25
    strong_threshold: float = 0.70
    moderate_threshold: float = 0.45
    weak_threshold: float = 0.25
    contradiction_scale: float = 1.0
    category_caps: Mapping[str, float] = field(
        default_factory=lambda: {
            "browser": 14.0,
            "device": 36.0,
            "rendering": 6.0,
            "session": 4.0,
        }
    )
    group_caps: Mapping[str, float] = field(
        default_factory=lambda: {
            "browser_identity": 8.0,
            "platform": 4.0,
            "locale": 5.0,
            "device_family": 6.0,
            "screen": 13.0,
            "hardware": 12.0,
            "touch": 6.0,
            "orientation": 3.0,
            "rendering": 6.0,
        }
    )
    signal_weight_overrides: Mapping[str, float] = field(default_factory=dict)


@dataclass(frozen=True)
class AntiAltConfig:
    """Decision thresholds and policy values, independently configurable."""

    similarity: SimilarityConfig = field(default_factory=SimilarityConfig)

    # Decision severity thresholds on correlation confidence.
    suspicious_threshold: float = 0.22
    high_risk_threshold: float = 0.45
    strong_threshold: float = 0.68

    # A category must reach this confidence to count as meaningful evidence.
    meaningful_category: float = 0.25
    # Device evidence must reach this confidence for a strong decision.
    strong_device_min: float = 0.45
    # Supporting account evidence (name/timing) counts only above this.
    account_support_min: float = 0.25

    # Network evidence calibration.
    network_exact_confidence: float = 0.30
    network_subnet_confidence: float = 0.15
    network_repeat_bonus: float = 0.08
    network_max_confidence: float = 0.45
    shared_network_factor: float = 0.5

    # Account/temporal evidence calibration.
    name_similarity_max: float = 0.40
    temporal_base: float = 0.22
    temporal_per_repeat: float = 0.08
    temporal_max: float = 0.55
    account_cap: float = 0.45

    # Historical evidence handling.
    history_half_life_days: float = 45.0
    history_max_age_days: float = 90.0
    legacy_device_cap: float = 0.40
    version_mismatch_confidence: float = 0.15
    conflict_device_multiplier: float = 0.70
    manipulation_confidence_cap: float = 0.50

    # Storage / lookup bounds.
    fingerprint_observation_ttl_days: int = 90
    network_observation_ttl_days: int = 90
    relationship_ttl_days: int = 90
    max_candidate_observations: int = 250
    max_evidence_records: int = 100

    @classmethod
    def from_settings(cls, settings: Any) -> "AntiAltConfig":
        """Read optional overrides from application Settings.

        Missing attributes fall back to the documented defaults, so older
        deployments keep working without configuration changes.
        """
        if settings is None:
            return cls()

        def _f(name: str, default: float) -> float:
            try:
                value = getattr(settings, name, default)
                value = float(value)
            except (TypeError, ValueError):
                return default
            if value != value:  # NaN
                return default
            return value

        def _i(name: str, default: int) -> int:
            try:
                value = getattr(settings, name, default)
                return max(1, int(value))
            except (TypeError, ValueError):
                return default

        defaults = cls()
        sim_defaults = SimilarityConfig()
        sim_kwargs: dict[str, Any] = {}
        for attr in (
            "target_points",
            "common_factor",
            "privacy_factor",
            "strong_threshold",
            "moderate_threshold",
            "weak_threshold",
        ):
            setting_name = "anti_alt_similarity_" + attr
            if hasattr(settings, setting_name):
                sim_kwargs[attr] = _f(setting_name, getattr(sim_defaults, attr))
        sim = SimilarityConfig(**sim_kwargs) if sim_kwargs else sim_defaults
        return cls(
            similarity=sim,
            suspicious_threshold=_f("anti_alt_suspicious_threshold", defaults.suspicious_threshold),
            high_risk_threshold=_f("anti_alt_high_risk_threshold", defaults.high_risk_threshold),
            strong_threshold=_f("anti_alt_strong_threshold", defaults.strong_threshold),
            meaningful_category=_f("anti_alt_meaningful_category", defaults.meaningful_category),
            strong_device_min=_f("anti_alt_strong_device_min", defaults.strong_device_min),
            account_support_min=_f("anti_alt_account_support_min", defaults.account_support_min),
            history_half_life_days=_f("anti_alt_history_half_life_days", defaults.history_half_life_days),
            history_max_age_days=_f("anti_alt_history_max_age_days", defaults.history_max_age_days),
            legacy_device_cap=_f("anti_alt_legacy_device_cap", defaults.legacy_device_cap),
            conflict_device_multiplier=_f("anti_alt_conflict_device_multiplier", defaults.conflict_device_multiplier),
            manipulation_confidence_cap=_f("anti_alt_manipulation_cap", defaults.manipulation_confidence_cap),
            fingerprint_observation_ttl_days=_i(
                "anti_alt_fingerprint_history_days", defaults.fingerprint_observation_ttl_days
            ),
            network_observation_ttl_days=_i(
                "anti_alt_network_history_days", defaults.network_observation_ttl_days
            ),
            relationship_ttl_days=_i("anti_alt_relationship_days", defaults.relationship_ttl_days),
            max_candidate_observations=_i(
                "anti_alt_max_candidates", defaults.max_candidate_observations
            ),
        )
