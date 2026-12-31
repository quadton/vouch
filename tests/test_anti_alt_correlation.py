from __future__ import annotations

import datetime as dt

from vouch.anti_alt.config import AntiAltConfig, SimilarityConfig
from vouch.anti_alt.correlation import (
    DECISION_HIGH_RISK,
    DECISION_LOW_RISK,
    DECISION_MANUAL_REVIEW,
    DECISION_STRONG_ALT_EVIDENCE,
    DECISION_SUSPICIOUS,
    CorrelationInput,
    DeviceLink,
    NetworkLink,
    evaluate_correlation,
)
from vouch.anti_alt.models import FingerprintObservation, RelationshipRecord, SignalValue
from vouch.anti_alt.similarity import compare_fingerprints

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
CFG = AntiAltConfig()


def evaluate(**kwargs):
    kwargs.setdefault("now", NOW)
    return evaluate_correlation(CorrelationInput(**kwargs), CFG)


def device(confidence=0.60, **kwargs):
    base = dict(
        related_account_id=900,
        status="banned",
        similarity=confidence,
        confidence=confidence,
        reliability=0.65,
        source="weighted_similarity",
        matched_signals=["screen_profile", "hardware_concurrency"],
        non_common_matches=["screen_profile", "hardware_concurrency"],
        observed_at=NOW,
    )
    base.update(kwargs)
    return DeviceLink(**base)


def network(kind="exact_ip", **kwargs):
    base = dict(
        related_account_id=900,
        status="banned",
        kind=kind,
        observed_at=NOW,
    )
    base.update(kwargs)
    return NetworkLink(**base)


def test_shared_ipv4_only_is_weak_review_not_confirmed_alt():
    result = evaluate(network_links=[network("exact_ip")])
    assert result.decision == DECISION_SUSPICIOUS
    assert result.requires_block is False
    assert result.requires_review is True
    assert result.correlation_confidence < CFG.strong_threshold
    ev = next(e for e in result.evidence if e.evidence_type == "network_exact_shared")
    assert ev.strength == "weak"
    assert ev.related_account_id == 900
    assert ev.confidence <= CFG.network_exact_confidence


def test_shared_ipv6_subnet_is_weaker_than_exact_address():
    exact = evaluate(network_links=[network("exact_ip")])
    subnet = evaluate(network_links=[network("subnet")])
    assert subnet.correlation_confidence < exact.correlation_confidence
    assert subnet.decision == DECISION_SUSPICIOUS
    assert subnet.requires_block is False
    assert any(e.evidence_type == "network_subnet_shared" for e in subnet.evidence)


def test_public_wifi_and_mobile_carrier_nat_suppress_network_correlation():
    for network_type in ("public_wifi", "mobile_carrier"):
        result = evaluate(
            network_links=[network("exact_ip")],
            network_types={network_type},
        )
        assert result.network_suppressed is True
        assert result.decision == DECISION_LOW_RISK
        assert result.has_relation is False
        assert not any(e.evidence_type in ("network_exact_shared", "network_subnet_shared") for e in result.evidence)
        assert any(e.evidence_type == "network_match_suppressed" for e in result.evidence)


def test_shared_household_network_with_verified_member_is_review_not_block():
    result = evaluate(network_links=[network("exact_ip", status="verified", related_account_id=901)])
    assert result.related_verified is True
    assert result.decision == DECISION_SUSPICIOUS
    assert result.requires_block is False


def test_same_device_different_ip_single_observation_is_high_risk_not_strong():
    result = evaluate(device_links=[device(0.60)])
    assert result.decision == DECISION_HIGH_RISK
    assert result.requires_block is False
    assert result.requires_review is True
    assert result.strong_independent_categories == ["device"]
    ev = next(e for e in result.evidence if e.evidence_type == "device_signal_similarity")
    assert ev.related_account_id == 900
    assert ev.fingerprint_version == "3"
    assert "probabilistic" in ev.reason.lower()


def test_same_ip_different_devices_is_not_strong_and_weak_device_plus_ip_is_not_strong():
    different_device = evaluate(network_links=[network("exact_ip")])
    assert different_device.decision != DECISION_STRONG_ALT_EVIDENCE

    weak_combo = evaluate(
        device_links=[device(0.20, matched_signals=["canvas_digest"])],
        network_links=[network("exact_ip")],
    )
    assert weak_combo.decision != DECISION_STRONG_ALT_EVIDENCE
    assert weak_combo.requires_block is False
    assert weak_combo.decision in (DECISION_SUSPICIOUS, DECISION_HIGH_RISK)


def test_strong_independent_device_and_network_evidence_is_strong_alt():
    result = evaluate(
        device_links=[device(0.60)],
        network_links=[network("exact_ip")],
    )
    assert result.related_banned is True
    assert result.decision == DECISION_STRONG_ALT_EVIDENCE
    assert result.requires_block is True
    assert "device" in result.strong_independent_categories
    assert "network" in result.strong_independent_categories
    assert result.correlation_confidence >= CFG.strong_threshold
    assert result.account_risk >= 55
    # Separate concepts: decision severity, correlation confidence, risk,
    # and evidence strength are reported independently.
    assert result.evidence_strength == "moderate"
    assert result.decision != result.evidence_strength


def test_strong_device_plus_temporal_relationship_history_is_strong_alt():
    relationship = RelationshipRecord(
        discord_id=1,
        related_discord_id=900,
        relationship_type="device_signal_similarity",
        category="device",
        strength="moderate",
        confidence=0.38,
        reliability=0.45,
        occurrences=2,
        first_seen_at=NOW - dt.timedelta(days=4),
        last_seen_at=NOW - dt.timedelta(hours=2),
        expires_at=NOW + dt.timedelta(days=30),
        is_current=True,
    )
    result = evaluate(device_links=[device(0.60)], relationships=[relationship])
    assert result.decision == DECISION_STRONG_ALT_EVIDENCE
    assert "temporal" in result.strong_independent_categories
    assert result.temporal_recurrences >= 2
    assert any(e.evidence_type == "historical_relationship_recurrence" for e in result.evidence)


def test_weak_fingerprint_similarity_to_banned_account_does_not_block():
    result = evaluate(device_links=[device(0.18, matched_signals=["canvas_digest"])])
    assert result.related_banned is True
    assert result.decision == DECISION_SUSPICIOUS
    assert result.requires_block is False
    assert result.requires_review is True


def test_repeated_network_overlap_is_temporal_supporting_evidence_only():
    single = evaluate(network_links=[network("exact_ip", session_count=1, distinct_days=1)])
    repeated = evaluate(network_links=[network("exact_ip", session_count=3, distinct_days=3, status="banned")])
    assert single.correlation_confidence < repeated.correlation_confidence
    assert single.temporal_recurrences <= 1
    assert repeated.temporal_recurrences >= 3
    assert any(e.evidence_type == "repeated_network_overlap" for e in repeated.evidence)
    assert repeated.decision != DECISION_STRONG_ALT_EVIDENCE
    assert repeated.requires_block is False


def test_strong_conflicting_device_evidence_goes_to_manual_review():
    result = evaluate(
        device_links=[
            device(
                0.85,
                conflicts=True,
                contradictions=["device_class", "screen_profile"],
            )
        ]
    )
    assert result.conflicts is True
    assert result.decision == DECISION_MANUAL_REVIEW
    assert result.requires_block is False
    assert result.correlation_confidence >= CFG.high_risk_threshold
    ev = next(e for e in result.evidence if e.evidence_type == "device_signal_similarity")
    # The conflict multiplier is applied once, not twice.
    assert abs(ev.confidence - 0.85 * CFG.conflict_device_multiplier) < 1e-6
    assert any(e.evidence_type == "conflicting_device_signals" and e.conflicts for e in result.evidence)
    assert any(e.evidence_type == "conflicting_device_signals" for e in result.evidence)


def test_moderate_or_weak_conflicting_device_noise_does_not_force_manual_review():
    for confidence, contradiction in ((0.20, "platform"), (0.60, "screen_profile")):
        result = evaluate(
            device_links=[
                device(
                    confidence,
                    conflicts=True,
                    contradictions=[contradiction],
                )
            ]
        )
        assert result.conflicts is True
        assert result.decision != DECISION_MANUAL_REVIEW
        assert result.requires_block is False


def test_strong_conflicting_device_with_manipulation_stays_manual_review():
    result = evaluate(
        device_links=[
            device(
                0.95,
                conflicts=True,
                contradictions=["device_class", "screen_profile"],
            )
        ],
        manipulation_flags={"webdriver", "ua_mismatch"},
    )
    assert result.conflicts is True
    assert result.manipulated is True
    assert result.decision == DECISION_MANUAL_REVIEW
    assert result.requires_block is False


def test_expired_evidence_is_ignored_not_active():
    past = NOW - dt.timedelta(seconds=1)
    result = evaluate(
        device_links=[device(0.60, expires_at=past)],
        network_links=[network("exact_ip", expires_at=past)],
        relationships=[
            RelationshipRecord(
                related_discord_id=900,
                relationship_type="device_signal_similarity",
                category="device",
                confidence=0.9,
                occurrences=5,
                last_seen_at=NOW - dt.timedelta(days=20),
                expires_at=past,
            )
        ],
    )
    assert result.decision == DECISION_LOW_RISK
    assert result.has_relation is False
    assert result.stale_or_expired >= 3
    assert result.evidence == []


def test_older_algorithm_version_evidence_alone_does_not_hold_clean_account():
    mismatch = evaluate(
        device_links=[device(0.15, source="version_mismatch", fingerprint_version="2", historical=True)]
    )
    assert mismatch.version_mismatch is True
    assert mismatch.decision == DECISION_LOW_RISK
    assert mismatch.has_relation is False
    assert mismatch.requires_review is False
    assert mismatch.requires_block is False

    legacy = evaluate(device_links=[device(0.85, source="legacy_exact", fingerprint_version="1")])
    assert legacy.decision != DECISION_STRONG_ALT_EVIDENCE
    assert legacy.requires_block is False
    ev = next(e for e in legacy.evidence if e.evidence_type == "legacy_device_hash")
    assert ev.confidence <= CFG.legacy_device_cap
    assert ev.reliability <= 0.45


def test_manipulated_or_inconsistent_signals_go_to_manual_review_not_auto_block():
    result = evaluate(
        device_links=[device(0.60)],
        network_links=[network("exact_ip")],
        manipulation_flags={"webdriver", "ua_mismatch"},
    )
    assert result.manipulated is True
    assert result.decision == DECISION_MANUAL_REVIEW
    assert result.requires_block is False
    assert any(e.evidence_type == "manipulation_or_inconsistency" for e in result.evidence)


def test_privacy_protection_is_context_not_extra_confidence():
    result = evaluate(
        device_links=[device(0.20)],
        privacy_flags={"webkit_fingerprinting_protections", "canvas_blocked"},
    )
    privacy_ev = next(e for e in result.evidence if e.evidence_type == "privacy_protection_context")
    assert privacy_ev.confidence == 0.0
    assert privacy_ev.strength == "none"
    assert result.decision != DECISION_STRONG_ALT_EVIDENCE


def test_account_characteristics_are_supporting_not_independent_proof():
    name_only = evaluate(name_similarity={900: 0.95})
    assert name_only.decision == DECISION_SUSPICIOUS
    assert name_only.requires_block is False
    assert any(e.evidence_type == "account_name_similarity" for e in name_only.evidence)

    context_only = evaluate(
        account_age_days=2,
        default_avatar=True,
        repeated_attempts=6,
        prior_blocks=1,
        prior_bans=1,
    )
    assert context_only.decision == DECISION_LOW_RISK
    assert context_only.has_relation is False
    assert context_only.account_risk <= 20
    assert any(e.evidence_type == "account_age_pattern" for e in context_only.evidence)


def test_decision_thresholds_and_similarity_constants_are_configurable():
    strict = AntiAltConfig(strong_threshold=0.80)
    lenient = AntiAltConfig(strong_threshold=0.70)
    inp = CorrelationInput(
        now=NOW,
        device_links=[device(0.60)],
        network_links=[network("exact_ip")],
    )
    result_strict = evaluate_correlation(inp, strict)
    result_lenient = evaluate_correlation(inp, lenient)
    assert result_strict.decision == DECISION_HIGH_RISK
    assert result_lenient.decision == DECISION_STRONG_ALT_EVIDENCE
    assert SimilarityConfig(common_factor=0.05).common_factor == 0.05


def test_correlated_signals_share_group_caps_and_are_not_double_counted():
    def observation(include_viewport: bool):
        signals = {
            "screen_profile": SignalValue(digest="screen", common=False, category="device"),
            "pixel_ratio": SignalValue(digest="ratio", common=False, category="device"),
            "device_class": SignalValue(digest="class", common=False, category="device"),
        }
        if include_viewport:
            signals["session_viewport"] = SignalValue(digest="viewport", common=True, category="session")
        return FingerprintObservation(
            discord_id=1,
            algorithm_version="3",
            signals=signals,
            observed_at=NOW,
            expires_at=NOW + dt.timedelta(days=30),
        )

    full = compare_fingerprints(observation(True), observation(True))
    without = compare_fingerprints(observation(False), observation(False))
    # The screen group cap is already reached, so the correlated viewport adds zero.
    assert abs(full.confidence - without.confidence) < 1e-9
    details = [e.to_dict() for e in evaluate(device_links=[device(0.60)]).evidence]
    required = {
        "evidence_type",
        "source",
        "confidence",
        "reliability",
        "observed_at",
        "related_account_id",
        "fingerprint_version",
        "historical",
        "conflicts",
    }
    assert required <= set(details[0].keys())
