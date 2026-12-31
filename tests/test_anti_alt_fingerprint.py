from __future__ import annotations

import datetime as dt
import json

import pytest

from vouch.anti_alt.fingerprint import (
    CURRENT_FINGERPRINT_VERSION,
    RELIABILITY_LOW,
    RELIABILITY_VERY_LOW,
    SIGNAL_CATEGORIES,
    SIGNAL_SPECS,
    build_fingerprint_observation,
    derive_fingerprint_hashes,
    parse_fingerprint_payload,
)
from vouch.anti_alt.similarity import (
    SimilarityConfig,
    compare_fingerprints,
    evaluate_history,
    freshness_decay,
)

UTC = dt.timezone.utc
PEPPER = "anti-alt-test-pepper-0123456789abcdef"
NOW = dt.datetime(2026, 6, 1, 12, 0, tzinfo=UTC)

UA_IPHONE = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"
)
UA_IPHONE_OS_UPDATE = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
)
UA_IPHONE_BROWSER_UPDATE = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1"
)
UA_DESKTOP = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) " "Chrome/126.0.0.0 Safari/537.36"
UA_DESKTOP_OLD_BROWSER = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) " "Chrome/125.0.0.0 Safari/537.36"
)
UA_WINDOWS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) " "Chrome/126.0.0.0 Safari/537.36"
)
UA_WINDOWS_OS_UPDATE = (
    "Mozilla/5.0 (Windows NT 11.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) " "Chrome/126.0.0.0 Safari/537.36"
)


def iphone_payload(**overrides):
    payload = {
        "version": "3",
        "browser": {
            "platform": "iPhone",
            "languages": ["en-US"],
            "timezone": "America/New_York",
        },
        "device": {
            "screen": "390x844",
            "pixel_ratio": 3,
            "color_depth": 32,
            "hardware_concurrency": 6,
            "device_memory": 0,
            "max_touch_points": 5,
            "orientation": "portrait",
        },
        "rendering": {
            "canvas_hash": "a" * 64,
            "webgl_hash": "b" * 64,
            "webgl_renderer": "Apple GPU",
            "canvas_available": True,
            "webgl_available": True,
        },
        "session": {
            "viewport": "390x664",
            "timezone": "America/New_York",
            "languages": ["en-US"],
            "touch_points": 5,
        },
        "privacy": {"protections": ["safari"]},
        "automation": {"webdriver": False, "headless": False},
    }
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(payload.get(key), dict):
            payload[key] = {**payload[key], **value}
        else:
            payload[key] = value
    return payload


def desktop_payload(**overrides):
    payload = {
        "version": "3",
        "browser": {
            "platform": "Linux x86_64",
            "languages": ["xx-rare"],
            "timezone": "Asia/Kathmandu",
        },
        "device": {
            "screen": "1512x982",
            "pixel_ratio": 1.25,
            "color_depth": 30,
            "hardware_concurrency": 10,
            "device_memory": 32,
            "max_touch_points": 7,
            "orientation": "landscape",
        },
        "rendering": {
            "canvas_hash": "c" * 64,
            "webgl_hash": "d" * 64,
            "webgl_renderer": "Unusual GPU 9000",
            "canvas_available": True,
            "webgl_available": True,
        },
        "session": {
            "viewport": "1512x900",
            "timezone": "Asia/Kathmandu",
            "languages": ["xx-rare"],
            "touch_points": 7,
        },
        "privacy": {"protections": []},
        "automation": {"webdriver": False, "headless": False},
    }
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(payload.get(key), dict):
            payload[key] = {**payload[key], **value}
        else:
            payload[key] = value
    return payload


def make_obs(payload, *, ua=UA_IPHONE, discord_id=1, observed_at=NOW, ttl_days=90, pepper=PEPPER):
    parsed = parse_fingerprint_payload(
        payload,
        user_agent=ua,
        accept_language="en-US",
        timezone=None,
        fingerprint_version="3",
    )
    return build_fingerprint_observation(
        pepper,
        parsed,
        discord_id=discord_id,
        observed_at=observed_at,
        expires_at=observed_at + dt.timedelta(days=ttl_days),
    ), parsed


def test_signal_taxonomy_has_categories_reliability_and_common_values():
    assert SIGNAL_CATEGORIES == ("browser", "device", "rendering", "network", "session")
    assert SIGNAL_SPECS["canvas_digest"].category == "rendering"
    assert SIGNAL_SPECS["canvas_digest"].privacy_sensitive is True
    assert SIGNAL_SPECS["canvas_digest"].reliability_level == RELIABILITY_LOW
    assert SIGNAL_SPECS["color_depth"].reliability_level == RELIABILITY_VERY_LOW
    assert SIGNAL_SPECS["screen_profile"].common_values
    assert SIGNAL_SPECS["screen_profile"].category == "device"
    assert all(spec.category != "network" for spec in SIGNAL_SPECS.values())


def test_separate_browser_device_and_session_identifiers_and_no_raw_storage():
    parsed = parse_fingerprint_payload(desktop_payload(), user_agent=UA_DESKTOP, fingerprint_version="3")
    assert parsed.valid and parsed.weighted and parsed.version == CURRENT_FINGERPRINT_VERSION
    derived = derive_fingerprint_hashes(PEPPER, parsed)
    assert derived["browser_hash"] != derived["device_hash"]
    assert derived["device_hash"] != derived["session_hash"]
    assert len(derived["browser_hash"]) == 64
    observation, _ = make_obs(desktop_payload(), ua=UA_DESKTOP)
    stored = json.dumps(observation.to_row(), default=str)
    for raw in ("1512x982", "xx-rare", "Asia/Kathmandu", "Unusual GPU 9000", "c" * 64):
        assert raw.lower() not in stored.lower()
    # Different server secret produces different digests.
    other, _ = make_obs(desktop_payload(), ua=UA_DESKTOP, pepper="different-pepper-value-1234567890")
    assert other.device_hash != observation.device_hash
    assert other.signals["screen_profile"].digest != observation.signals["screen_profile"].digest


def test_unrelated_iphones_with_identical_browser_characteristics_are_not_strong():
    first, _ = make_obs(iphone_payload(), ua=UA_IPHONE, discord_id=1)
    second, _ = make_obs(iphone_payload(), ua=UA_IPHONE, discord_id=2)
    result = compare_fingerprints(first, second, SimilarityConfig())
    assert result.confidence < SimilarityConfig().weak_threshold
    assert result.strength in ("negligible", "weak")
    assert "screen_profile" in result.matched_signals
    assert "screen_profile" in result.common_matches


def test_two_identical_iphone_models_same_browser_do_not_establish_device_identity():
    # Different model resolutions can still both be common model values.
    first, _ = make_obs(iphone_payload(device={"screen": "390x844"}), ua=UA_IPHONE, discord_id=1)
    second, _ = make_obs(
        iphone_payload(device={"screen": "393x852"}, session={"viewport": "393x664"}),
        ua=UA_IPHONE,
        discord_id=2,
    )
    result = compare_fingerprints(first, second)
    assert result.confidence < SimilarityConfig().weak_threshold
    assert result.conflicts is True  # screen change is a contradiction, not strong identity


def test_different_screen_configuration_reduces_confidence_and_is_not_strong():
    same, _ = make_obs(desktop_payload(), ua=UA_DESKTOP, discord_id=1)
    alike, _ = make_obs(desktop_payload(), ua=UA_DESKTOP, discord_id=2)
    changed, _ = make_obs(
        desktop_payload(device={"screen": "1366x768", "pixel_ratio": 1}),
        ua=UA_DESKTOP,
        discord_id=3,
    )
    same_result = compare_fingerprints(same, alike)
    diff_result = compare_fingerprints(same, changed)
    assert diff_result.confidence < same_result.confidence
    assert diff_result.confidence < SimilarityConfig().strong_threshold
    assert "screen_profile" in diff_result.contradictions


def test_same_device_across_browser_update_keeps_correlation():
    before, _ = make_obs(desktop_payload(), ua=UA_DESKTOP, discord_id=1)
    after, _ = make_obs(desktop_payload(), ua=UA_DESKTOP_OLD_BROWSER, discord_id=2)
    result = compare_fingerprints(before, after)
    assert result.confidence >= SimilarityConfig().moderate_threshold
    assert result.contradictions == []  # browser version is mutable
    assert "screen_profile" in result.matched_signals
    assert "os_family" in result.matched_signals


def test_same_device_across_os_update_keeps_correlation():
    before, _ = make_obs(
        desktop_payload(
            browser={"platform": "Win32"},
            device={"screen": "1920x1080", "pixel_ratio": 1, "max_touch_points": 0},
        ),
        ua=UA_WINDOWS,
        discord_id=1,
    )
    after, _ = make_obs(
        desktop_payload(
            browser={"platform": "Win32"},
            device={"screen": "1920x1080", "pixel_ratio": 1, "max_touch_points": 0},
        ),
        ua=UA_WINDOWS_OS_UPDATE,
        discord_id=2,
    )
    result = compare_fingerprints(before, after)
    assert result.contradictions == []
    assert "os_family" in result.matched_signals
    # Common desktop values reduce confidence, but the update does not add a conflict.
    assert result.confidence <= SimilarityConfig().strong_threshold


def test_safari_privacy_protections_reduce_rendering_contribution():
    base, _ = make_obs(desktop_payload(privacy={"protections": []}), ua=UA_DESKTOP)
    protected_payload = desktop_payload(privacy={"protections": ["safari"]})
    protected, parsed = make_obs(protected_payload, ua=UA_DESKTOP)
    assert "webkit_fingerprinting_protections" in parsed.privacy_flags
    unprotected_other, _ = make_obs(desktop_payload(privacy={"protections": []}), ua=UA_DESKTOP, discord_id=2)
    protected_other, _ = make_obs(protected_payload, ua=UA_DESKTOP, discord_id=3)
    full = compare_fingerprints(base, unprotected_other)
    reduced = compare_fingerprints(protected, protected_other)
    assert reduced.confidence < full.confidence
    assert reduced.privacy_protected is True
    assert "privacy_protected" in " ".join(reduced.uncertainty)


def test_missing_canvas_and_webgl_are_not_fabricated():
    payload = desktop_payload(
        rendering={
            "canvas_hash": "",
            "webgl_hash": "",
            "webgl_renderer": "",
            "canvas_available": False,
            "webgl_available": False,
        }
    )
    parsed = parse_fingerprint_payload(payload, user_agent=UA_DESKTOP, fingerprint_version="3")
    assert "canvas_blocked" in parsed.privacy_flags
    assert "webgl_blocked" in parsed.privacy_flags
    assert "canvas_digest" not in parsed.signals
    assert "webgl_digest" not in parsed.signals
    first, _ = make_obs(payload, ua=UA_DESKTOP, discord_id=1)
    second, _ = make_obs(payload, ua=UA_DESKTOP, discord_id=2)
    result = compare_fingerprints(first, second)
    assert "canvas_digest" not in result.matched_signals
    assert "webgl_digest" not in result.matched_signals
    assert result.confidence < SimilarityConfig().strong_threshold


def test_spoofed_user_agent_is_flagged_as_uncertainty_not_proof():
    spoofed = iphone_payload(
        browser={
            "browser_family": "safari",
            "os_family": "ios",
            "platform": "iPhone",
            "languages": ["en-US"],
        },
        automation={"webdriver": True, "headless": False},
    )
    parsed = parse_fingerprint_payload(
        spoofed,
        user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0.0.0 Safari/537.36",
        fingerprint_version="3",
    )
    assert "ua_mismatch" in parsed.anomalies
    assert "platform_mismatch" in parsed.anomalies
    assert "webdriver" in parsed.automation_flags
    assert parsed.signals["browser_family"] == "chrome"
    assert parsed.signals["os_family"] == "windows"
    assert parsed.signals["device_class"] == "desktop"
    obs, _ = make_obs(spoofed, ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0.0.0 Safari/537.36")
    # Manipulation/manipulation flags are recorded, not turned into identity.
    assert obs.automation_flags
    other, _ = make_obs(iphone_payload(), ua=UA_IPHONE, discord_id=2)
    result = compare_fingerprints(obs, other)
    assert result.conflicts is True
    assert result.confidence < SimilarityConfig().strong_threshold


def test_missing_fingerprint_fields_produce_no_confidence():
    for payload in ({}, {"version": "3"}, {"version": "3", "device": {}}):
        parsed = parse_fingerprint_payload(payload, user_agent="", fingerprint_version="3")
        assert parsed.present is True
        assert parsed.valid is True
        first = build_fingerprint_observation(PEPPER, parsed, discord_id=1, observed_at=NOW, expires_at=NOW)
        second = build_fingerprint_observation(PEPPER, parsed, discord_id=2, observed_at=NOW, expires_at=NOW)
        result = compare_fingerprints(first, second)
        assert result.matched_signals == []
        assert result.confidence == 0.0
        if payload.get("version") == "3":
            assert result.strength == "negligible"
        else:
            assert result.strength in ("none", "negligible")


def test_fingerprint_algorithm_version_changes_are_not_silently_mixed():
    # v3 observation vs v2 observation with identical values is incompatible.
    v3, _ = make_obs(desktop_payload(), ua=UA_DESKTOP, discord_id=1)
    v2_parsed = parse_fingerprint_payload(
        {**desktop_payload(), "version": "2"}, user_agent=UA_DESKTOP, fingerprint_version="2"
    )
    v2 = build_fingerprint_observation(
        PEPPER, v2_parsed, discord_id=2, observed_at=NOW, expires_at=NOW + dt.timedelta(days=90)
    )
    assert v2.algorithm_version == "2"
    result = compare_fingerprints(v3, v2)
    assert result.version_compatible is False
    assert result.confidence == 0.0
    assert result.reason == "fingerprint_version_mismatch"
    history = evaluate_history(v3, [v2], now=NOW)
    assert history.matches == []
    assert history.version_mismatches == 1
    assert 2 in history.version_mismatch_accounts

    # Unknown version is invalid and not used for weighted comparison.
    invalid = parse_fingerprint_payload(
        {**desktop_payload(), "version": "999"}, user_agent=UA_DESKTOP, fingerprint_version="999"
    )
    assert invalid.valid is False
    assert invalid.weighted is False
    assert "invalid_fingerprint_version" in invalid.anomalies


def test_history_decay_and_expired_observations_do_not_dominate():
    current, _ = make_obs(desktop_payload(), ua=UA_DESKTOP, discord_id=1, observed_at=NOW)
    fresh, _ = make_obs(
        desktop_payload(),
        ua=UA_DESKTOP,
        discord_id=2,
        observed_at=NOW - dt.timedelta(days=1),
    )
    old, _ = make_obs(
        desktop_payload(),
        ua=UA_DESKTOP,
        discord_id=3,
        observed_at=NOW - dt.timedelta(days=80),
    )
    expired, _ = make_obs(
        desktop_payload(),
        ua=UA_DESKTOP,
        discord_id=4,
        observed_at=NOW - dt.timedelta(days=100),
        ttl_days=90,
    )
    assert freshness_decay(NOW - dt.timedelta(days=80), NOW, 45, 90) < 0.35
    summary = evaluate_history(current, [fresh, old, expired], now=NOW)
    assert summary.expired >= 1
    by_id = {m.related_account_id: m for m in summary.matches}
    assert 4 not in by_id  # expired ignored
    assert by_id[2].best_confidence > by_id[3].best_confidence  # stale decayed
    assert by_id[3].historical is True


def test_history_conflicts_come_from_the_best_matching_observation_only():
    current, _ = make_obs(desktop_payload(), ua=UA_DESKTOP, discord_id=1, observed_at=NOW)
    changed, _ = make_obs(
        desktop_payload(device={"screen": "1366x768"}),
        ua=UA_DESKTOP,
        discord_id=2,
        observed_at=NOW - dt.timedelta(hours=2),
    )
    matching, _ = make_obs(
        desktop_payload(),
        ua=UA_DESKTOP,
        discord_id=2,
        observed_at=NOW - dt.timedelta(hours=1),
    )
    for observations in ([changed, matching], [matching, changed]):
        summary = evaluate_history(current, observations, now=NOW)
        match = next(m for m in summary.matches if m.related_account_id == 2)
        assert match.conflicts is False
        assert match.contradictions == []
        assert "screen_profile" in match.matched_signals
        assert "screen_profile" not in match.contradictions


def test_history_uses_the_best_decayed_match_not_an_old_conflicting_snapshot():
    current, _ = make_obs(desktop_payload(), ua=UA_DESKTOP, discord_id=1, observed_at=NOW)
    # Fresh observation has fewer matching signals but no conflict.
    fresh_payload = desktop_payload(rendering={"canvas_hash": "", "webgl_hash": "", "canvas_available": False, "webgl_available": False})
    fresh, _ = make_obs(
        fresh_payload,
        ua=UA_DESKTOP,
        discord_id=2,
        observed_at=NOW - dt.timedelta(hours=1),
    )
    # Old observation matches more raw signals but has a screen conflict and
    # is heavily decayed by age.
    old_conflicting, _ = make_obs(
        desktop_payload(device={"pixel_ratio": 1}),
        ua=UA_DESKTOP,
        discord_id=2,
        observed_at=NOW - dt.timedelta(days=89),
    )
    summary = evaluate_history(current, [old_conflicting, fresh], now=NOW)
    match = next(m for m in summary.matches if m.related_account_id == 2)
    assert match.conflicts is False
    assert match.contradictions == []


def test_missing_server_secret_fails_closed():
    parsed = parse_fingerprint_payload(desktop_payload(), user_agent=UA_DESKTOP, fingerprint_version="3")
    with pytest.raises(ValueError):
        derive_fingerprint_hashes("", parsed)
    with pytest.raises(ValueError):
        build_fingerprint_observation("", parsed)
