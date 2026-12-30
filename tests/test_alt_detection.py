from __future__ import annotations

from vouch.alt_detection import (
    OUTCOME_CLEAN,
    OUTCOME_CONFIRMED_ABUSE,
    OUTCOME_LINKED_VERIFIED,
    OUTCOME_STRONGLY_LINKED_BANNED,
    OUTCOME_SUSPICIOUS,
    AltInput,
    assess_alt,
)
from vouch.scoring import VERDICT_BLOCK, VERDICT_PASS


def test_same_device_different_ip_is_strong_link():
    alt = assess_alt(AltInput(banned_fingerprint=True))
    assert alt.outcome == OUTCOME_STRONGLY_LINKED_BANNED
    assert alt.downgrade_block_to_review is False
    assert any(e["signal"] == "device_matches_banned" and e["strength"] == "strong" for e in alt.evidence)


def test_same_device_and_network_against_banned_is_confirmed_abuse():
    alt = assess_alt(AltInput(banned_fingerprint=True, banned_ip=True, banned_subnet=True, name_similar=True))
    assert alt.outcome == OUTCOME_CONFIRMED_ABUSE


def test_shared_ip_only_is_weak_and_downgraded_to_review():
    alt = assess_alt(AltInput(banned_ip=True, score_verdict=VERDICT_BLOCK))
    assert alt.outcome == OUTCOME_SUSPICIOUS
    assert alt.downgrade_block_to_review is True
    assert any(e["signal"] == "network_matches_banned" and e["strength"] == "medium" for e in alt.evidence)


def test_shared_household_network_with_verified_member_is_linked_not_banned():
    alt = assess_alt(AltInput(verified_ip=True, verified_subnet=True, score_verdict=VERDICT_PASS))
    assert alt.outcome == OUTCOME_LINKED_VERIFIED
    assert alt.downgrade_block_to_review is False


def test_shared_mobile_carrier_ip_never_creates_alt_match():
    alt = assess_alt(
        AltInput(
            banned_ip=True,
            banned_subnet=True,
            verified_ip=True,
            pending_ip=True,
            network_types={"mobile_carrier"},
        )
    )
    assert alt.network_suppressed is True
    assert alt.outcome == OUTCOME_CLEAN
    assert not any(e["signal"].startswith("network_matches") for e in alt.evidence)
    assert alt.downgrade_block_to_review is False


def test_mobile_network_still_never_auto_rejects_even_if_other_score_blocks():
    alt = assess_alt(AltInput(banned_ip=True, network_types={"mobile_carrier"}, score_verdict=VERDICT_BLOCK))
    assert alt.outcome != OUTCOME_STRONGLY_LINKED_BANNED
    assert alt.downgrade_block_to_review is True  # moderator review, never automatic rejection


def test_shared_university_and_public_wifi_networks_are_conservative():
    uni = assess_alt(AltInput(verified_ip=True, network_types={"education_network"}))
    assert uni.outcome == OUTCOME_LINKED_VERIFIED
    assert any(e["signal"] == "network_matches_verified" and e["strength"] == "weak" for e in uni.evidence)
    wifi = assess_alt(AltInput(banned_ip=True, network_types={"public_wifi"}, score_verdict=VERDICT_BLOCK))
    assert wifi.downgrade_block_to_review is True


def test_rotating_ipv6_same_subnet_with_verified_account_is_linked():
    alt = assess_alt(AltInput(verified_subnet=True, score_verdict=VERDICT_PASS))
    assert alt.outcome == OUTCOME_LINKED_VERIFIED


def test_similar_username_alone_is_weak_not_rejection():
    alt = assess_alt(AltInput(name_similar=True, score_verdict=VERDICT_BLOCK))
    assert alt.outcome == OUTCOME_SUSPICIOUS
    assert alt.downgrade_block_to_review is True
    weak = next(e for e in alt.evidence if e["signal"] == "name_similarity")
    assert weak["strength"] == "weak"


def test_new_account_and_default_avatar_are_risk_context_not_proof():
    alt = assess_alt(AltInput(account_age_days=2, default_avatar=True, score_verdict=VERDICT_PASS))
    assert alt.outcome == OUTCOME_CLEAN
    assert any(e["signal"] == "new_account" for e in alt.evidence)


def test_multiple_independent_signals_keep_block_without_device():
    alt = assess_alt(
        AltInput(
            banned_ip=True,
            banned_subnet=True,
            name_similar=True,
            account_age_days=1,
            score_verdict=VERDICT_BLOCK,
        )
    )
    assert alt.downgrade_block_to_review is False
    assert alt.outcome == OUTCOME_SUSPICIOUS


def test_pending_device_match_is_suspicious_review_not_clean():
    alt = assess_alt(AltInput(pending_fingerprint=True))
    assert alt.outcome != OUTCOME_CLEAN
