from __future__ import annotations

from vouch.scoring import (
    ACCOUNT_AGE_LT_7D,
    ACCOUNT_AGE_LT_30D,
    DEFAULT_AVATAR,
    DEFAULT_BLOCK_AT,
    DEFAULT_REVIEW_AT,
    DEFAULT_WEIGHTS,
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
    JOIN_BURST_INVITE,
    NAME_SIMILARITY_BANNED,
    SIGNAL_LABELS,
    SUBNET_MATCH_BANNED,
    SUBNET_MATCH_VERIFIED,
    TIMEZONE_MISMATCH,
    VERDICT_BLOCK,
    VERDICT_PASS,
    VERDICT_REVIEW,
    CheckContext,
    best_name_match,
    clean_percentage,
    decide_verdict,
    jaro_winkler,
    levenshtein_ratio,
    merged_weights,
    name_similarity,
    normalize_name,
    score_context,
    timezone_mismatch,
)


def baseline(**overrides) -> CheckContext:
    data = dict(
        ip_hash="ip",
        subnet_hash="sub",
        fingerprint_hash="fp",
        username="newmember",
        account_age_days=400,
        default_avatar=False,
        invite_code="abc",
        browser_timezone="America/New_York",
        ip_timezone="America/New_York",
        ip_country="US",
        flags=set(),
    )
    data.update(overrides)
    return CheckContext(**data)


def test_default_weights_match_brief():
    assert DEFAULT_WEIGHTS == {
        IP_MATCH_BANNED: 60,
        FINGERPRINT_MATCH_BANNED: 45,
        SUBNET_MATCH_BANNED: 30,
        IP_MATCH_VERIFIED: 25,
        FINGERPRINT_MATCH_VERIFIED: 25,
        SUBNET_MATCH_VERIFIED: 10,
        IP_MATCH_PENDING: 20,
        FINGERPRINT_MATCH_PENDING: 25,
        NAME_SIMILARITY_BANNED: 20,
        IP_TOR: 50,
        IP_PROXY: 30,
        IP_VPN: 25,
        IP_HOSTING: 15,
        IP_MULTI_ACCOUNT: 25,
        ACCOUNT_AGE_LT_7D: 15,
        ACCOUNT_AGE_LT_30D: 8,
        DEFAULT_AVATAR: 10,
        JOIN_BURST_INVITE: 15,
        TIMEZONE_MISMATCH: 10,
    }
    assert set(DEFAULT_WEIGHTS) == set(SIGNAL_LABELS)
    assert DEFAULT_REVIEW_AT == 25 and DEFAULT_BLOCK_AT == 55


def test_clean_member_passes_with_100():
    result = score_context(baseline())
    assert result.points == 0
    assert result.clean_pct == 100
    assert result.verdict == VERDICT_PASS
    assert result.hits == []
    assert result.retryable_vpn is False


def test_threshold_boundaries():
    assert decide_verdict(0) == VERDICT_PASS
    assert decide_verdict(24) == VERDICT_PASS
    assert decide_verdict(25) == VERDICT_REVIEW
    assert decide_verdict(54) == VERDICT_REVIEW
    assert decide_verdict(55) == VERDICT_BLOCK
    assert decide_verdict(200) == VERDICT_BLOCK
    # Custom per-guild thresholds
    assert decide_verdict(25, review_at=30, block_at=80) == VERDICT_PASS
    assert decide_verdict(35, review_at=30, block_at=80) == VERDICT_REVIEW
    assert decide_verdict(80, review_at=30, block_at=80) == VERDICT_BLOCK


def test_clean_percentage_clamps():
    assert clean_percentage(0) == 100
    assert clean_percentage(25) == 75
    assert clean_percentage(54) == 46
    assert clean_percentage(130) == 0
    assert clean_percentage(-10) == 100


def test_age_signals():
    fresh = score_context(baseline(account_age_days=2))
    assert fresh.fired == [ACCOUNT_AGE_LT_7D]
    assert fresh.points == 15
    young = score_context(baseline(account_age_days=20))
    assert young.fired == [ACCOUNT_AGE_LT_30D]
    assert young.points == 8
    # 30 days is not "under 30"
    assert score_context(baseline(account_age_days=30)).points == 0


def test_network_flags():
    tor = score_context(baseline(flags={"tor"}))
    assert tor.fired == [IP_TOR] and tor.points == 50 and tor.verdict == VERDICT_BLOCK
    assert tor.retryable_vpn is False and tor.prohibited_network is True
    proxy = score_context(baseline(flags={"proxy"}))
    assert proxy.fired == [IP_PROXY] and proxy.points == 30 and proxy.verdict == VERDICT_BLOCK
    assert proxy.prohibited_network is True
    vpn = score_context(baseline(flags={"vpn"}))
    assert vpn.fired == [IP_VPN] and vpn.points == 25 and vpn.verdict == VERDICT_BLOCK
    assert vpn.prohibited_network is True
    hosting = score_context(baseline(flags={"hosting"}))
    assert hosting.fired == [IP_HOSTING] and hosting.points == 15 and hosting.verdict == VERDICT_PASS
    assert hosting.prohibited_network is False
    tor_ip = score_context(baseline(flags={"tor", "hosting"}))
    assert tor_ip.points == 65 and tor_ip.verdict == VERDICT_BLOCK
    assert tor_ip.retryable_vpn is False and tor_ip.prohibited_network is True


def test_hash_match_signals():
    ctx = baseline(
        banned_ip_match=True,
        banned_fingerprint_match=True,
        banned_subnet_match=True,
    )
    result = score_context(ctx)
    assert result.fired == [IP_MATCH_BANNED, FINGERPRINT_MATCH_BANNED, SUBNET_MATCH_BANNED]
    assert result.points == 60 + 45 + 30
    assert result.verdict == VERDICT_BLOCK
    assert result.retryable_vpn is False

    verified = score_context(baseline(verified_ip_match=True))
    assert verified.points == 25 and verified.verdict == VERDICT_REVIEW
    verified_fp = score_context(baseline(verified_fingerprint_match=True))
    assert verified_fp.points == 25 and verified_fp.verdict == VERDICT_REVIEW
    verified_subnet = score_context(baseline(verified_subnet_match=True))
    assert verified_subnet.points == 10 and verified_subnet.verdict == VERDICT_PASS
    pending_ip = score_context(baseline(ip_match_pending=True))
    assert pending_ip.points == 20 and pending_ip.verdict == VERDICT_PASS
    pending_fp = score_context(baseline(fingerprint_match_pending=True))
    assert pending_fp.points == 25 and pending_fp.verdict == VERDICT_REVIEW


def test_prohibited_connections_are_always_blocked():
    # Block from a banned hash match alone: not a prohibited connection.
    hard = score_context(baseline(banned_ip_match=True))
    assert hard.verdict == VERDICT_BLOCK and hard.retryable_vpn is False
    assert hard.prohibited_network is False
    # Any confirmed VPN, proxy or Tor flag is blocked immediately.
    for flag in ("vpn", "proxy", "tor"):
        result = score_context(baseline(flags={flag}))
        assert result.verdict == VERDICT_BLOCK
        assert result.retryable_vpn is False
        assert result.prohibited_network is True
        assert result.prohibited_flags == [flag]
    # Even with thresholds set very high, a confirmed connection is blocked.
    override = score_context(baseline(flags={"vpn"}), review_at=500, block_at=1000)
    assert override.verdict == VERDICT_BLOCK and override.prohibited_network is True
    # Hosting on its own is not a prohibited connection.
    hosting = score_context(baseline(flags={"hosting"}))
    assert hosting.prohibited_network is False


def test_name_similarity_handles_leetspeak_and_case():
    assert normalize_name("C00l_N4me!") == "coolname"
    assert name_similarity("C00l_N4me", "CoolName") > 0.85
    assert name_similarity("xX_alt_master_Xx", "alt master") > 0.85
    assert name_similarity("zzzzqqqq", "CoolName") < 0.3
    score, matched = best_name_match("C00l_N4me", ["Other", "CoolName"])
    assert score > 0.85 and matched == "CoolName"
    assert best_name_match("nobody", ["CoolName"]) == (0.0, "")


def test_name_similarity_signal():
    result = score_context(baseline(username="c00lname", banned_names=["CoolName"]))
    assert result.fired == [NAME_SIMILARITY_BANNED]
    assert result.points == 20
    # A dissimilar banned name does not fire
    assert score_context(baseline(username="completely_new", banned_names=["CoolName"])).points == 0
    # Display names are checked too (alts often reuse the display name).
    display = score_context(baseline(username="totally_new", display_name="CoolName Alt", banned_names=["CoolName"]))
    assert display.fired == [NAME_SIMILARITY_BANNED]


def test_jaro_winkler_and_levenshtein():
    assert jaro_winkler("martha", "marhta") > 0.9
    assert levenshtein_ratio("kitten", "sitting") > 0.5
    assert jaro_winkler("", "abc") == 0.0
    assert levenshtein_ratio("", "") == 1.0


def test_cluster_join_burst_timezone_signals():
    cluster = score_context(baseline(recent_ip_accounts=3))
    assert cluster.fired == [IP_MULTI_ACCOUNT] and cluster.points == 25
    assert score_context(baseline(recent_ip_accounts=2)).points == 0

    burst = score_context(baseline(recent_invite_joins=5))
    assert burst.fired == [JOIN_BURST_INVITE] and burst.points == 15
    assert score_context(baseline(recent_invite_joins=4)).points == 0

    mismatch = score_context(
        baseline(browser_timezone="Europe/Berlin", ip_country="US", ip_timezone="America/New_York")
    )
    assert mismatch.fired == [TIMEZONE_MISMATCH] and mismatch.points == 10


def test_timezone_mismatch_helper():
    assert timezone_mismatch("America/New_York", "US", "America/New_York") is False
    assert timezone_mismatch("Europe/Berlin", "US", "America/New_York") is True
    assert timezone_mismatch("Europe/Berlin", "DE", "Europe/Berlin") is False
    assert timezone_mismatch("Asia/Tokyo", "DE", "Europe/Berlin") is True
    # Unknown browser timezone falls back to the IP timezone name
    assert timezone_mismatch("Mars/Olympus", "US", "America/New_York") is True
    assert timezone_mismatch("Mars/Olympus", "US", "Mars/Olympus") is False
    # No browser timezone means no signal
    assert timezone_mismatch(None, "US", "America/New_York") is False
    # Legacy aliases resolve to the same country
    assert timezone_mismatch("Asia/Calcutta", "IN", "Asia/Kolkata") is False


def test_every_signal_fires_and_sums():
    ctx = baseline(
        username="c00lname",
        account_age_days=1,
        default_avatar=True,
        browser_timezone="Europe/Berlin",
        ip_country="US",
        flags={"tor", "proxy", "vpn", "hosting"},
        banned_ip_match=True,
        banned_fingerprint_match=True,
        banned_subnet_match=True,
        verified_ip_match=True,
        verified_fingerprint_match=True,
        verified_subnet_match=True,
        ip_match_pending=True,
        fingerprint_match_pending=True,
        banned_names=["CoolName"],
        recent_ip_accounts=5,
        recent_invite_joins=6,
    )
    result = score_context(ctx)
    # An account under 7 days old gets only the age<7 signal, not age<30 too.
    expected = set(DEFAULT_WEIGHTS) - {ACCOUNT_AGE_LT_30D}
    assert set(result.fired) == expected
    assert result.points == sum(DEFAULT_WEIGHTS[k] for k in expected)
    assert result.clean_pct == 0
    assert result.verdict == VERDICT_BLOCK


def test_weights_are_configurable_per_guild():
    ctx = baseline(flags={"vpn"})
    assert score_context(ctx, weights={IP_VPN: 60}).verdict == VERDICT_BLOCK
    assert score_context(ctx, weights={IP_VPN: 0}).points == 0
    # Unknown keys are ignored, invalid values fall back to defaults
    merged = merged_weights({"ip_vpn": 10, "bogus": 99, "ip_proxy": "bad"})
    assert merged[IP_VPN] == 10
    assert merged[IP_PROXY] == 30
    assert "bogus" not in merged
    assert set(merged) == set(DEFAULT_WEIGHTS)


def test_custom_thresholds_in_score_context():
    ctx = baseline(verified_ip_match=True)  # 25 points
    assert score_context(ctx, review_at=30, block_at=60).verdict == VERDICT_PASS
    assert score_context(ctx, review_at=20, block_at=25).verdict == VERDICT_BLOCK
