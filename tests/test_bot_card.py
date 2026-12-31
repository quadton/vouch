from __future__ import annotations

from vouch.bot.bot import build_card_embed
from vouch.models import effective_clean_pct
from vouch.web.app import templates


def full_card() -> dict:
    return {
        "verdict": "review",
        "status": "review",
        "username": "tester",
        "discord_id": 42,
        "clean_pct": 80,
        "points": 20,
        "account_age_days": 12.5,
        "avatar_status": "default",
        "join_method": "invite",
        "invite_code": "abc",
        "ip_country": "US",
        "ip_city": "Ashburn",
        "ip_flags": ["hosting", "vpn"],
        "ip_asn": "AS64500 Example Hosting",
        "ip_organization": "Example ISP",
        "signals": [{"label": "Datacenter IP", "points": 20}],
        "linked_accounts": [{"discord_id": 99, "relation": "shares IP", "status": "banned"}],
        "review_reason": "Check this account",
    }


def test_card_embed_hides_ip_fields_and_keeps_signals():
    embed = build_card_embed(full_card())
    names = [field.name for field in embed.fields]
    assert names == [
        "Discord ID",
        "Clean",
        "Account age",
        "Avatar",
        "Join",
        "Signals",
        "Linked accounts",
    ]
    assert "IP location" not in names
    assert "IP flags" not in names
    assert "Network" not in names
    signals = next(field for field in embed.fields if field.name == "Signals")
    assert "Datacenter IP" in signals.value
    assert "80%" in next(field for field in embed.fields if field.name == "Clean").value


def test_web_card_template_hides_ip_fields_and_keeps_signals():
    card = full_card()
    html = templates.env.get_template("_card.html").render(
        item={"card": card, "status": "review", "verdict": "review", "clean_pct": 80, "points": 20}
    )
    assert "IP location" not in html
    assert "IP flags" not in html
    assert "<dt>Network</dt>" not in html
    assert "AS64500" not in html
    assert "Ashburn" not in html
    assert "Datacenter IP" in html


def test_effective_clean_pct_uses_score_only():
    assert effective_clean_pct(100, status="approved") == 100
    assert effective_clean_pct(100, status="blocked", points=0) == 0
    assert effective_clean_pct(100, status="banned", points=0) == 0
    assert effective_clean_pct(100, status="review", points=0) == 100
    assert effective_clean_pct(65, status="review", points=35) == 65
    # Correlation confidence never changes the clean percentage.
    assert effective_clean_pct(100, status="review", points=0, alt_decision="MANUAL_REVIEW", alt_confidence=0.2) == 100
    assert effective_clean_pct(100, status="review", points=0, alt_decision="HIGH_RISK", alt_confidence=0.6) == 100
    assert effective_clean_pct(100, status="approved", alt_decision="HIGH_RISK", alt_confidence=0.6) == 100
    # Old stored values from the removed cap show the real score again.
    assert effective_clean_pct(68, status="review", points=0, alt_confidence=0.32) == 100
    assert effective_clean_pct(39, status="approved", points=0, alt_confidence=0.61) == 100


def test_card_embed_shows_correlation_evidence_for_clean_review():
    card = {
        **full_card(),
        "clean_pct": 68,
        "points": 0,
        "signals": [],
        "linked_accounts": [],
        "alt_decision": "MANUAL_REVIEW",
        "alt_confidence": 0.32,
        "alt_evidence": [
            {
                "evidence_type": "conflicting_device_signals",
                "reason": "contradictory device characteristics reduce correlation confidence",
                "confidence": 0.25,
                "conflicts": True,
                "related_account_id": 99,
            }
        ],
    }
    embed = build_card_embed(card)
    clean = next(field for field in embed.fields if field.name == "Clean")
    assert "100%" in clean.value and "0 points" in clean.value
    evidence = next(field for field in embed.fields if field.name == "Correlation evidence")
    assert "contradictory device characteristics" in evidence.value
    assert "99" in evidence.value


def test_review_cards_show_real_score_and_correlation_evidence():
    template = templates.env.get_template("_card.html")
    blocked = template.render(
        item={"card": {**full_card(), "verdict": "block", "clean_pct": 100}, "status": "blocked", "verdict": "block", "clean_pct": 100, "points": 0}
    )
    assert "0<small>% clean</small>" in blocked
    review = template.render(
        item={"card": {**full_card(), "clean_pct": 100}, "status": "review", "verdict": "review", "clean_pct": 100, "points": 0, "alt_decision": "LOW_RISK", "alt_confidence": 0}
    )
    assert "100<small>% clean</small>" in review
    assert "50<small>% clean</small>" not in review
    with_evidence = template.render(
        item={
            "card": {**full_card(), "clean_pct": 100},
            "status": "review",
            "verdict": "review",
            "clean_pct": 100,
            "points": 0,
            "alt_decision": "MANUAL_REVIEW",
            "alt_confidence": 0.2,
            "alt_evidence": [
                {
                    "evidence_type": "conflicting_device_signals",
                    "reason": "conflicting device evidence needs manual review",
                    "related_account_id": 99,
                    "strength": "weak",
                }
            ],
        }
    )
    assert "100<small>% clean</small>" in with_evidence
    assert "Account correlation evidence" in with_evidence
    assert "conflicting device evidence needs manual review" in with_evidence
