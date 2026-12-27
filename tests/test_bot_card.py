from __future__ import annotations

from vouch.bot.bot import build_card_embed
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
