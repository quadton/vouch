from vouch.models import ProfileCard, strip_location_fields
from vouch.web.routes_api import _audit_view, _moderator_view


def test_profile_card_does_not_store_location_fields():
    card = ProfileCard(discord_id=1, username="u").to_dict()
    for field in ("ip_country", "ip_city", "ip_asn", "ip_organization"):
        assert field not in card
    assert card["ip_flags"] == []


def test_moderator_api_views_strip_location_fields():
    card = {
        "ip_country": "US",
        "ip_city": "Ashburn",
        "ip_asn": "AS999 Example",
        "ip_organization": "Example ISP",
        "ip_flags": ["vpn"],
        "points": 25,
    }
    row = {"id": "v1", "ip_hash": "secret", "card": card}
    view = _moderator_view(row)
    assert "ip_hash" not in view
    assert view["card"] == {"ip_flags": ["vpn"], "points": 25}

    audit = _audit_view(
        {"action": "verification.approved", "details": {"card": card, "note": "ok"}}
    )
    assert audit["details"]["card"] == {"ip_flags": ["vpn"], "points": 25}
    assert audit["details"]["note"] == "ok"
    assert strip_location_fields({"ip_city": "X", "ok": 1}) == {"ok": 1}
