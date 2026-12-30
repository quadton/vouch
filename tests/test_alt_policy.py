"""Server-level anti-alt decision policy tests."""

from __future__ import annotations

from tests.conftest import make_settings
from tests.fakes import FakeIntel, FakeOAuth, FakeRepo
from tests.test_anti_alt_flow import (
    UA_DESKTOP,
    UA_IPHONE,
    begin,
    desktop_payload,
    iphone_payload,
    run_structured_check,
    seed_observation,
)
from tests.test_verify_flow import GUILD_ID, OLD_ID
from vouch.web.app import create_app


async def _same_device_high_risk_flow(alt_policy: str):
    settings = make_settings()
    repo = FakeRepo()
    oauth = FakeOAuth()
    app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)
    await repo.ensure_guild(GUILD_ID, "Policy Server")
    await repo.update_guild(GUILD_ID, {"alt_policy": alt_policy})

    client1, csrf1 = await begin(app, repo, oauth, settings, raw="policy-a", uid=OLD_ID + 960, username="devicea")
    first = run_structured_check(client1, csrf1, "8.8.8.8", desktop_payload(), ua=UA_DESKTOP)
    assert first.json()["status"] == "approved"

    client2, csrf2 = await begin(app, repo, oauth, settings, raw="policy-b", uid=OLD_ID + 961, username="deviceb")
    second = run_structured_check(client2, csrf2, "1.1.1.1", desktop_payload(), ua=UA_DESKTOP)
    data = second.json()
    row = await repo.get_verification(data["verification_id"])
    return data, row, repo


async def test_standard_policy_keeps_clean_high_risk_advisory():
    data, row, repo = await _same_device_high_risk_flow("standard")
    assert data["status"] == "approved"
    assert row["alt_decision"] == "HIGH_RISK"


async def test_high_risk_review_policy_holds_high_risk_for_review():
    data, row, repo = await _same_device_high_risk_flow("high_risk_review")
    assert row["alt_decision"] == "HIGH_RISK"
    assert data["status"] == "review"
    assert data["retryable"] is False
    granted = [g["discord_id"] for g in await repo.pending_role_grants()]
    assert granted == [OLD_ID + 960]


async def test_strict_policy_holds_suspicious_shared_subnet_for_review():
    settings = make_settings()
    repo = FakeRepo()
    oauth = FakeOAuth()
    app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)
    await repo.ensure_guild(GUILD_ID, "Strict Server")
    await repo.update_guild(GUILD_ID, {"alt_policy": "strict"})
    banned_id = OLD_ID + 970
    await seed_observation(
        repo,
        settings,
        discord_id=banned_id,
        payload=iphone_payload(),
        ua=UA_IPHONE,
        ip="2001:db8:abcd:1::10",
    )
    client, csrf = await begin(app, repo, oauth, settings, raw="strict-subnet", uid=OLD_ID + 971, username="strictuser")
    data = run_structured_check(client, csrf, "2001:db8:abcd:1::20", desktop_payload(), ua=UA_DESKTOP).json()
    row = await repo.get_verification(data["verification_id"])
    assert row["alt_decision"] == "SUSPICIOUS"
    assert data["status"] == "review"
    assert await repo.pending_role_grants() == []
