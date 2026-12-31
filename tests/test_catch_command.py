from __future__ import annotations

import datetime as dt
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import discord

from tests.fakes import FakeRepo
from tests.test_anti_alt_flow import UA_DESKTOP, desktop_payload, seed_observation
from tests.test_cta_upgrade import make_guild, make_interaction, make_member
from tests.test_verify_flow import GUILD_ID
from vouch.anti_alt.fingerprint import build_fingerprint_observation, parse_fingerprint_payload
from vouch.bot import bot as bot_module
from vouch.crypto import ip_hashes
from vouch.anti_alt.models import NetworkObservation

UTC = dt.timezone.utc


async def _setup_scan(settings, repo: FakeRepo, *, strong: bool = True):
    await repo.ensure_guild(GUILD_ID, "Test Guild")
    await repo.update_guild(GUILD_ID, {"verified_role_id": 7})

    banned_id = 900
    if strong:
        # Banned account on the same device and same network.
        await seed_observation(
            repo,
            settings,
            discord_id=banned_id,
            payload=desktop_payload(),
            ua=UA_DESKTOP,
            ip="203.0.113.50",
            banned=True,
        )
    else:
        await repo.add_banned_account(GUILD_ID, banned_id, "unrelatedname", "", "alt", None)

    target_id = 42
    verification = await repo.create_verification(
        GUILD_ID, target_id, "tester", "Tester", None, "panel", None, 30
    )
    parsed = parse_fingerprint_payload(desktop_payload(), user_agent=UA_DESKTOP, fingerprint_version="3")
    observation = build_fingerprint_observation(
        settings.hash_pepper,
        parsed,
        discord_id=target_id,
        verification_id=verification["id"],
        observed_at=dt.datetime.now(UTC),
        expires_at=dt.datetime.now(UTC) + dt.timedelta(days=90),
    )
    ip_hash, subnet_hash = ip_hashes(settings.hash_pepper, "203.0.113.50" if strong else "198.51.100.9")
    card = {
        "discord_id": target_id,
        "username": "tester",
        "display_name": "Tester",
        "account_age_days": 500.0,
        "avatar_status": "custom",
        "join_method": "panel",
        "points": 0,
        "clean_pct": 100,
        "verdict": "pass",
        "signals": [],
        "linked_accounts": [],
        "alt_decision": "LOW_RISK",
        "alt_confidence": 0.0,
        "alt_evidence": [],
    }
    await repo.update_verification(
        verification["id"],
        {
            "status": "approved",
            "verdict": "pass",
            "points": 0,
            "clean_pct": 100,
            "card": card,
            "ip_hash": ip_hash,
            "subnet_hash": subnet_hash,
            "fingerprint_hash": observation.browser_hash,
            "alt_decision": "LOW_RISK",
        },
    )
    network = NetworkObservation(
        discord_id=target_id,
        verification_id=verification["id"],
        ip_hash=ip_hash,
        subnet_hash=subnet_hash,
        network_type="",
        observed_at=dt.datetime.now(UTC),
        expires_at=dt.datetime.now(UTC) + dt.timedelta(days=90),
    )
    await repo.record_anti_alt_result(
        guild_id=GUILD_ID,
        discord_id=target_id,
        verification_id=verification["id"],
        fingerprint_observation=observation,
        network_observation=network,
        relationships=[],
        decision="LOW_RISK",
        correlation_confidence=0.0,
        account_risk=0,
        evidence=[],
    )
    return target_id, verification


async def test_catch_requires_manage_server_and_changes_nothing(settings):
    repo = FakeRepo()
    target_id, verification = await _setup_scan(settings, repo)
    guild = make_guild(GUILD_ID)
    member = make_member(target_id, manage_guild=False)
    client = SimpleNamespace(settings=settings, repo=repo)
    interaction = make_interaction(guild, member, client=client)

    await bot_module.vouch_catch.callback(interaction, member)

    reply = interaction.response.send_message.await_args
    assert reply.kwargs["ephemeral"] is True
    assert "Manage Server" in reply.args[0]
    interaction.followup.send.assert_not_awaited()
    assert bot_module.vouch_catch.default_permissions.manage_guild is True
    assert (await repo.get_verification(verification["id"]))["status"] == "approved"


async def test_catch_without_record_is_ephemeral_error(settings):
    repo = FakeRepo()
    await repo.ensure_guild(GUILD_ID, "Test Guild")
    await repo.update_guild(GUILD_ID, {"verified_role_id": 7})
    guild = make_guild(GUILD_ID)
    admin = make_member(1, manage_guild=True)
    target = make_member(42)
    client = SimpleNamespace(settings=settings, repo=repo)
    interaction = make_interaction(guild, admin, client=client)

    await bot_module.vouch_catch.callback(interaction, target)

    reply = interaction.response.send_message.await_args
    assert reply.kwargs["ephemeral"] is True
    assert "No verification record" in reply.args[0]


async def test_catch_strong_alt_outputs_card_and_extra_info(settings):
    repo = FakeRepo()
    target_id, verification = await _setup_scan(settings, repo, strong=True)
    guild = make_guild(GUILD_ID)
    admin = make_member(1, manage_guild=True)
    target = make_member(target_id)
    target.display_avatar = MagicMock()
    target.display_avatar.replace = MagicMock(
        return_value=MagicMock(read=AsyncMock(return_value=b"not-an-image"))
    )
    client = SimpleNamespace(settings=settings, repo=repo)
    interaction = make_interaction(guild, admin, client=client)

    await bot_module.vouch_catch.callback(interaction, target)

    interaction.response.defer.assert_awaited_once_with(ephemeral=True)
    call = interaction.followup.send.await_args
    embed = call.kwargs["embed"]
    assert call.kwargs["ephemeral"] is True
    assert isinstance(embed, discord.Embed)
    names = [f.name for f in embed.fields]
    assert "Scan result" in names
    assert "Clean" in names
    assert "Signals (from first check)" in names
    assert "Correlation evidence" in names
    assert "Live check link" in names
    assert "Scan notes" in names
    link_field = next(f.value for f in embed.fields if f.name == "Live check link")
    assert "private verification link" in link_field.lower()
    assert not any("/verify/" in f.value for f in embed.fields)
    assert len(repo.tokens) == 1
    token = next(iter(repo.tokens.values()))
    assert token["discord_id"] == target_id and token["join_method"] == "catch"
    result_field = next(f.value for f in embed.fields if f.name == "Scan result")
    assert "Strong alt evidence found" in result_field
    clean_field = next(f.value for f in embed.fields if f.name == "Clean")
    assert "0%" in clean_field
    notes = next(f.value for f in embed.fields if f.name == "Scan notes")
    assert "does not change roles" in notes
    file = call.kwargs["file"]
    assert file.filename == "cta-verification-card.png"
    assert file.fp.read().startswith(b"\x89PNG")
    # Scan is read-only: stored verification stays approved.
    row = await repo.get_verification(verification["id"])
    assert row["status"] == "approved"


async def test_catch_clean_member_stays_clean(settings):
    repo = FakeRepo()
    target_id, verification = await _setup_scan(settings, repo, strong=False)
    guild = make_guild(GUILD_ID)
    admin = make_member(1, manage_guild=True)
    target = make_member(target_id)
    target.display_avatar = MagicMock()
    target.display_avatar.replace = MagicMock(
        return_value=MagicMock(read=AsyncMock(return_value=b"not-an-image"))
    )
    client = SimpleNamespace(settings=settings, repo=repo)
    interaction = make_interaction(guild, admin, client=client)

    await bot_module.vouch_catch.callback(interaction, target)

    embed = interaction.followup.send.await_args.kwargs["embed"]
    result_field = next(f.value for f in embed.fields if f.name == "Scan result")
    assert "No alt evidence found" in result_field
    clean_field = next(f.value for f in embed.fields if f.name == "Clean")
    assert "100%" in clean_field
    assert (await repo.get_verification(verification["id"]))["status"] == "approved"
