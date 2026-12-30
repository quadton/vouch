from __future__ import annotations

import datetime as dt
import json
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import discord

from tests.conftest import make_settings
from tests.fakes import FakeIntel, FakeOAuth, FakeRepo
from tests.test_anti_alt_flow import (
    UA_DESKTOP,
    UnavailableProvider,
    begin,
    desktop_payload,
    run_structured_check,
    seed_observation,
)
from tests.test_cta_upgrade import make_guild, make_interaction, make_member
from tests.test_verify_flow import GUILD_ID, OLD_ID, run_check
from vouch.alt_detection import AltInput, assess_alt
from vouch.bot import bot as bot_module
from vouch.crypto import ip_hashes
from vouch.db import Repository
from vouch.intel.service import IntelService
from vouch.logging_system import emit_event
from vouch.scoring import (
    ACCOUNT_AGE_LT_7D,
    IP_HOSTING,
    IP_MATCH_BANNED,
    NAME_SIMILARITY_BANNED,
    SUBNET_MATCH_BANNED,
    VERDICT_BLOCK,
)
from vouch.web.app import create_app

UTC = dt.timezone.utc


def test_approved_card_with_alt_signals_does_not_alert():
    card = {
        "verdict": "pass",
        "signals": [{"key": "ip_match_verified"}],
        "linked_accounts": [{"discord_id": 99, "relation": "shares network"}],
    }
    assert bot_module.card_is_alt_alert(card, "approved") is False
    assert bot_module.card_is_alt_alert(card, "review") is True
    # A provider or score review without alt evidence must not ping alt roles.
    provider_review = {
        "verdict": "review",
        "signals": [],
        "linked_accounts": [],
        "review_reason": "Network intelligence needs review",
    }
    assert bot_module.card_is_alt_alert(provider_review, "review") is False
    assert bot_module.card_is_alt_alert(provider_review, "blocked") is False


async def test_approved_result_with_alt_match_does_not_emit_alt_alert():
    settings = make_settings()
    repo = FakeRepo()
    oauth = FakeOAuth()
    app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)
    await repo.ensure_guild(GUILD_ID, "Test Server")
    await repo.update_guild(GUILD_ID, {"review_threshold": 1000, "block_threshold": 2000, "verified_role_id": 4242})
    shared_ip = "203.0.113.77"
    ip_hash, subnet_hash = ip_hashes(settings.hash_pepper, shared_ip)
    await repo.upsert_hashes(
        GUILD_ID,
        900,
        "existing",
        "00000000-0000-0000-0000-000000000900",
        {"ip": ip_hash, "subnet": subnet_hash},
        "verified",
        dt.datetime.now(UTC) + dt.timedelta(days=90),
    )
    client, csrf = await begin(
        app,
        repo,
        oauth,
        settings,
        raw="approved-alt-token",
        uid=OLD_ID + 1,
        username="cleanuser",
    )
    data = run_check(client, csrf, shared_ip, fp="clean-device").json()
    assert data["status"] == "approved"
    assert not any(e["event_type"] == "security.alt_detected" for e in repo.log_events)


async def test_exempt_member_cannot_bypass_strong_alt_evidence_during_outage():
    settings = make_settings(intel_failure_policy="retry")
    repo = FakeRepo()
    oauth = FakeOAuth()
    app = create_app(
        settings=settings,
        repo=repo,
        intel=IntelService([UnavailableProvider()]),
        oauth=oauth,
    )
    banned_id = OLD_ID + 950
    await seed_observation(
        repo,
        settings,
        discord_id=banned_id,
        payload=desktop_payload(),
        ua=UA_DESKTOP,
        ip="8.8.8.8",
    )
    uid = OLD_ID + 951
    client, csrf = await begin(
        app,
        repo,
        oauth,
        settings,
        raw="exempt-strong",
        uid=uid,
        username="newalt",
    )
    await repo.add_exemption(GUILD_ID, uid, "newalt", "trusted", 1)
    data = run_structured_check(
        client,
        csrf,
        "8.8.8.8",
        desktop_payload(),
        ua=UA_DESKTOP,
    ).json()
    assert data["status"] == "blocked"
    assert data["reason_code"] == "blocked"
    assert await repo.pending_role_grants() == []


async def test_enforcement_actions_retry_after_permission_fix(settings, repo):
    await repo.ensure_guild(100, "Guild")
    await repo.update_guild(100, {"verified_role_id": 7})
    bot = bot_module.VouchBot(settings, repo)
    role = SimpleNamespace(id=7, mention="<@&7>")
    member = MagicMock()
    member.id = 42
    member.roles = []
    member.add_roles = AsyncMock(side_effect=discord.Forbidden(MagicMock(), "missing"))
    member.remove_roles = AsyncMock(side_effect=discord.Forbidden(MagicMock(), "missing"))
    member.send = AsyncMock()
    guild = MagicMock()
    guild.id = 100
    guild.name = "Guild"
    guild.get_role = MagicMock(return_value=role)
    guild.get_member = MagicMock(return_value=member)
    guild.fetch_member = AsyncMock(return_value=member)
    guild.ban = AsyncMock(side_effect=discord.Forbidden(MagicMock(), "missing"))
    bot.get_guild = MagicMock(return_value=guild)

    grant = await repo.create_verification(100, 42, "member", "", None, "panel", None, 30)
    await repo.update_verification(grant["id"], {"status": "approved", "verdict": "pass"})
    await bot.apply_grants()
    assert (await repo.get_verification(grant["id"]))["role_applied_at"] is None
    member.add_roles = AsyncMock()
    await bot.apply_grants()
    assert (await repo.get_verification(grant["id"]))["role_applied_at"] is not None

    banned = await repo.create_verification(100, 43, "alt", "", None, "panel", None, 30)
    await repo.update_verification(banned["id"], {"status": "banned", "verdict": "block"})
    await bot.apply_bans()
    assert (await repo.get_verification(banned["id"]))["ban_applied_at"] is None
    guild.ban = AsyncMock()
    await bot.apply_bans()
    assert (await repo.get_verification(banned["id"]))["ban_applied_at"] is not None

    member.roles = [role]
    repo.flags.append(
        {
            "id": 1,
            "guild_id": 100,
            "discord_id": 42,
            "discord_name": "member",
            "reason": "linked",
            "source_discord_id": 43,
            "created_at": dt.datetime.now(UTC),
            "role_removed_at": None,
            "cleared_at": None,
            "cleared_by": None,
        }
    )
    await bot.apply_flag_role_removals()
    assert repo.flags[0]["role_removed_at"] is None
    member.remove_roles = AsyncMock()
    await bot.apply_flag_role_removals()
    assert repo.flags[0]["role_removed_at"] is not None


def test_block_downgrade_uses_fired_signals():
    non_weak = assess_alt(
        AltInput(
            score_verdict=VERDICT_BLOCK,
            fired={IP_HOSTING, ACCOUNT_AGE_LT_7D},
        )
    )
    assert non_weak.downgrade_block_to_review is False

    weak_only = assess_alt(
        AltInput(
            banned_ip=True,
            score_verdict=VERDICT_BLOCK,
            fired={IP_MATCH_BANNED},
        )
    )
    assert weak_only.downgrade_block_to_review is True

    # Input flags alone must not make a strong combination if those signals did
    # not actually fire in the score.
    flags_without_fired_support = assess_alt(
        AltInput(
            banned_ip=True,
            banned_subnet=True,
            name_similar=True,
            score_verdict=VERDICT_BLOCK,
            fired={IP_MATCH_BANNED},
        )
    )
    assert flags_without_fired_support.downgrade_block_to_review is True

    fired_strong_combo = assess_alt(
        AltInput(
            banned_ip=True,
            banned_subnet=True,
            name_similar=True,
            score_verdict=VERDICT_BLOCK,
            fired={IP_MATCH_BANNED, SUBNET_MATCH_BANNED, NAME_SIMILARITY_BANNED},
        )
    )
    assert fired_strong_combo.downgrade_block_to_review is False


async def test_cleanup_only_deletes_hashes_for_the_expired_review():
    review_id = uuid.uuid4()

    class Tx:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    class Conn:
        def __init__(self):
            self.calls = []

        async def execute(self, sql, *args):
            self.calls.append((sql, args))
            return "DELETE 1"

        async def fetch(self, sql, *args):
            self.calls.append((sql, args))
            if "select id, guild_id, discord_id from verifications" in sql:
                return [{"id": review_id, "guild_id": 1001, "discord_id": 42}]
            return []

        def transaction(self):
            return Tx()

    class Acquire:
        def __init__(self, conn):
            self.conn = conn

        async def __aenter__(self):
            return self.conn

        async def __aexit__(self, *args):
            return False

    class Pool:
        def __init__(self, conn):
            self.conn = conn

        def acquire(self):
            return Acquire(self.conn)

    conn = Conn()
    repo = Repository(Pool(conn))
    await repo.cleanup(dt.datetime.now(UTC))
    review_deletes = [
        args for sql, args in conn.calls if "delete from identity_hashes" in sql and "verification_id = $3" in sql
    ]
    assert review_deletes == [(1001, 42, review_id)]
    assert not any(
        "delete from identity_hashes where guild_id = $1 and discord_id = $2 and status = 'review'" in sql
        for sql, _ in conn.calls
    )


async def test_streamed_request_body_without_length_is_size_limited():
    settings = make_settings(max_request_bytes=100)
    app = create_app(
        settings=settings,
        repo=FakeRepo(),
        intel=FakeIntel(),
        oauth=FakeOAuth(),
    )

    async def call_asgi(chunks):
        messages = [
            {"type": "http.request", "body": chunk, "more_body": index < len(chunks) - 1}
            for index, chunk in enumerate(chunks)
        ]
        index = 0

        async def receive():
            nonlocal index
            if index < len(messages):
                message = messages[index]
                index += 1
                return message
            return {"type": "http.disconnect"}

        sent = []

        async def send(message):
            sent.append(message)

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/api/verify/check",
            "raw_path": b"/api/verify/check",
            "query_string": b"",
            "root_path": "",
            "headers": [
                (b"content-type", b"application/json"),
                (b"host", b"test"),
            ],
            "client": ("127.0.0.1", 12345),
            "server": ("test", 80),
        }
        await app(scope, receive, send)
        status = next(m["status"] for m in sent if m["type"] == "http.response.start")
        body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
        return status, body

    status, body = await call_asgi([b'{"fingerprint":"', b"x" * 120 + b'"}'])
    assert status == 413
    assert b"too large" in body

    # A small chunked body is replayed to the route normally.
    status2, _ = await call_asgi([b'{"fingerprint":"', b'x"}'])
    assert status2 != 413


async def test_config_set_and_import_reject_out_of_range_values(settings, repo):
    await repo.ensure_guild(100, "Guild")
    await repo.update_guild(100, {"verified_role_id": 7})
    guild = make_guild(100)
    moderator = make_member(1, manage_guild=True)
    client = SimpleNamespace(settings=settings, repo=repo)

    interaction = make_interaction(guild, moderator, client=client)
    await bot_module.vouch_config_set.callback(interaction, "min_account_age_days", "3651")
    assert "between 0 and 3650" in interaction.response.send_message.await_args.args[0]
    assert (await repo.get_guild(100))["min_account_age_days"] == 0

    interaction2 = make_interaction(guild, moderator, client=client)
    await bot_module.vouch_config_set.callback(interaction2, "review_retention_days", "0")
    assert "between 1 and 3650" in interaction2.response.send_message.await_args.args[0]
    assert (await repo.get_guild(100))["review_retention_days"] == 30

    class Attachment:
        def __init__(self, payload):
            self.raw = json.dumps(payload).encode("utf-8")
            self.size = len(self.raw)

        async def read(self):
            return self.raw

    for payload in ({"min_account_age_days": 4000}, {"hash_retention_days": 0}):
        interaction3 = make_interaction(guild, moderator, client=client)
        await bot_module.vouch_config_import.callback(interaction3, Attachment(payload))
        assert "Import cancelled" in interaction3.response.send_message.await_args.args[0]
    assert (await repo.get_guild(100))["min_account_age_days"] == 0
    assert (await repo.get_guild(100))["hash_retention_days"] == 90

    interaction4 = make_interaction(guild, moderator, client=client)
    await bot_module.vouch_config_set.callback(interaction4, "min_account_age_days", "30")
    assert (await repo.get_guild(100))["min_account_age_days"] == 30


async def test_moderator_approval_and_appeal_clear_review_state(settings):
    repo = FakeRepo()
    oauth = FakeOAuth()
    app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)
    await repo.ensure_guild(GUILD_ID, "Test Server")
    await repo.update_guild(GUILD_ID, {"verified_role_id": 4242})
    shared_ip = "203.0.113.88"
    ip_hash, subnet_hash = ip_hashes(settings.hash_pepper, shared_ip)
    await repo.upsert_hashes(
        GUILD_ID,
        900,
        "alice",
        "00000000-0000-0000-0000-000000000900",
        {"ip": ip_hash, "subnet": subnet_hash},
        "verified",
        dt.datetime.now(UTC) + dt.timedelta(days=90),
    )
    uid = OLD_ID + 5
    client, csrf = await begin(
        app,
        repo,
        oauth,
        settings,
        raw="approve-state",
        uid=uid,
        username="bob",
    )
    first = run_check(client, csrf, shared_ip, fp="bob-device").json()
    assert first["status"] == "review"
    vid = first["verification_id"]
    approved = await repo.approve_verification(vid, 555, "mod", "ok")
    assert approved["verdict"] == "pass"
    assert approved["rejection_code"] == ""
    assert approved["enforced"] is False
    assert approved["card"]["verdict"] == "pass"
    assert approved["card"]["review_reason"] == ""
    assert approved["clean_pct"] == max(0, min(100, 100 - int(approved.get("points") or 0)))
    assert approved["card"]["clean_pct"] == approved["clean_pct"]
    repeat = run_check(client, csrf, shared_ip, fp="bob-device").json()
    assert repeat["status"] == "approved"
    assert repeat["verdict"] == "pass"
    assert repeat["review_reason"] == ""
    assert repeat["enforced"] is False

    v2 = await repo.create_verification(GUILD_ID, uid + 1, "appealuser", "", None, "panel", None, 30)
    await repo.update_verification(
        v2["id"],
        {
            "status": "blocked",
            "verdict": "block",
            "rejection_code": "account_age",
            "enforced": True,
            "review_reason": "Age",
            "card": {
                "verdict": "block",
                "rejection_code": "account_age",
                "enforced": True,
                "review_reason": "Age",
            },
        },
    )
    await repo.add_banned_account(GUILD_ID, uid + 1, "appealuser", "", "alt", 555)
    appeal = await repo.create_appeal(GUILD_ID, uid + 1, "appealuser", v2["id"], "please let me in")
    assert await repo.resolve_appeal(appeal["id"], True, 555, "mod", "ok") is not None
    after = await repo.get_verification(v2["id"])
    assert after["status"] == "approved"
    assert after["verdict"] == "pass"
    assert after["rejection_code"] == ""
    assert after["enforced"] is False
    assert after["review_reason"] == ""
    assert after["card"]["verdict"] == "pass"
    assert after["card"]["rejection_code"] == ""
    assert after["card"]["enforced"] is False
    assert after["clean_pct"] == max(0, min(100, 100 - int(after.get("points") or 0)))
    assert after["card"]["clean_pct"] == after["clean_pct"]


async def test_log_delivery_keeps_started_and_abuse_limit_events(settings):
    repo = FakeRepo()
    await repo.ensure_guild(100, "Guild")
    await repo.update_guild(
        100,
        {
            "log_channel_id": 55,
            "log_categories": {"verification": True, "security": True, "admin": True},
        },
    )
    vid = "11111111-1111-1111-1111-111111111111"
    await emit_event(
        repo,
        100,
        "verification.started",
        dedupe_key=f"verification:{vid}:started",
        user_id=42,
        username="u",
    )
    await emit_event(
        repo,
        100,
        "security.potential_abuse",
        dedupe_key=f"verification:{vid}:abuse_limit",
        user_id=42,
        username="u",
    )
    await emit_event(
        repo,
        100,
        "verification.completed",
        dedupe_key=f"verification:{vid}:attempt:1:completed",
        user_id=42,
        username="u",
    )
    bot = bot_module.VouchBot(settings, repo)
    channel = MagicMock(spec=discord.TextChannel)
    channel.id = 55
    channel.send = AsyncMock()
    guild = MagicMock()
    guild.default_role = None
    guild.get_channel = MagicMock(return_value=channel)
    guild.get_role = MagicMock(return_value=None)
    bot.get_guild = MagicMock(return_value=guild)

    await bot.deliver_log_events()
    assert channel.send.await_count == 2
    titles = [call.kwargs["embed"].title for call in channel.send.await_args_list]
    assert any("Verification started" in title for title in titles)
    assert any("Potential verification abuse" in title for title in titles)
    assert all(e["delivered_at"] is not None for e in repo.log_events)


def test_rate_limiter_prunes_stale_denial_counters(monkeypatch):
    import vouch.ratelimit as ratelimit_module

    clock = [1000.0]
    monkeypatch.setattr(
        ratelimit_module,
        "time",
        SimpleNamespace(monotonic=lambda: clock[0], time_ns=lambda: int(clock[0] * 1e9)),
    )
    limiter = ratelimit_module.RateLimiter()
    assert limiter.allow("key", 1, 60) is True
    assert limiter.allow("key", 1, 60) is False
    assert "key" in limiter._denials
    clock[0] += 90001.0
    limiter._prune(clock[0])
    assert "key" not in limiter._denials
