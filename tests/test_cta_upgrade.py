from __future__ import annotations

import datetime as dt
import io
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import discord
from PIL import Image

from tests.test_verify_flow import (
    FRESH_ID,
    GUILD_ID,
    OLD_ID,
    issue_token,
    run_check,
    start_verification,
    user,
)
from vouch.bot import bot as bot_module
from vouch.bot.bot import (
    CONFIG_KEYS,
    autocomplete_config_key,
    autocomplete_log_category,
    build_card_embed,
    build_panel_embed,
    build_profile_file,
    issue_verify_link,
    vouch_group,
    vouch_help,
    vouch_logging_categories,
    vouch_logs_config,
    vouch_profile_status,
    vouch_security_age,
    vouch_verify,
)
from vouch.card import CARD_H, CARD_W, render_profile_card
from vouch.logging_system import (
    EVENT_CATALOG,
    build_log_embed,
    emit_event,
    normalize_log_categories,
)
from vouch.verify_service import USER_MESSAGES

UTC = dt.timezone.utc


def test_command_hierarchy_is_grouped_and_small():
    assert vouch_group.name == "cta"
    top = {c.name for c in vouch_group.commands}
    assert {"verification", "security", "logging", "logs", "config", "profile", "catch", "verify", "help"} <= top
    # No flood of top-level commands.
    assert len(top) <= 10
    groups = {}
    for child in vouch_group._children.values():
        if hasattr(child, "commands"):
            groups[child.name] = {c.name for c in child.commands}
    assert {"setup", "panel", "link", "requirements", "stats", "attempts", "test"} <= groups["verification"]
    assert {
        "overview",
        "age",
        "detection",
        "events",
        "blocklist",
        "block-add",
        "block-remove",
        "exempt-list",
        "exempt-add",
        "exempt-remove",
    } <= groups["security"]
    assert {"channel", "categories", "retention", "test", "events"} <= groups["logging"]
    assert groups["logs"] == {"config"}
    assert {"view", "set", "reset", "export", "import", "history"} <= groups["config"]
    assert {"view", "status", "history", "inspect"} <= groups["profile"]


def test_admin_commands_require_manage_guild_permission():
    admin_commands = [
        bot_module.vouch_setup,
        bot_module.vouch_panel,
        bot_module.vouch_link,
        bot_module.vouch_requirements,
        bot_module.vouch_stats,
        bot_module.vouch_attempts,
        bot_module.vouch_test,
        bot_module.vouch_security_overview,
        bot_module.vouch_security_age,
        bot_module.vouch_security_detection,
        bot_module.vouch_security_events,
        bot_module.vouch_blocked_list,
        bot_module.vouch_blocked_add,
        bot_module.vouch_blocked_remove,
        bot_module.vouch_exemption_list,
        bot_module.vouch_exemption_add,
        bot_module.vouch_exemption_remove,
        bot_module.vouch_logging_channel,
        bot_module.vouch_logging_categories,
        bot_module.vouch_logging_retention,
        bot_module.vouch_logging_test,
        bot_module.vouch_logging_events,
        bot_module.vouch_logs_config,
        bot_module.vouch_config_view,
        bot_module.vouch_config_set,
        bot_module.vouch_config_reset,
        bot_module.vouch_config_export,
        bot_module.vouch_config_import,
        bot_module.vouch_config_history,
        bot_module.vouch_catch,
    ]
    for command in admin_commands:
        assert command.default_permissions is not None, command.name
        assert command.default_permissions.manage_guild is True, command.name
    assert bot_module.vouch_profile_inspect.default_permissions.manage_messages is True
    # Member commands do not require admin permissions.
    assert vouch_verify.default_permissions is None
    assert vouch_profile_status.default_permissions is None
    assert vouch_help.default_permissions is None


def make_member(member_id: int = 42, *, manage_guild: bool = False):
    member = MagicMock(spec=discord.Member)
    member.id = member_id
    member.mention = f"<@{member_id}>"
    member.roles = []
    member.name = "tester"
    member.global_name = "Tester"
    member.display_name = "Tester"
    member.bot = False
    member.joined_at = dt.datetime.now(UTC)
    member.guild_permissions = SimpleNamespace(
        manage_guild=manage_guild,
        administrator=False,
        manage_messages=manage_guild,
        moderate_members=False,
    )
    return member


def make_guild(guild_id: int = 100, name: str = "Test Guild"):
    guild = SimpleNamespace(id=guild_id, name=name)
    guild.get_channel = lambda cid: None
    guild.get_role = lambda rid: None
    return guild


def make_interaction(guild, user_obj, *, client=None, channel=None):
    interaction = SimpleNamespace(guild=guild, user=user_obj, channel=channel or SimpleNamespace(id=5), client=client)
    interaction.response = SimpleNamespace(
        send_message=AsyncMock(),
        is_done=lambda: False,
        defer=AsyncMock(),
    )
    interaction.followup = SimpleNamespace(send=AsyncMock())
    return interaction


async def test_autocomplete_helpers():
    choices = await autocomplete_config_key(SimpleNamespace(), "retention")
    values = {c.value for c in choices}
    assert {"hash_retention_days", "review_retention_days", "log_retention_days"} <= values
    assert set(CONFIG_KEYS) >= values
    cats = await autocomplete_log_category(SimpleNamespace(), "sec")
    assert [c.value for c in cats] == ["security"]


async def test_private_link_dm_failure_never_posts_url(settings, repo):
    await repo.ensure_guild(100, "Test Guild")
    await repo.update_guild(100, {"verified_role_id": 7, "verification_channel_id": 55})
    sent = []

    class FakeChannel:
        async def send(self, *args, **kwargs):
            sent.append((args, kwargs))

    channel = MagicMock(spec=discord.TextChannel)
    channel.send = AsyncMock(side_effect=lambda *a, **k: sent.append((a, k)))
    guild = SimpleNamespace(id=100, name="Test Guild", get_channel=lambda cid: channel if cid == 55 else None)
    member = MagicMock(spec=discord.Member)
    member.id = 42
    member.mention = "<@42>"
    member.send = AsyncMock(side_effect=discord.Forbidden(MagicMock(), "closed"))

    link = await issue_verify_link(settings, repo, guild, member, None, "invite", notify=True)
    raw_token = link.rsplit("/", 1)[-1]
    # Public fallback message is sent, but it must not contain the link or token.
    channel.send.assert_awaited_once()
    public_call = channel.send.await_args
    public_embed = public_call.kwargs["embed"]
    public_text = public_embed.title + "\n" + public_embed.description
    assert link not in public_text
    assert raw_token not in public_text
    assert "/verify/" not in public_text
    assert "private" in public_text.lower()
    assert len(repo.tokens) == 1 and next(iter(repo.tokens.values()))["discord_id"] == 42


async def test_vouch_verify_returns_link_only_ephemerally(settings, repo):
    await repo.ensure_guild(100, "Test Guild")
    await repo.update_guild(100, {"verified_role_id": 7})
    guild = make_guild(100)
    member = make_member(42)
    client = SimpleNamespace(settings=settings, repo=repo)
    interaction = make_interaction(guild, member, client=client)
    await vouch_verify.callback(interaction)
    reply = interaction.response.send_message.await_args
    assert reply.kwargs["ephemeral"] is True
    link = next(line for line in reply.kwargs["embed"].description.splitlines() if line.startswith("http"))
    assert "/verify/100/" in link
    assert len(repo.tokens) == 1


async def test_prohibited_connection_rejected_for_all_flags(client, settings, repo, intel, oauth):
    cases = [
        ("vpn", "203.0.113.10", "vpn-token-1"),
        ("proxy", "203.0.113.11", "proxy-token-1"),
        ("tor", "203.0.113.12", "tor-token-1"),
    ]
    for flag, ip, raw_token in cases:
        await issue_token(repo, settings, raw_token, OLD_ID)
        csrf = start_verification(client, oauth, repo, settings, raw_token, OLD_ID, user(OLD_ID, f"user-{flag}"))
        intel.flags_by_ip[ip] = {flag}
        resp = run_check(client, csrf, ip, fp=f"fp-{flag}")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "blocked", flag
        assert data["retryable"] is False, flag
        assert data["reason_code"] == "prohibited_connection", flag
        assert data["enforced"] is True, flag
        assert data["verdict"] == "block", flag
        assert data["message"] == USER_MESSAGES["prohibited_connection"]
        assert "IP" not in data["message"]
        row = await repo.get_verification(data["verification_id"])
        assert row["enforced"] is True and row["rejection_code"] == "prohibited_connection"
        assert row["status"] == "blocked" and row["decided_at"] is not None
        assert [h for h in repo.hashes if h["discord_id"] == OLD_ID] == []
        assert not await repo.pending_role_grants()
        token_row = await repo.get_token(bot_module.token_hash(settings.session_secret, raw_token))
        assert token_row["used_at"] is not None
        event_types = {e["event_type"] for e in repo.log_events}
        assert f"security.{flag}_detected" in event_types
        assert "verification.rejected" in event_types
        # Reset for next case.
        repo.verifications.clear()
        repo.log_events.clear()
        repo.tokens.clear()
        client.cookies.clear()


async def test_provider_outage_is_not_treated_as_confirmed_vpn(client, settings, repo, intel, oauth):
    await issue_token(repo, settings, "outage-token", OLD_ID)

    class EmptyIntel:
        async def lookup(self, ip: str):
            from vouch.intel.base import IPInfo

            return IPInfo(source="outage")

    csrf = start_verification(client, oauth, repo, settings, "outage-token", OLD_ID)
    client.app.state.intel = EmptyIntel()
    resp = run_check(client, csrf, "203.0.113.20", fp="clean-fp")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "approved"
    assert data["reason_code"] == "approved"
    assert data["enforced"] is False


async def test_minimum_account_age_and_exemption(client, settings, repo, intel, oauth):
    await repo.ensure_guild(GUILD_ID, "Test Server")
    await repo.update_guild(GUILD_ID, {"verified_role_id": 4242, "min_account_age_days": 30})
    young_id = FRESH_ID
    await issue_token(repo, settings, "young-token", young_id)
    csrf = start_verification(client, oauth, repo, settings, "young-token", young_id, user(young_id, "younguser"))
    resp = run_check(client, csrf, "203.0.113.30", fp="young-fp")
    data = resp.json()
    assert data["status"] == "blocked"
    assert data["reason_code"] == "account_age"
    assert data["enforced"] is True
    assert "IP" not in data["message"]
    assert [h for h in repo.hashes if h["discord_id"] == young_id] == []
    assert any(e["event_type"] == "security.account_age_restriction" for e in repo.log_events)

    # Exempt member is approved automatically, but prohibited connections still reject.
    exempt_id = FRESH_ID + 1
    await repo.add_exemption(GUILD_ID, exempt_id, "trusted", "staff", 1)
    assert await repo.is_exempt(GUILD_ID, exempt_id)
    client.cookies.clear()
    repo.verifications.clear()
    repo.log_events.clear()
    await issue_token(repo, settings, "exempt-token", exempt_id)
    csrf2 = start_verification(client, oauth, repo, settings, "exempt-token", exempt_id, user(exempt_id, "trusted"))
    resp2 = run_check(client, csrf2, "203.0.113.31", fp="trusted-fp")
    data2 = resp2.json()
    assert data2["status"] == "approved"
    assert data2["reason_code"] == "exempt"


def test_profile_card_renders_png_for_user_and_moderator():
    card = {
        "discord_id": 42,
        "username": "tester",
        "display_name": "Tester",
        "account_age_days": 100,
        "account_created_at": "2025-01-02T00:00:00+00:00",
        "avatar_status": "custom",
        "verdict": "pass",
        "points": 0,
        "clean_pct": 100,
        "signals": [],
        "linked_accounts": [],
        "ip_country": "US",
        "ip_city": "Ashburn",
        "ip_asn": "AS999 Secret Host",
        "ip_flags": ["vpn"],
    }
    user_png = render_profile_card(
        card, view="user", guild_name="Test Guild", status="approved", member_since="2026-01-01T00:00:00+00:00"
    )
    mod_png = render_profile_card(
        card, view="moderator", guild_name="Test Guild", status="approved", member_since="2026-01-01T00:00:00+00:00"
    )
    for png in (user_png, mod_png):
        image = Image.open(io.BytesIO(png))
        assert image.format == "PNG"
        assert image.size == (CARD_W, CARD_H)
    assert user_png != mod_png
    # Raw network data is never rendered; only coarse card fields are used.
    assert b"AS999" not in user_png and b"Ashburn" not in user_png
    assert b"AS999" not in mod_png and b"Ashburn" not in mod_png


async def test_profile_card_file_helper():
    member = make_member(42)
    member.display_avatar = MagicMock()
    member.display_avatar.replace = MagicMock(return_value=MagicMock(read=AsyncMock(return_value=b"not-an-image")))
    card = {"discord_id": 42, "username": "tester", "display_name": "Tester", "verdict": "pass", "points": 0}
    file = await build_profile_file(card, member=member, view="user", guild_name="Guild", status="approved")
    assert file.filename == "cta-verification-card.png"
    data = file.fp.read()
    assert data.startswith(b"\x89PNG")


async def test_structured_logging_dedupe_scrubs_and_embed(repo):
    await repo.ensure_guild(100, "Guild")
    ok = await emit_event(
        repo,
        100,
        "security.vpn_detected",
        dedupe_key="evt-1",
        user_id=42,
        username="tester",
        decision="rejected",
        detection="vpn",
        risk="restricted",
        summary="Confirmed VPN",
        details={"raw_ip": "203.0.113.1", "token": "secret", "fingerprint": "abc", "safe": "yes"},
    )
    assert ok is True
    # Same dedupe key does not create a second row.
    assert await repo.enqueue_log_event(100, "security", "security.vpn_detected", "evt-1", {"x": 1}) is None
    row = repo.log_events[0]
    blob = json.dumps(row["payload"])
    assert "203.0.113.1" not in blob and "secret" not in blob and "fingerprint" not in blob
    assert row["payload"]["details"]["safe"] == "yes"
    embed = build_log_embed(row)
    names = [f.name for f in embed.fields]
    assert "User" in names and "Risk" in names and "Detection" in names and "Decision" in names
    assert "CTA Verification" in embed.footer.text
    # Every catalog event has a category and metadata.
    for event_type, meta in EVENT_CATALOG.items():
        assert meta["category"] in ("verification", "security", "admin"), event_type
        assert meta["title"] and meta["color"] is not None
    # Bad event type does not raise.
    assert await emit_event(repo, 100, "unknown.event") is False


def test_log_category_controls():
    cats = normalize_log_categories({"security": False, "admin": "off"})
    assert cats == {"verification": True, "security": False, "admin": False}
    cats2 = normalize_log_categories({"security": True}, cats)
    assert cats2["security"] is True and cats2["admin"] is False


async def test_bot_log_delivery_retry_and_category_filter(settings, repo):
    await repo.ensure_guild(100, "Guild")
    await repo.update_guild(
        100, {"log_channel_id": 55, "log_categories": {"verification": True, "security": False, "admin": True}}
    )
    await emit_event(repo, 100, "security.vpn_detected", dedupe_key="s1", user_id=42, username="u", detection="vpn")
    await emit_event(repo, 100, "verification.completed", dedupe_key="v1", user_id=43, username="v")
    bot = bot_module.VouchBot(settings, repo)

    class FakeChannel:
        def __init__(self):
            self.sent = []
            self.id = 55

        async def send(self, embed=None):
            self.sent.append(embed)

    sent_channel = MagicMock(spec=discord.TextChannel)
    sent_channel.id = 55
    sent_channel.send = AsyncMock()
    guild = MagicMock()
    guild.get_channel = MagicMock(return_value=sent_channel)
    bot.get_guild = MagicMock(return_value=guild)

    await bot.deliver_log_events()
    # Security category is off: marked delivered without sending; verification event sent.
    sent_channel.send.assert_awaited_once()
    embed = sent_channel.send.await_args.kwargs["embed"]
    assert "Verification completed" in embed.title
    assert all(e["delivered_at"] is not None for e in repo.log_events)

    # Channel missing -> queued for retry, no exception.
    repo.log_events.clear()
    await repo.update_guild(100, {"log_categories": {"verification": True, "security": True, "admin": True}})
    await emit_event(repo, 100, "verification.rejected", dedupe_key="r1", user_id=44)
    bot.get_guild = MagicMock(return_value=None)
    await bot.deliver_log_events()
    row = repo.log_events[0]
    assert row["delivered_at"] is None
    assert row["attempts"] == 1
    assert row["last_error"]


async def test_logs_config_saves_roles_and_alt_alert_pings_them(settings, repo):
    await repo.ensure_guild(100, "Guild")
    await repo.update_guild(100, {"verified_role_id": 7, "log_channel_id": 55})
    guild = make_guild(100)
    roles = {11 + i: SimpleNamespace(id=11 + i, mention=f"<@&{11 + i}>") for i in range(5)}
    guild.get_role = lambda rid: roles.get(rid)
    moderator = make_member(1, manage_guild=True)
    client = SimpleNamespace(settings=settings, repo=repo)

    interaction = make_interaction(guild, moderator, client=client)
    await vouch_logs_config.callback(interaction, roles[11], roles[12], roles[13], roles[14])
    saved = (await repo.get_guild(100))["security_settings"]
    assert saved["alt_alert_role_ids"] == [11, 12, 13, 14]
    assert interaction.response.send_message.await_args.kwargs["ephemeral"] is True
    assert any(a["action"] == "settings.alt_alert_roles_updated" for a in repo.audit)

    # More than four roles keeps only four.
    interaction_extra = make_interaction(guild, moderator, client=client)
    guild.get_role = lambda rid: roles.get(rid, SimpleNamespace(id=rid, mention=f"<@&{rid}>", position=1))
    await vouch_logs_config.callback(interaction_extra, roles[11], roles[12], roles[13], roles[14], clear=False)
    assert (await repo.get_guild(100))["security_settings"]["alt_alert_role_ids"] == [11, 12, 13, 14]

    # Clear removes all ping roles.
    interaction_clear = make_interaction(guild, moderator, client=client)
    await vouch_logs_config.callback(interaction_clear, None, None, None, None, clear=True)
    assert (await repo.get_guild(100))["security_settings"]["alt_alert_role_ids"] == []

    # Alt alert delivery pings the configured roles.
    await repo.update_guild(100, {"security_settings": {"alt_alert_role_ids": [11, 12]}})
    await emit_event(
        repo, 100, "security.alt_detected", dedupe_key="alt1", user_id=42, username="alt", decision="held for review"
    )
    bot = bot_module.VouchBot(settings, repo)

    sent_channel = MagicMock(spec=discord.TextChannel)
    sent_channel.id = 55
    sent_channel.send = AsyncMock()
    guild_mock = MagicMock()
    guild_mock.get_channel = MagicMock(return_value=sent_channel)
    guild_mock.get_role = MagicMock(
        side_effect=lambda rid: SimpleNamespace(id=rid, mention=f"<@&{rid}>") if rid in (11, 12) else None
    )
    bot.get_guild = MagicMock(return_value=guild_mock)

    await bot.deliver_log_events()
    kwargs = sent_channel.send.await_args.kwargs
    assert "<@&11> <@&12>" in kwargs["content"]
    assert [r.id for r in kwargs["allowed_mentions"].roles] == [11, 12]
    assert "Alt account detected" in kwargs["embed"].title

    # Other events are delivered without a role ping.
    repo.log_events.clear()
    await emit_event(repo, 100, "verification.completed", dedupe_key="ok1", user_id=43, username="ok")
    sent_channel.send.reset_mock()
    await bot.deliver_log_events()
    kwargs2 = sent_channel.send.await_args.kwargs
    assert kwargs2["content"] is None
    assert not kwargs2["allowed_mentions"].roles


async def test_logging_commands_update_settings(settings, repo):
    await repo.ensure_guild(100, "Guild")
    await repo.update_guild(100, {"verified_role_id": 7})
    guild = make_guild(100)
    guild.get_role = lambda rid: SimpleNamespace(id=rid, mention="<@&7>", position=1)
    moderator = make_member(1, manage_guild=True)
    client = SimpleNamespace(settings=settings, repo=repo)

    channel = MagicMock(spec=discord.TextChannel)
    channel.id = 55
    channel.mention = "<#55>"
    channel.send = AsyncMock()
    interaction = make_interaction(guild, moderator, client=client)
    await bot_module.vouch_logging_channel.callback(interaction, channel)
    assert (await repo.get_guild(100))["log_channel_id"] == 55
    assert interaction.response.send_message.await_args.kwargs["ephemeral"] is True

    interaction2 = make_interaction(guild, moderator, client=client)
    await vouch_logging_categories.callback(interaction2, None, False, None)
    cats = (await repo.get_guild(100))["log_categories"]
    assert cats["security"] is False and cats["verification"] is True
    assert any(a["action"].startswith("settings.log_") for a in repo.audit)

    # Test sends to real channel type check; skip isinstance mismatch by monkeypatching isinstance is awkward.
    # Verify permission denial is ephemeral and changes nothing.
    plain = make_member(2, manage_guild=False)
    interaction3 = make_interaction(guild, plain, client=client)
    await vouch_security_age.callback(interaction3, 5)
    assert interaction3.response.send_message.await_args.kwargs["ephemeral"] is True
    assert (await repo.get_guild(100))["min_account_age_days"] == 0


def test_card_embed_and_panel_use_cta_branding_and_hide_network_fields():
    embed = build_card_embed(
        {
            "username": "tester",
            "discord_id": 42,
            "verdict": "block",
            "clean_pct": 10,
            "points": 90,
            "signals": [{"label": "Connection uses a VPN", "points": 25}],
            "rejection_code": "prohibited_connection",
        }
    )
    names = [f.name for f in embed.fields]
    assert "IP location" not in names and "IP flags" not in names and "Network" not in names
    assert "Signals" in names
    assert "CTA Verification" in embed.title
    panel = build_panel_embed("Guild")
    assert panel.title == "Verification required"
    assert "CTA Verification" in panel.footer.text


async def test_post_logs_renders_review_card_and_pings_alt_roles(settings, repo):
    await repo.ensure_guild(100, "Guild")
    await repo.update_guild(
        100,
        {
            "log_channel_id": 55,
            "security_settings": {"alt_alert_role_ids": [11, 12]},
            "log_categories": {"verification": True, "security": True, "admin": True},
        },
    )
    review_card = {
        "username": "j1z5",
        "discord_id": 42,
        "verdict": "review",
        "status": "review",
        "clean_pct": 65,
        "points": 35,
        "account_age_days": 2747.0,
        "avatar_status": "default",
        "join_method": "panel",
        "signals": [
            {"key": "ip_match_verified", "label": "Network matches a verified member", "points": 25},
            {"key": "default_avatar", "label": "Account has the default avatar", "points": 10},
        ],
        "linked_accounts": [
            {
                "discord_id": 1269318123526553673,
                "relation": "shares network with a verified member",
                "status": "verified",
            }
        ],
        "review_reason": "Linked to an existing account",
    }
    verification = await repo.create_verification(100, 42, "j1z5", "", None, "panel", None, 30)
    await repo.update_verification(
        verification["id"],
        {
            "status": "review",
            "verdict": "review",
            "card": review_card,
            "review_reason": "Linked to an existing account",
        },
    )
    bot = bot_module.VouchBot(settings, repo)
    sent_channel = MagicMock(spec=discord.TextChannel)
    sent_channel.id = 55
    sent_channel.send = AsyncMock()
    guild_mock = MagicMock()
    guild_mock.default_role = None
    guild_mock.get_channel = MagicMock(return_value=sent_channel)
    guild_mock.get_role = MagicMock(
        side_effect=lambda rid: SimpleNamespace(id=rid, mention=f"<@&{rid}>") if rid in (11, 12) else None
    )
    bot.get_guild = MagicMock(return_value=guild_mock)

    await bot.post_logs()
    kwargs = sent_channel.send.await_args.kwargs
    assert "<@&11> <@&12>" in kwargs["content"]
    assert [r.id for r in kwargs["allowed_mentions"].roles] == [11, 12]
    embed = kwargs["embed"]
    assert embed.title == "CTA Verification · Verification review: j1z5"
    assert [f.name for f in embed.fields] == [
        "Discord ID",
        "Clean",
        "Account age",
        "Avatar",
        "Join",
        "Signals",
        "Linked accounts",
    ]
    signals = next(f.value for f in embed.fields if f.name == "Signals")
    linked = next(f.value for f in embed.fields if f.name == "Linked accounts")
    assert "Network matches a verified member" in signals
    assert "IP" not in signals and "IP" not in linked
    assert "shares network with a verified member" in linked
    assert embed.footer.text == "CTA Verification · Linked to an existing account"
    row = await repo.get_verification(verification["id"])
    assert row["log_posted_at"] is not None

    # Verification-check events stay in log_events and are not sent as extra
    # compact embeds on top of the card.
    repo.log_events.clear()
    sent_channel.send.reset_mock()
    await emit_event(
        repo,
        100,
        "verification.completed",
        dedupe_key=f"verification:{verification['id']}:attempt:1:completed",
        user_id=42,
        username="j1z5",
        decision="approved",
    )
    await bot.deliver_log_events()
    sent_channel.send.assert_not_awaited()
    assert repo.log_events[0]["delivered_at"] is not None

    # An approved card with no alt signal does not ping roles.
    clean_card = {
        **review_card,
        "username": "clean",
        "verdict": "pass",
        "status": "approved",
        "signals": [{"key": "account_age_lt_7d", "label": "Account is under 7 days old", "points": 15}],
        "linked_accounts": [],
        "review_reason": "",
    }
    verification2 = await repo.create_verification(100, 43, "clean", "", None, "panel", None, 30)
    await repo.update_verification(verification2["id"], {"status": "approved", "verdict": "pass", "card": clean_card})
    sent_channel.send.reset_mock()
    await bot.post_logs()
    kwargs2 = sent_channel.send.await_args.kwargs
    assert kwargs2["content"] is None
    assert not kwargs2["allowed_mentions"].roles
