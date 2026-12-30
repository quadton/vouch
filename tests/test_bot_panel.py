from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import discord

from vouch.bot.bot import (
    VERIFY_PANEL_CUSTOM_ID,
    VerifyPanelView,
    build_panel_embed,
    vouch_panel,
)
from vouch.crypto import token_hash


def make_member(member_id: int = 42, *, manage_guild: bool = False, roles=None):
    member = MagicMock(spec=discord.Member)
    member.id = member_id
    member.mention = f"<@{member_id}>"
    member.roles = list(roles or [])
    member.guild_permissions = SimpleNamespace(manage_guild=manage_guild)
    return member


def make_guild(guild_id: int = 100, name: str = "Test Guild"):
    return SimpleNamespace(id=guild_id, name=name)


def make_interaction(guild, user, *, channel=None, client=None):
    interaction = SimpleNamespace(
        guild=guild,
        user=user,
        channel=channel,
        client=client,
    )
    interaction.response = SimpleNamespace(send_message=AsyncMock())
    return interaction


async def setup_guild(repo, guild_id: int = 100, role_id: int = 7):
    await repo.ensure_guild(guild_id, "Test Guild")
    await repo.update_guild(guild_id, {"verified_role_id": role_id})


async def test_panel_command_posts_persistent_panel(settings, repo):
    await setup_guild(repo)
    guild = make_guild()
    moderator = make_member(manage_guild=True)
    channel = SimpleNamespace(send=AsyncMock())
    client = SimpleNamespace(settings=settings, repo=repo)
    interaction = make_interaction(guild, moderator, channel=channel, client=client)

    await vouch_panel.callback(interaction)

    channel.send.assert_awaited_once()
    kwargs = channel.send.await_args.kwargs
    embed = kwargs["embed"]
    assert isinstance(embed, discord.Embed)
    assert "Verify" in embed.description
    assert "Test Guild" in embed.description

    view = kwargs["view"]
    assert isinstance(view, VerifyPanelView)
    assert view.timeout is None
    button = view.children[0]
    assert button.label == "Verify"
    assert button.custom_id == VERIFY_PANEL_CUSTOM_ID
    assert button.custom_id == "vouch:verify_panel"

    interaction.response.send_message.assert_awaited_once()
    reply = interaction.response.send_message.await_args
    assert reply.kwargs["ephemeral"] is True
    assert "posted" in reply.args[0]


async def test_panel_command_requires_manage_guild(settings, repo):
    await setup_guild(repo)
    guild = make_guild()
    member = make_member(manage_guild=False)
    channel = SimpleNamespace(send=AsyncMock())
    client = SimpleNamespace(settings=settings, repo=repo)
    interaction = make_interaction(guild, member, channel=channel, client=client)

    await vouch_panel.callback(interaction)

    channel.send.assert_not_awaited()
    interaction.response.send_message.assert_awaited_once()
    reply = interaction.response.send_message.await_args
    assert reply.kwargs["ephemeral"] is True
    assert "Manage Server" in reply.args[0]
    assert vouch_panel.default_permissions is not None
    assert vouch_panel.default_permissions.manage_guild is True


async def test_panel_command_requires_setup(settings, repo):
    guild = make_guild()
    moderator = make_member(manage_guild=True)
    channel = SimpleNamespace(send=AsyncMock())
    client = SimpleNamespace(settings=settings, repo=repo)
    interaction = make_interaction(guild, moderator, channel=channel, client=client)

    await vouch_panel.callback(interaction)

    channel.send.assert_not_awaited()
    interaction.response.send_message.assert_awaited_once()
    reply = interaction.response.send_message.await_args
    assert reply.kwargs["ephemeral"] is True
    assert "verification setup" in reply.args[0]


async def test_panel_button_creates_private_verification_link(settings, repo):
    await setup_guild(repo, guild_id=100, role_id=7)
    guild = make_guild(guild_id=100)
    member = make_member(42, roles=[])
    interaction = make_interaction(guild, member)
    view = VerifyPanelView(settings, repo)
    button = view.children[0]

    await button.callback(interaction)

    interaction.response.send_message.assert_awaited_once()
    reply = interaction.response.send_message.await_args
    assert reply.kwargs["ephemeral"] is True
    embed = reply.kwargs["embed"]
    assert isinstance(embed, discord.Embed)
    message = embed.description
    link = next(line for line in message.splitlines() if line.startswith("http"))
    prefix = f"{settings.public_base_url}/verify/100/"
    assert link.startswith(prefix)
    raw_token = link[len(prefix) :]
    assert raw_token

    assert len(repo.tokens) == 1
    stored = next(iter(repo.tokens.values()))
    assert stored["guild_id"] == 100
    assert stored["discord_id"] == 42
    assert stored["join_method"] == "panel"
    assert stored["invite_code"] is None
    assert stored["token_hash"] == token_hash(settings.session_secret, raw_token)
    assert stored["expires_at"] > stored["created_at"]
    assert not hasattr(member, "send") or not isinstance(member.send, AsyncMock) or not member.send.await_count


async def test_panel_button_already_verified(settings, repo):
    await setup_guild(repo, guild_id=100, role_id=7)
    guild = make_guild(guild_id=100)
    member = make_member(42, roles=[SimpleNamespace(id=7, mention="<@&7>")])
    interaction = make_interaction(guild, member)
    view = VerifyPanelView(settings, repo)
    button = view.children[0]

    await button.callback(interaction)

    interaction.response.send_message.assert_awaited_once()
    reply = interaction.response.send_message.await_args
    assert reply.kwargs["ephemeral"] is True
    assert "already verified" in reply.args[0]
    assert repo.tokens == {}


async def test_panel_button_requires_setup(settings, repo):
    guild = make_guild(guild_id=100)
    member = make_member(42)
    interaction = make_interaction(guild, member)
    view = VerifyPanelView(settings, repo)
    button = view.children[0]

    await button.callback(interaction)

    interaction.response.send_message.assert_awaited_once()
    reply = interaction.response.send_message.await_args
    assert reply.kwargs["ephemeral"] is True
    assert "not set up" in reply.args[0].lower()
    assert repo.tokens == {}


def test_panel_embed_uses_existing_style():
    embed = build_panel_embed("Test Guild")
    assert embed.title == "Verification required"
    assert "Verify" in embed.description
    assert embed.color is not None
    assert embed.footer.text
