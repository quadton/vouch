"""CTA Verification Discord bot (gateway process).

Run on the owner's server (Orihost):  python vouch/bot/bot.py
Also works as a module:  python -m vouch.bot.bot

The bot is the only process that talks to the Discord gateway and changes
roles or bans. The web app writes decisions to PostgreSQL; this process polls
the database every few seconds and applies them. No Redis is required.

Privacy rules for this process:
- Verification links are only sent by DM or in an ephemeral reply.
- Personal verification URLs are never posted in public channels.
- Logs never contain raw addresses, tokens, fingerprints or secrets.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import io
import json
import logging
import signal
import sys
import uuid
from pathlib import Path
from typing import Any, Awaitable, Callable

# Allow direct execution as a file: python vouch/bot/bot.py
_PROJECT_ROOT = str(Path(__file__).resolve().parents[2])
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

import discord
from discord import app_commands
from discord.ext import commands, tasks

from vouch.card import render_profile_card
from vouch.catch_service import run_catch_scan
from vouch.config import Settings, get_settings
from vouch.crypto import new_token, token_hash
from vouch.db import Repository
from vouch.logging_system import (
    ALT_ALERT_MAX_ROLES,
    CATEGORY_ADMIN,
    CATEGORY_SECURITY,
    CATEGORY_VERIFICATION,
    alt_alert_role_ids,
    build_log_embed,
    emit_event,
    is_alt_alert,
    normalize_log_categories,
)
from vouch.monitoring.logging_setup import configure_logging
from vouch.monitoring.metrics import (
    record_background_task_failure,
    set_bot_health,
)
from vouch.monitoring.runtime import start_loop_lag_monitor
from vouch.models import (
    STATUS_APPROVED,
    STATUS_BANNED,
    STATUS_BLOCKED,
    STATUS_REVIEW,
    ProfileCard,
    effective_clean_pct,
)
from vouch.scoring import DEFAULT_WEIGHTS, merged_weights

log = logging.getLogger("vouch.bot")

POLL_SECONDS = 10
CLEANUP_SECONDS = 15 * 60
VERIFY_PANEL_CUSTOM_ID = "vouch:verify_panel"
BRAND = "CTA Verification"
ACCENT = 0x94A3B8  # metallic silver

CONFIG_KEYS = {
    "verified_role_id": "Role granted after verification (role ID)",
    "verification_channel_id": "Verification channel (channel ID)",
    "log_channel_id": "Default logging channel (channel ID)",
    "review_threshold": "Points needed for moderator review",
    "block_threshold": "Points needed to block",
    "hash_retention_days": "Hash retention in days",
    "review_retention_days": "Review card retention in days",
    "log_retention_days": "Log event retention in days",
    "min_account_age_days": "Minimum account age in days (0 = off)",
    "name": "Server display name",
}

CONFIG_INT_RANGES: dict[str, tuple[int, int]] = {
    "review_threshold": (0, 1000),
    "block_threshold": (1, 2000),
    "hash_retention_days": (1, 3650),
    "review_retention_days": (1, 3650),
    "log_retention_days": (1, 3650),
    "min_account_age_days": (0, 3650),
}


# ---------------------------------------------------------------------------
# Private verification links
# ---------------------------------------------------------------------------


async def issue_verify_link(
    settings: Settings,
    repo: Repository,
    guild: discord.Guild,
    member: discord.abc.User,
    invite_code: str | None,
    join_method: str,
    notify: bool = True,
) -> str:
    """Create a one-time verification link.

    When notify is true, the link goes by DM only. If DMs are closed, a public
    notice is posted WITHOUT the URL. The member then clicks the Verify button
    or runs /cta verify to get the link in a private ephemeral reply.
    """
    raw_token = new_token()
    t_hash = token_hash(settings.session_secret, raw_token)
    now = dt.datetime.now(dt.timezone.utc)
    await repo.create_token(
        token_hash=t_hash,
        guild_id=guild.id,
        discord_id=int(member.id),
        invite_code=invite_code,
        join_method=join_method,
        expires_at=now + dt.timedelta(minutes=settings.token_ttl_minutes),
    )
    link = f"{settings.public_base_url}/verify/{guild.id}/{raw_token}"
    if not notify:
        return link

    hours = max(1, settings.token_ttl_minutes // 60)
    embed = discord.Embed(
        title=f"CTA Verification · Verify for {guild.name}",
        description=(
            "Your private one-time verification link is below.\n\n"
            f"{link}\n\n"
            "Sign in with the Discord account that joined the server. "
            f"The link works once and expires in {hours} hours. Never share it."
        ),
        color=ACCENT,
    )
    embed.set_footer(text="CTA Verification keeps only salted hashes. It never stores your email.")
    delivered = False
    try:
        await member.send(embed=embed)
        delivered = True
    except Exception:
        log.info("DM closed for member %s in guild %s; using private fallback", member.id, guild.id)

    if not delivered:
        channel = None
        guild_row = await repo.get_guild(guild.id)
        if guild_row and guild_row.get("verification_channel_id"):
            channel = guild.get_channel(int(guild_row["verification_channel_id"]))
        if channel is not None and isinstance(channel, discord.TextChannel):
            try:
                notice = discord.Embed(
                    title="CTA Verification · Private link required",
                    description=(
                        f"{member.mention}, your direct messages are closed, so your link was not sent here.\n\n"
                        "Open the verification panel in this channel and click **Verify**, "
                        "or run `/cta verify`. The link is shown only to you."
                    ),
                    color=ACCENT,
                )
                await channel.send(
                    embed=notice,
                    allowed_mentions=discord.AllowedMentions(users=[member], everyone=False, roles=False),
                )
            except Exception:
                log.exception("Could not post private fallback notice in guild %s", guild.id)
    return link


def build_panel_embed(guild_name: str) -> discord.Embed:
    embed = discord.Embed(
        title="Verification required",
        description=(
            f"To get access to **{guild_name}**, click the **Verify** button below.\n\n"
            "You will get a one-time link in a private reply. Sign in with Discord. "
            f"{BRAND} checks new accounts for alts, VPNs, proxies and other unsupported connections, then gives you the verified role."
        ),
        color=ACCENT,
    )
    embed.set_footer(text=f"{BRAND} · Private by design. Links are never posted publicly.")
    return embed


class VerifyPanelView(discord.ui.View):
    """Persistent Verify button; registered in VouchBot.setup_hook."""

    def __init__(self, settings: Settings, repo: Repository) -> None:
        super().__init__(timeout=None)
        self.settings = settings
        self.repo = repo

    @discord.ui.button(
        label="Verify",
        style=discord.ButtonStyle.success,
        custom_id=VERIFY_PANEL_CUSTOM_ID,
    )
    async def verify_button(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        guild = interaction.guild
        member = interaction.user
        if guild is None or not isinstance(member, discord.Member):
            await interaction.response.send_message("Use this button inside a server.", ephemeral=True)
            return
        guild_row = await self.repo.get_guild(guild.id)
        if not guild_row or not guild_row.get("verified_role_id"):
            await interaction.response.send_message(
                "Verification is not set up here yet. Ask a moderator to run /cta verification setup.",
                ephemeral=True,
            )
            return
        verified_role_id = int(guild_row["verified_role_id"])
        if any(getattr(role, "id", None) == verified_role_id for role in member.roles):
            await interaction.response.send_message("You are already verified. No link is needed.", ephemeral=True)
            return
        link = await issue_verify_link(self.settings, self.repo, guild, member, None, "panel", notify=False)
        hours = max(1, self.settings.token_ttl_minutes // 60)
        embed = discord.Embed(
            title="My private verification link",
            description=(
                "Open this one-time link and sign in with Discord:\n"
                f"{link}\n\n"
                f"The link is tied to your account and expires in {hours} hours. "
                "Only you can see this message."
            ),
            color=ACCENT,
        )
        embed.set_footer(text="CTA Verification · Never share this link.")
        await interaction.response.send_message(embed=embed, ephemeral=True)


# ---------------------------------------------------------------------------
# Moderation card embed (structured log card)
# ---------------------------------------------------------------------------


def build_card_embed(card: dict) -> discord.Embed:
    verdict = card.get("verdict") or "review"
    color = {"pass": 0x22C55E, "review": 0xF59E0B, "block": 0xEF4444}.get(verdict, ACCENT)
    title = f"{BRAND} · Verification {card.get('verdict', 'result')}: {card.get('username') or card.get('discord_id')}"
    embed = discord.Embed(title=title[:256], color=color, timestamp=dt.datetime.now(dt.timezone.utc))
    embed.add_field(name="Discord ID", value=f"`{card.get('discord_id')}`", inline=True)
    display_pct = effective_clean_pct(
        card.get("clean_pct", 0),
        status=str(card.get("status") or verdict),
        points=card.get("points", 0),
    )
    embed.add_field(
        name="Clean", value=f"**{display_pct}%** ({card.get('points', 0)} points)", inline=True
    )
    embed.add_field(name="Account age", value=f"{float(card.get('account_age_days') or 0):.1f} days", inline=True)
    embed.add_field(name="Avatar", value=str(card.get("avatar_status") or "unknown"), inline=True)
    join = str(card.get("join_method") or "unknown")
    if card.get("invite_code"):
        join += f" (`{card.get('invite_code')}`)"
    embed.add_field(name="Join", value=join, inline=True)

    signals = card.get("signals") or []
    if signals:
        lines = [f"• {s.get('label')} **+{s.get('points')}**" for s in signals]
        embed.add_field(name="Signals", value="\n".join(lines)[:1024], inline=False)
    else:
        embed.add_field(name="Signals", value="None", inline=False)

    linked = card.get("linked_accounts") or []
    if linked:
        lines = []
        for link in linked[:8]:
            status_text = f" ({link.get('status')})" if link.get("status") else ""
            lines.append(f"• `{link.get('discord_id')}` {link.get('relation')}{status_text}")
        embed.add_field(name="Linked accounts", value="\n".join(lines)[:1024], inline=False)

    alt_evidence = [
        e
        for e in (card.get("alt_evidence") or [])
        if isinstance(e, dict)
        and (
            float(e.get("confidence") or 0) > 0
            or e.get("conflicts")
            or e.get("evidence_type") in ("manipulation_or_inconsistency", "evidence_retrieval_failure")
        )
    ]
    if alt_evidence:
        lines = []
        for evidence in alt_evidence[:6]:
            reason = str(evidence.get("reason") or evidence.get("evidence_type") or "Correlation evidence")[:160]
            confidence = int(round(float(evidence.get("confidence") or 0) * 100))
            related = evidence.get("related_account_id")
            suffix = f" ({confidence}%" + (f", account `{related}`" if related else "") + ")"
            lines.append(f"• {reason}{suffix}")
        embed.add_field(name="Correlation evidence", value="\n".join(lines)[:1024], inline=False)

    if card.get("rejection_code") == "prohibited_connection":
        embed.description = "Confirmed unsupported network connection. Rejected immediately."
    elif card.get("rejection_code") == "account_age":
        embed.description = "Account age is below the server minimum."
    if card.get("review_reason"):
        embed.set_footer(text=f"{BRAND} · {str(card.get('review_reason'))[:180]}")
    else:
        embed.set_footer(text=BRAND)
    return embed


ALT_ALERT_SIGNAL_KEYS = frozenset(
    {
        "ip_match_banned",
        "subnet_match_banned",
        "fingerprint_match_banned",
        "ip_match_verified",
        "subnet_match_verified",
        "fingerprint_match_verified",
        "ip_match_pending",
        "fingerprint_match_pending",
        "name_similarity_banned",
    }
)
ALT_ALERT_REASON_MARKERS = (
    "account evidence",
    "account correlation",
    "linked to an existing account",
    "weak network or name evidence",
)


def card_is_alt_alert(card: dict, status: str) -> bool:
    """True only when a non-approved result has actual alt evidence."""
    status_text = str(status or "")
    if status_text == STATUS_APPROVED:
        return False
    if status_text == STATUS_BANNED:
        return True
    card = card or {}
    signals = card.get("signals") or []
    if any(
        isinstance(item, dict) and str(item.get("key") or "") in ALT_ALERT_SIGNAL_KEYS
        for item in signals
    ):
        return True
    if card.get("linked_accounts"):
        return True
    reason = str(card.get("review_reason") or "").lower()
    return any(marker in reason for marker in ALT_ALERT_REASON_MARKERS)


async def _avatar_bytes(member: Any) -> bytes | None:
    try:
        avatar = getattr(member, "display_avatar", None) or getattr(member, "avatar", None)
        if avatar is None:
            return None
        data = await avatar.replace(size=256, format="png").read()
        return bytes(data) if data else None
    except Exception:
        return None


async def build_profile_file(
    card: dict[str, Any],
    *,
    member: Any,
    view: str,
    guild_name: str = "",
    status: str = "",
    verified_at: Any = None,
    member_since: Any = None,
) -> discord.File:
    avatar = await _avatar_bytes(member) if member is not None else None
    display_card = dict(card)
    display_card["clean_pct"] = effective_clean_pct(
        card.get("clean_pct", 100),
        status=str(status or card.get("status") or card.get("verdict") or ""),
        points=card.get("points", 0),
    )
    png = render_profile_card(
        display_card,
        view=view,
        avatar_bytes=avatar,
        guild_name=guild_name,
        status=status,
        verified_at=verified_at,
        member_since=member_since,
    )
    return discord.File(io.BytesIO(png), filename="cta-verification-card.png")


# ---------------------------------------------------------------------------
# Bot process
# ---------------------------------------------------------------------------


class VouchBot(commands.Bot):
    def __init__(self, settings: Settings, repo: Repository) -> None:
        intents = discord.Intents.default()
        intents.members = True
        intents.guilds = True
        intents.invites = True
        super().__init__(command_prefix="!cta ", intents=intents, help_command=None)
        self.settings = settings
        self.repo = repo
        self.invite_cache: dict[int, dict[str, int]] = {}
        self.instance_id = f"bot-{uuid.uuid4().hex[:12]}"
        self._monitoring_tasks: list[asyncio.Task] = []

    async def setup_hook(self) -> None:
        self.tree.add_command(vouch_group)
        self.add_view(VerifyPanelView(self.settings, self.repo))
        try:
            await self.tree.sync()
        except Exception:
            log.exception("Slash command sync failed; commands may still work in old guilds")
        self.apply_decisions.start()
        self.cleanup_worker.start()
        self._monitoring_tasks = [
            start_loop_lag_monitor(0.5),
            asyncio.create_task(self._heartbeat_loop(), name="bot-heartbeat"),
        ]

    async def _heartbeat_loop(self) -> None:
        """Publish a real bot heartbeat and gateway latency for monitoring."""
        while True:
            try:
                latency = getattr(self, "latency", None)
                latency_ms = round(float(latency) * 1000.0, 2) if latency is not None and latency == latency else None
                set_bot_health(
                    bool(self.is_ready()), float(latency) if latency == latency and latency is not None else None
                )
                await self.repo.record_bot_heartbeat(self.instance_id, len(self.guilds), latency_ms)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                record_background_task_failure("bot_heartbeat")
                log.exception("bot_heartbeat_failed", error_type=type(exc).__name__)
            await asyncio.sleep(30)

    async def on_disconnect(self) -> None:
        set_bot_health(False)

    async def on_resumed(self) -> None:
        set_bot_health(True, getattr(self, "latency", None))

    async def close(self) -> None:
        tasks = list(getattr(self, "_monitoring_tasks", []))
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._monitoring_tasks = []
        set_bot_health(False)
        try:
            self.apply_decisions.cancel()
            self.cleanup_worker.cancel()
        except Exception:
            pass
        log.info("bot_shutdown", instance_id=self.instance_id)
        await super().close()

    async def on_ready(self) -> None:
        log.info("CTA Verification bot online as %s (%s)", self.user, getattr(self.user, "id", "?"))
        for guild in self.guilds:
            try:
                await self.repo.ensure_guild(
                    guild.id,
                    guild.name,
                    {
                        "hash_retention_days": self.settings.hash_retention_days,
                        "review_retention_days": self.settings.review_retention_days,
                    },
                )
            except Exception:
                log.exception("Could not register guild %s", guild.id)
            await self.refresh_invites(guild)

    async def refresh_invites(self, guild: discord.Guild) -> None:
        try:
            invites = await guild.invites()
        except Exception:
            return
        self.invite_cache[guild.id] = {inv.code: (inv.uses or 0) for inv in invites}

    async def on_invite_create(self, invite: discord.Invite) -> None:
        if invite.guild is None:
            return
        self.invite_cache.setdefault(invite.guild.id, {})[invite.code] = invite.uses or 0

    async def on_invite_delete(self, invite: discord.Invite) -> None:
        if invite.guild is not None:
            self.invite_cache.get(invite.guild.id, {}).pop(invite.code, None)

    async def track_join_invite(self, guild: discord.Guild) -> tuple[str | None, str]:
        try:
            current = await guild.invites()
        except Exception:
            current = []
        cached = self.invite_cache.get(guild.id)
        used_code: str | None = None
        new_cache: dict[str, int] = {}
        for inv in current:
            uses = inv.uses or 0
            new_cache[inv.code] = uses
            if cached is not None and uses > cached.get(inv.code, uses):
                used_code = inv.code
        self.invite_cache[guild.id] = new_cache
        if used_code:
            return used_code, "invite"
        if getattr(guild, "vanity_url_code", None):
            return guild.vanity_url_code, "vanity"
        return None, "unknown"

    async def on_member_join(self, member: discord.Member) -> None:
        guild = member.guild
        try:
            guild_row = await self.repo.ensure_guild(
                guild.id,
                guild.name,
                {
                    "hash_retention_days": self.settings.hash_retention_days,
                    "review_retention_days": self.settings.review_retention_days,
                },
            )
            if not guild_row.get("verified_role_id"):
                return
            verified_role = guild.get_role(int(guild_row["verified_role_id"]))
            if verified_role and verified_role in member.roles:
                return
            if member.bot:
                return
            invite_code, join_method = await self.track_join_invite(guild)
            # Do not DM a link on join. The member gets a private link from the
            # Verify panel button or /cta verify when they are ready.
            await self.issue_link(guild, member, invite_code, join_method, notify=False)
        except Exception:
            log.exception("on_member_join failed for %s in %s", member.id, guild.id)

    async def issue_link(
        self,
        guild: discord.Guild,
        member: discord.abc.User,
        invite_code: str | None,
        join_method: str,
        notify: bool = True,
    ) -> str:
        return await issue_verify_link(self.settings, self.repo, guild, member, invite_code, join_method, notify=notify)

    @tasks.loop(seconds=POLL_SECONDS)
    async def apply_decisions(self) -> None:
        await self.apply_grants()
        await self.apply_bans()
        await self.apply_flag_role_removals()
        await self.post_logs()
        await self.deliver_log_events()

    @apply_decisions.before_loop
    async def before_apply(self) -> None:
        await self.wait_until_ready()

    async def apply_grants(self) -> None:
        try:
            pending = await self.repo.pending_role_grants()
        except Exception:
            record_background_task_failure("apply_grants")
            log.exception("pending_role_grants failed")
            return
        for row in pending:
            guild = self.get_guild(int(row["guild_id"]))
            try:
                if guild is None:
                    continue
                role = guild.get_role(int(row["verified_role_id"]))
                if role is None:
                    continue
                member = guild.get_member(int(row["discord_id"]))
                if member is None:
                    try:
                        member = await guild.fetch_member(int(row["discord_id"]))
                    except discord.NotFound:
                        member = None
                if member is None:
                    continue
                if role not in member.roles:
                    await member.add_roles(role, reason="CTA Verification passed")
                    try:
                        await member.send(f"CTA Verification: you are verified in **{guild.name}**. Welcome in.")
                    except Exception:
                        pass
                    await emit_event(
                        self.repo,
                        guild.id,
                        "admin.roles_changed",
                        dedupe_key=f"grant:{row['id']}",
                        user_id=int(row["discord_id"]),
                        decision="verified role granted",
                        risk="low",
                        detection="role_grant",
                        summary=f"Verified role granted in {guild.name}",
                    )
                await self.repo.mark_role_applied(row["id"])
            except discord.Forbidden:
                log.error("Missing permission to add verified role in guild %s", row["guild_id"])
            except Exception:
                log.exception("Grant failed for verification %s", row["id"])

    async def apply_bans(self) -> None:
        try:
            pending = await self.repo.pending_ban_applications()
        except Exception:
            record_background_task_failure("apply_bans")
            log.exception("pending_ban_applications failed")
            return
        for row in pending:
            guild = self.get_guild(int(row["guild_id"]))
            try:
                if guild is None:
                    continue
                reason = str(row.get("decision_note") or "Confirmed alt account")[:400]
                try:
                    await guild.ban(
                        discord.Object(id=int(row["discord_id"])),
                        reason=f"CTA Verification: {reason}",
                        delete_message_seconds=0,
                    )
                except discord.NotFound:
                    pass
                except discord.Forbidden:
                    log.error("Missing ban permission in guild %s", row["guild_id"])
                    continue
                await self.repo.mark_ban_applied(row["id"])
            except Exception:
                log.exception("Ban failed for verification %s", row["id"])

    async def apply_flag_role_removals(self) -> None:
        try:
            flags = await self.repo.flags_pending_role_removal()
        except Exception:
            record_background_task_failure("apply_flag_role_removals")
            log.exception("flags_pending_role_removal failed")
            return
        for flag in flags:
            guild = self.get_guild(int(flag["guild_id"]))
            try:
                if guild is None:
                    continue
                role = guild.get_role(int(flag["verified_role_id"])) if flag.get("verified_role_id") else None
                if role is None:
                    continue
                member = guild.get_member(int(flag["discord_id"]))
                if member is None:
                    try:
                        member = await guild.fetch_member(int(flag["discord_id"]))
                    except discord.NotFound:
                        member = None
                if member is None:
                    continue
                if role in member.roles:
                    await member.remove_roles(
                        role, reason=f"CTA Verification: flagged linked account ({flag.get('reason', '')})"
                    )
                await self.repo.mark_flag_role_removed(flag["id"])
            except discord.Forbidden:
                log.error("Missing permission to remove role in guild %s", flag["guild_id"])
            except Exception:
                log.exception("Flag role removal failed for flag %s", flag["id"])

    async def post_logs(self) -> None:
        try:
            pending = await self.repo.pending_log_posts()
        except Exception:
            record_background_task_failure("post_logs")
            log.exception("pending_log_posts failed")
            return
        for row in pending:
            guild = self.get_guild(int(row["guild_id"]))
            try:
                channel = None
                if guild is not None and row.get("log_channel_id"):
                    channel = guild.get_channel(int(row["log_channel_id"]))
                if channel is not None and isinstance(channel, discord.TextChannel) and row.get("card"):
                    card = dict(row["card"])
                    card["status"] = row["status"]
                    if not card.get("alt_evidence"):
                        card["alt_evidence"] = list(row.get("alt_evidence") or [])
                    if not card.get("alt_decision"):
                        card["alt_decision"] = str(row.get("alt_decision") or "")
                    if not card.get("alt_confidence"):
                        card["alt_confidence"] = float(row.get("alt_confidence") or 0.0)
                    content = None
                    allowed_mentions = discord.AllowedMentions.none()
                    if card_is_alt_alert(card, str(row["status"])) and guild is not None:
                        default_role = getattr(guild, "default_role", None)
                        roles = []
                        for role_id in alt_alert_role_ids(row.get("security_settings")):
                            role = guild.get_role(role_id)
                            if role is not None and role != default_role and role not in roles:
                                roles.append(role)
                        if roles:
                            content = " ".join(role.mention for role in roles)
                            allowed_mentions = discord.AllowedMentions(roles=roles, users=False, everyone=False)
                    await channel.send(
                        content=content,
                        embed=build_card_embed(card),
                        allowed_mentions=allowed_mentions,
                    )
                await self.repo.mark_log_posted(row["id"])
            except Exception:
                log.exception("Log post failed for verification %s", row["id"])

    async def deliver_log_events(self) -> None:
        """Deliver queued structured events with retry and category filters."""
        try:
            pending = await self.repo.pending_log_events()
        except Exception:
            record_background_task_failure("deliver_log_events")
            log.exception("pending_log_events failed")
            return
        for row in pending:
            try:
                guild = self.get_guild(int(row["guild_id"]))
                cats = normalize_log_categories(row.get("log_categories"))
                if not cats.get(str(row.get("category")), True):
                    await self.repo.mark_log_event_delivered(row["id"], None)
                    continue
                # Verification-check attempt events are shown in the log channel
                # as the verification card (posted by post_logs). Do not send
                # compact event embeds for the same attempt on top of the card.
                # Other verification-keyed events (started, expired, attempt
                # limit) have no card and must still be delivered.
                dedupe_key = str(row.get("dedupe_key") or "")
                if dedupe_key.startswith("verification:") and ":attempt:" in dedupe_key:
                    await self.repo.mark_log_event_delivered(row["id"], None)
                    continue
                channel_id = row.get("channel_id") or row.get("log_channel_id")
                channel = guild.get_channel(int(channel_id)) if guild is not None and channel_id else None
                if channel is None or not isinstance(channel, discord.TextChannel):
                    delay = min(300, 15 * (2 ** int(row.get("attempts") or 0)))
                    await self.repo.mark_log_event_retry(row["id"], "Log channel is not available", delay)
                    continue
                content = None
                allowed_mentions = discord.AllowedMentions.none()
                if is_alt_alert(row.get("event_type")) and guild is not None:
                    default_role = getattr(guild, "default_role", None)
                    roles = []
                    for role_id in alt_alert_role_ids(row.get("security_settings")):
                        role = guild.get_role(role_id)
                        if role is not None and role != default_role and role not in roles:
                            roles.append(role)
                    if roles:
                        content = " ".join(role.mention for role in roles)
                        allowed_mentions = discord.AllowedMentions(roles=roles, users=False, everyone=False)
                await channel.send(content=content, embed=build_log_embed(row), allowed_mentions=allowed_mentions)
                await self.repo.mark_log_event_delivered(row["id"], channel.id)
            except Exception as exc:
                delay = min(300, 15 * (2 ** int(row.get("attempts") or 0)))
                try:
                    await self.repo.mark_log_event_retry(row["id"], str(exc)[:250], delay)
                except Exception:
                    log.exception("Could not record log delivery failure for event %s", row.get("id"))

    @tasks.loop(seconds=CLEANUP_SECONDS)
    async def cleanup_worker(self) -> None:
        try:
            counts = await self.repo.cleanup()
            if any(counts.values()):
                log.info("Cleanup: %s", counts)
        except Exception:
            record_background_task_failure("cleanup")
            log.exception("Cleanup failed")

    @cleanup_worker.before_loop
    async def before_cleanup(self) -> None:
        await self.wait_until_ready()
        await asyncio.sleep(30)


# ---------------------------------------------------------------------------
# Shared command helpers
# ---------------------------------------------------------------------------

vouch_group = app_commands.Group(name="cta", description="CTA Verification controls")
verification_group = app_commands.Group(
    name="verification", description="Verification setup, panels and statistics", parent=vouch_group
)
security_group = app_commands.Group(
    name="security", description="Security rules, blocked users and exemptions", parent=vouch_group
)
logging_group = app_commands.Group(
    name="logging", description="Event logging channels, categories and retention", parent=vouch_group
)
logs_group = app_commands.Group(
    name="logs", description="Ping roles in the log channel when an alt is detected", parent=vouch_group
)
config_group = app_commands.Group(
    name="config", description="Server configuration, import, export and history", parent=vouch_group
)
profile_group = app_commands.Group(
    name="profile", description="Profile cards and verification history", parent=vouch_group
)


async def _error(interaction: discord.Interaction, message: str) -> None:
    is_done = getattr(interaction.response, "is_done", None)
    if callable(is_done) and is_done():
        await interaction.followup.send(message, ephemeral=True)
    else:
        await interaction.response.send_message(message, ephemeral=True)


async def _require_manage(interaction: discord.Interaction) -> discord.Guild | None:
    if interaction.guild is None or not isinstance(interaction.user, discord.Member):
        await _error(interaction, "Use this command inside a server.")
        return None
    perms = interaction.user.guild_permissions
    if not (getattr(perms, "manage_guild", False) or getattr(perms, "administrator", False)):
        await _error(interaction, "You need the **Manage Server** permission to use this command.")
        return None
    return interaction.guild


def _is_moderator(member: Any) -> bool:
    perms = getattr(member, "guild_permissions", None)
    if perms is None:
        return False
    return bool(
        getattr(perms, "manage_guild", False)
        or getattr(perms, "administrator", False)
        or getattr(perms, "manage_messages", False)
        or getattr(perms, "moderate_members", False)
    )


async def _guild_configured(
    interaction: discord.Interaction, guild: discord.Guild
) -> tuple[VouchBot, dict[str, Any]] | tuple[None, None]:
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    row = await bot.repo.get_guild(guild.id)
    if not row or not row.get("verified_role_id"):
        await _error(interaction, "Verification is not set up here yet. Run `/cta verification setup` first.")
        return None, None
    return bot, row


async def _audit(
    bot: VouchBot,
    guild: discord.Guild,
    actor: discord.abc.User,
    action: str,
    *,
    event_type: str | None = None,
    details: dict[str, Any] | None = None,
    target_type: str = "guild",
    target_id: str | None = None,
) -> None:
    try:
        await bot.repo.add_audit(
            guild_id=guild.id,
            actor_id=int(actor.id),
            actor_name=str(actor),
            action=action,
            target_type=target_type,
            target_id=target_id or str(guild.id),
            details={"via": "discord", **(details or {})},
        )
    except Exception:
        log.exception("Audit write failed for guild %s", guild.id)
    if event_type:
        await emit_event(
            bot.repo,
            guild.id,
            event_type,
            user_id=None,
            moderator_id=int(actor.id),
            moderator_name=str(actor),
            decision=action,
            risk="low",
            detection="moderator_command",
            summary=f"{action} via Discord command",
            details=details or {},
        )


class ConfirmView(discord.ui.View):
    """Two-button confirmation prompt for destructive commands."""

    def __init__(
        self, action: Callable[[discord.Interaction], Awaitable[None]], *, confirm_label: str = "Confirm"
    ) -> None:
        super().__init__(timeout=60)
        self.action = action
        confirm = discord.ui.Button(label=confirm_label, style=discord.ButtonStyle.danger)
        cancel = discord.ui.Button(label="Cancel", style=discord.ButtonStyle.secondary)
        confirm.callback = self._confirm
        cancel.callback = self._cancel
        self.add_item(confirm)
        self.add_item(cancel)

    async def _confirm(self, interaction: discord.Interaction) -> None:
        for child in self.children:
            child.disabled = True
        try:
            await interaction.response.defer()
            await self.action(interaction)
            await interaction.edit_original_response(content="Done. The action was recorded.", view=self)
        except Exception as exc:
            log.exception("Confirmation action failed")
            await interaction.edit_original_response(content=f"Action failed: {str(exc)[:200]}", view=self)

    async def _cancel(self, interaction: discord.Interaction) -> None:
        for child in self.children:
            child.disabled = True
        await interaction.response.edit_message(content="Cancelled. Nothing changed.", view=self)


# ---------------------------------------------------------------------------
# Autocomplete callbacks
# ---------------------------------------------------------------------------


async def autocomplete_config_key(interaction: discord.Interaction, current: str) -> list[app_commands.Choice[str]]:
    needle = (current or "").lower()
    return [
        app_commands.Choice(name=f"{key} — {label}"[:100], value=key)
        for key, label in CONFIG_KEYS.items()
        if needle in key.lower() or needle in label.lower()
    ][:25]


async def autocomplete_log_category(interaction: discord.Interaction, current: str) -> list[app_commands.Choice[str]]:
    needle = (current or "").lower()
    return [
        app_commands.Choice(name=cat, value=cat)
        for cat in (CATEGORY_VERIFICATION, CATEGORY_SECURITY, CATEGORY_ADMIN)
        if needle in cat
    ]


async def autocomplete_blocked(interaction: discord.Interaction, current: str) -> list[app_commands.Choice[str]]:
    guild = interaction.guild
    if guild is None:
        return []
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    try:
        rows = await bot.repo.list_banned(guild.id, limit=25)
    except Exception:
        return []
    needle = (current or "").lower()
    choices = []
    for row in rows:
        label = f"{row.get('username') or 'unknown'} ({row['discord_id']})"
        if needle in label.lower() or needle in str(row["discord_id"]):
            choices.append(app_commands.Choice(name=label[:100], value=str(row["discord_id"])))
    return choices[:25]


# ---------------------------------------------------------------------------
# Verification commands
# ---------------------------------------------------------------------------


@verification_group.command(
    name="setup", description="Set the verified role, verification channel and optional log channel"
)
@app_commands.describe(
    role="Role granted after a member passes verification",
    channel="Channel for verification notices and the panel",
    logs="Optional channel for verification decision cards and logs",
)
@app_commands.default_permissions(manage_guild=True)
async def vouch_setup(
    interaction: discord.Interaction,
    role: discord.Role,
    channel: discord.TextChannel,
    logs: discord.TextChannel | None = None,
):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    await bot.repo.ensure_guild(
        guild.id,
        guild.name,
        {
            "hash_retention_days": bot.settings.hash_retention_days,
            "review_retention_days": bot.settings.review_retention_days,
        },
    )
    fields = {
        "verified_role_id": role.id,
        "verification_channel_id": channel.id,
        "log_channel_id": logs.id if logs else None,
    }
    await bot.repo.update_guild(guild.id, fields)
    await _audit(
        bot,
        guild,
        interaction.user,
        "settings.updated",
        event_type="admin.roles_changed",
        details={"changed": sorted(fields.keys())},
    )
    embed = discord.Embed(
        title=f"{BRAND} · Setup complete",
        description="Members now see a Verify button. Links are sent privately only.",
        color=ACCENT,
    )
    embed.add_field(name="Verified role", value=role.mention, inline=True)
    embed.add_field(name="Verification channel", value=channel.mention, inline=True)
    embed.add_field(name="Log channel", value=logs.mention if logs else "Not set", inline=True)
    embed.add_field(
        name="Next step",
        value="Run `/cta verification panel` in your verify channel. Then check `/cta verification test`.",
        inline=False,
    )
    await interaction.response.send_message(
        embed=embed, ephemeral=True, allowed_mentions=discord.AllowedMentions.none()
    )
    if logs is not None:
        try:
            await logs.send(
                embed=discord.Embed(
                    title=f"{BRAND} · Logging connected",
                    description=f"Decision cards and security events will appear here. Set up by {interaction.user.mention}.",
                    color=ACCENT,
                )
            )
        except Exception:
            pass


@verification_group.command(
    name="panel", description="Post a verification panel with a persistent Verify button in this channel"
)
@app_commands.default_permissions(manage_guild=True)
async def vouch_panel(interaction: discord.Interaction):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    row = await bot.repo.get_guild(guild.id)
    if not row or not row.get("verified_role_id"):
        await interaction.response.send_message("Run `/cta verification setup` first.", ephemeral=True)
        return
    channel = interaction.channel
    if channel is None or not callable(getattr(channel, "send", None)):
        await interaction.response.send_message("Use this command in a text channel.", ephemeral=True)
        return
    embed = build_panel_embed(guild.name)
    view = VerifyPanelView(bot.settings, bot.repo)
    try:
        await channel.send(embed=embed, view=view)
    except discord.HTTPException:
        log.exception("Could not post verification panel in guild %s", guild.id)
        await interaction.response.send_message(
            "Could not post the panel in this channel. Check my Send Messages permission.", ephemeral=True
        )
        return
    await _audit(
        bot,
        guild,
        interaction.user,
        "panel.created",
        event_type="admin.panel_created",
        details={"channel_id": getattr(channel, "id", None)},
    )
    await interaction.response.send_message(
        "Verification panel posted. Members get their link in a private reply.", ephemeral=True
    )


@verification_group.command(name="link", description="Send a new private verification link to one member")
@app_commands.describe(member="Member who needs a new private verification link")
@app_commands.default_permissions(manage_guild=True)
async def vouch_link(interaction: discord.Interaction, member: discord.Member):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    row = await bot.repo.get_guild(guild.id)
    if not row or not row.get("verified_role_id"):
        await interaction.response.send_message("Run `/cta verification setup` first.", ephemeral=True)
        return
    if member.bot:
        await _error(interaction, "Bots do not verify.")
        return
    await interaction.response.defer(ephemeral=True)
    await bot.issue_link(guild, member, None, "mod_link", notify=True)
    await _audit(bot, guild, interaction.user, "verification.link_issued", details={"target_id": member.id})
    await interaction.followup.send(
        f"A private link was sent to {member.mention} by DM. If their DMs are closed, they can click **Verify** or run `/cta verify`. The link is never posted publicly.",
        ephemeral=True,
        allowed_mentions=discord.AllowedMentions.none(),
    )


@verification_group.command(name="requirements", description="Set account-age and score requirements for this server")
@app_commands.describe(
    min_account_age_days="Minimum Discord account age in days (0 turns it off)",
    review_threshold="Points for moderator review",
    block_threshold="Points to block",
)
@app_commands.default_permissions(manage_guild=True)
async def vouch_requirements(
    interaction: discord.Interaction,
    min_account_age_days: app_commands.Range[int, 0, 3650] | None = None,
    review_threshold: app_commands.Range[int, 0, 1000] | None = None,
    block_threshold: app_commands.Range[int, 1, 2000] | None = None,
):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot, row = await _guild_configured(interaction, guild)
    if bot is None or row is None:
        return
    fields: dict[str, Any] = {}
    if min_account_age_days is not None:
        fields["min_account_age_days"] = int(min_account_age_days)
    new_review = int(review_threshold if review_threshold is not None else row.get("review_threshold", 25))
    new_block = int(block_threshold if block_threshold is not None else row.get("block_threshold", 55))
    if new_block <= new_review:
        await _error(interaction, "The block threshold must be greater than the review threshold.")
        return
    if review_threshold is not None:
        fields["review_threshold"] = new_review
    if block_threshold is not None:
        fields["block_threshold"] = new_block
    if not fields:
        await _error(interaction, "Give at least one value to change.")
        return
    await bot.repo.update_guild(guild.id, fields)
    await _audit(
        bot, guild, interaction.user, "settings.security_updated", event_type="admin.security_changed", details=fields
    )
    embed = discord.Embed(title=f"{BRAND} · Requirements updated", color=ACCENT)
    embed.add_field(
        name="Minimum account age",
        value=f"{fields.get('min_account_age_days', row.get('min_account_age_days', 0))} days",
        inline=True,
    )
    embed.add_field(name="Review at", value=f"{new_review} points", inline=True)
    embed.add_field(name="Block at", value=f"{new_block} points", inline=True)
    embed.set_footer(text="Confirmed VPN, proxy and Tor connections are always rejected immediately.")
    await interaction.response.send_message(embed=embed, ephemeral=True)


@verification_group.command(name="stats", description="Show verification statistics for this server")
@app_commands.default_permissions(manage_guild=True)
async def vouch_stats(interaction: discord.Interaction):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot, row = await _guild_configured(interaction, guild)
    if bot is None or row is None:
        return
    counts = await bot.repo.count_by_status(guild.id)
    total = sum(counts.values())
    approved = counts.get(STATUS_APPROVED, 0)
    review = counts.get(STATUS_REVIEW, 0)
    blocked = counts.get(STATUS_BLOCKED, 0) + counts.get(STATUS_BANNED, 0)
    rate = f"{(approved / total * 100):.1f}%" if total else "0%"
    log_counts = (
        await bot.repo.count_log_events_by_type(guild.id) if hasattr(bot.repo, "count_log_events_by_type") else {}
    )
    security_total = sum(v for k, v in log_counts.items() if k.startswith("security."))
    embed = discord.Embed(title=f"{BRAND} · Verification statistics", color=ACCENT)
    embed.add_field(name="Total attempts", value=str(total), inline=True)
    embed.add_field(name="Approved", value=str(approved), inline=True)
    embed.add_field(name="Awaiting review", value=str(review), inline=True)
    embed.add_field(name="Blocked / banned", value=str(blocked), inline=True)
    embed.add_field(name="Approval rate", value=rate, inline=True)
    embed.add_field(name="Security events", value=str(security_total), inline=True)
    embed.set_footer(text="Counts cover records kept for this server's retention period.")
    await interaction.response.send_message(embed=embed, ephemeral=True)


@verification_group.command(name="attempts", description="Show recent verification attempts for a member")
@app_commands.describe(member="Member to inspect", limit="Number of recent attempts (1-15)")
@app_commands.default_permissions(manage_guild=True)
async def vouch_attempts(
    interaction: discord.Interaction, member: discord.Member, limit: app_commands.Range[int, 1, 15] = 5
):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    rows = [
        r for r in await bot.repo.list_verifications_by_discord(member.id, limit=50) if int(r["guild_id"]) == guild.id
    ][: int(limit)]
    embed = discord.Embed(title=f"{BRAND} · Verification attempts", color=ACCENT)
    if not rows:
        embed.description = "No verification attempts found for this member."
    else:
        lines = []
        for r in rows:
            when = r.get("created_at")
            when_text = (
                when.strftime("%d %b %Y %H:%M UTC") if isinstance(when, dt.datetime) else str(when or "unknown")[:16]
            )
            code = f" · {r.get('rejection_code')}" if r.get("rejection_code") else ""
            lines.append(f"• `{str(r['id'])[:8]}` {when_text} · **{r.get('status')}** · {r.get('points', 0)} pts{code}")
        embed.description = "\n".join(lines)[:4000]
    await interaction.response.send_message(embed=embed, ephemeral=True)


@verification_group.command(name="test", description="Test roles, channels and logging for this server")
@app_commands.default_permissions(manage_guild=True)
async def vouch_test(interaction: discord.Interaction):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot, row = await _guild_configured(interaction, guild)
    if bot is None or row is None:
        return
    checks: list[tuple[str, bool, str]] = []
    role = guild.get_role(int(row["verified_role_id"])) if row.get("verified_role_id") else None
    checks.append(("Verified role", role is not None, role.mention if role else "Role not found"))
    if role is not None:
        me = guild.me
        top_ok = me is not None and getattr(me, "top_role", None) is not None and me.top_role.position > role.position
        checks.append(
            (
                "Role order",
                top_ok,
                "My role is above the verified role" if top_ok else "Move my bot role above the verified role",
            )
        )
    channel = guild.get_channel(int(row["verification_channel_id"])) if row.get("verification_channel_id") else None
    checks.append(
        (
            "Verification channel",
            isinstance(channel, discord.TextChannel),
            channel.mention if channel else "Channel not found",
        )
    )
    log_channel = guild.get_channel(int(row["log_channel_id"])) if row.get("log_channel_id") else None
    checks.append(
        (
            "Log channel",
            isinstance(log_channel, discord.TextChannel),
            log_channel.mention if log_channel else "Log channel not set (logs will not be delivered)",
        )
    )
    cats = normalize_log_categories(row.get("log_categories"))
    checks.append(
        ("Log categories", any(cats.values()), ", ".join(k for k, v in cats.items() if v) or "All categories disabled")
    )
    embed = discord.Embed(title=f"{BRAND} · Configuration test", color=ACCENT)
    embed.description = "\n".join(f"{'✅' if ok else '⚠️'} **{name}** — {detail}" for name, ok, detail in checks)[:4000]
    embed.set_footer(text="Run /cta logging test to send a test event to the log channel.")
    await interaction.response.send_message(
        embed=embed, ephemeral=True, allowed_mentions=discord.AllowedMentions.none()
    )


# ---------------------------------------------------------------------------
# Security commands
# ---------------------------------------------------------------------------


@security_group.command(name="overview", description="Show the security overview and detection statistics")
@app_commands.default_permissions(manage_guild=True)
async def vouch_security_overview(interaction: discord.Interaction):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot, row = await _guild_configured(interaction, guild)
    if bot is None or row is None:
        return
    counts = await bot.repo.count_by_status(guild.id)
    log_counts = (
        await bot.repo.count_log_events_by_type(guild.id) if hasattr(bot.repo, "count_log_events_by_type") else {}
    )
    bans = await bot.repo.list_banned(guild.id, limit=200)
    exemptions = await bot.repo.list_exemptions(guild.id, limit=200) if hasattr(bot.repo, "list_exemptions") else []
    embed = discord.Embed(title=f"{BRAND} · Security overview", color=ACCENT)
    embed.add_field(name="Immediate rejection", value="VPN, proxy and Tor: **on**", inline=True)
    embed.add_field(name="Minimum account age", value=f"{row.get('min_account_age_days', 0)} days", inline=True)
    embed.add_field(
        name="Thresholds",
        value=f"review {row.get('review_threshold')} / block {row.get('block_threshold')}",
        inline=True,
    )
    embed.add_field(name="Review queue", value=str(counts.get(STATUS_REVIEW, 0)), inline=True)
    embed.add_field(
        name="Blocked / banned", value=str(counts.get(STATUS_BLOCKED, 0) + counts.get(STATUS_BANNED, 0)), inline=True
    )
    embed.add_field(name="Blocked list", value=str(len(bans)), inline=True)
    embed.add_field(name="Exemptions", value=str(len(exemptions)), inline=True)
    detections = (
        ", ".join(f"{k.split('.')[-1]}: {v}" for k, v in sorted(log_counts.items()) if k.startswith("security."))
        or "None yet"
    )
    embed.add_field(name="Detections", value=detections[:1024], inline=False)
    await interaction.response.send_message(embed=embed, ephemeral=True)


@security_group.command(name="age", description="Configure the minimum Discord account age for verification")
@app_commands.describe(days="Minimum account age in days. Set 0 to turn the restriction off")
@app_commands.default_permissions(manage_guild=True)
async def vouch_security_age(interaction: discord.Interaction, days: app_commands.Range[int, 0, 3650]):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot, row = await _guild_configured(interaction, guild)
    if bot is None or row is None:
        return
    await bot.repo.update_guild(guild.id, {"min_account_age_days": int(days)})
    await _audit(
        bot,
        guild,
        interaction.user,
        "settings.age_updated",
        event_type="admin.security_changed",
        details={"min_account_age_days": int(days)},
    )
    text = (
        "Account-age restriction is now **off**."
        if days == 0
        else f"Accounts younger than **{days} days** are rejected immediately."
    )
    await interaction.response.send_message(f"{BRAND}: {text}", ephemeral=True)


@security_group.command(name="detection", description="Configure suspicious-account detection thresholds")
@app_commands.describe(review_threshold="Points for moderator review", block_threshold="Points to block")
@app_commands.default_permissions(manage_guild=True)
async def vouch_security_detection(
    interaction: discord.Interaction,
    review_threshold: app_commands.Range[int, 0, 1000] | None = None,
    block_threshold: app_commands.Range[int, 1, 2000] | None = None,
):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot, row = await _guild_configured(interaction, guild)
    if bot is None or row is None:
        return
    new_review = int(review_threshold if review_threshold is not None else row.get("review_threshold", 25))
    new_block = int(block_threshold if block_threshold is not None else row.get("block_threshold", 55))
    if new_block <= new_review:
        await _error(interaction, "The block threshold must be greater than the review threshold.")
        return
    fields = {"review_threshold": new_review, "block_threshold": new_block}
    await bot.repo.update_guild(guild.id, fields)
    await _audit(
        bot, guild, interaction.user, "settings.detection_updated", event_type="admin.security_changed", details=fields
    )
    await interaction.response.send_message(
        f"{BRAND}: suspicious-account detection set to review at **{new_review}** points and block at **{new_block}** points. Confirmed VPN, proxy and Tor connections are always rejected.",
        ephemeral=True,
    )


@security_group.command(name="events", description="Show recent security events for this server")
@app_commands.describe(limit="How many events to show (1-20)")
@app_commands.default_permissions(manage_guild=True)
async def vouch_security_events(interaction: discord.Interaction, limit: app_commands.Range[int, 1, 20] = 10):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    rows = await bot.repo.list_log_events(guild.id, CATEGORY_SECURITY, limit=int(limit))
    embed = discord.Embed(title=f"{BRAND} · Recent security events", color=ACCENT)
    if not rows:
        embed.description = "No security events recorded yet."
    else:
        lines = []
        for r in rows:
            payload = r.get("payload") or {}
            who = payload.get("username") or payload.get("user_id") or "unknown"
            risk = payload.get("risk") or "-"
            when = r.get("created_at")
            when_text = when.strftime("%d %b %H:%M") if isinstance(when, dt.datetime) else str(when or "")[:16]
            lines.append(f"• `{r.get('event_type')}` · {who} · risk {risk} · {when_text}")
        embed.description = "\n".join(lines)[:4000]
    embed.set_footer(text="Internal diagnostics. Raw network addresses and fingerprints are never logged.")
    await interaction.response.send_message(embed=embed, ephemeral=True)


@security_group.command(name="blocklist", description="Show blocked accounts for this server")
@app_commands.default_permissions(manage_guild=True)
async def vouch_blocked_list(interaction: discord.Interaction):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    rows = await bot.repo.list_banned(guild.id, limit=30)
    embed = discord.Embed(title=f"{BRAND} · Blocked accounts", color=ACCENT)
    if not rows:
        embed.description = "The blocked list is empty."
    else:
        lines = [
            f"• `{r['discord_id']}` {r.get('username') or 'unknown'} — {str(r.get('reason') or 'no reason')[:80]}"
            for r in rows
        ]
        embed.description = "\n".join(lines)[:4000]
        embed.set_footer(text=f"Showing {len(rows)} recent entries. Manage all entries in the dashboard.")
    await interaction.response.send_message(embed=embed, ephemeral=True)


@security_group.command(name="block-add", description="Add a Discord user to the blocked list")
@app_commands.describe(
    user_id="Discord user ID to block", username="Username for matching", reason="Reason for the block"
)
@app_commands.default_permissions(manage_guild=True)
async def vouch_blocked_add(
    interaction: discord.Interaction,
    user_id: str,
    username: str,
    reason: app_commands.Range[str, 1, 300] = "Blocked by moderator",
):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    if not str(user_id).strip().isdigit():
        await _error(interaction, "The user ID must be a number. Right-click a user with Developer Mode on to copy it.")
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    await bot.repo.add_banned_account(
        guild.id, int(user_id), username.strip()[:100], "", reason, int(interaction.user.id)
    )
    await _audit(
        bot,
        guild,
        interaction.user,
        "banned.added",
        event_type="admin.moderator_action",
        details={"discord_id": user_id, "username": username, "reason": reason},
        target_type="discord_user",
        target_id=str(user_id),
    )
    await interaction.response.send_message(f"{BRAND}: added `{user_id}` to the blocked list.", ephemeral=True)


@security_group.command(name="block-remove", description="Remove a Discord user from the blocked list")
@app_commands.describe(user_id="Discord user ID to remove from the blocked list")
@app_commands.autocomplete(user_id=autocomplete_blocked)
@app_commands.default_permissions(manage_guild=True)
async def vouch_blocked_remove(interaction: discord.Interaction, user_id: str):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    if not str(user_id).strip().isdigit():
        await _error(interaction, "The user ID must be a number.")
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    target_id = int(user_id)

    async def do_remove(confirm_interaction: discord.Interaction) -> None:
        await bot.repo.remove_banned(guild.id, target_id)
        await _audit(
            bot,
            guild,
            confirm_interaction.user,
            "banned.removed",
            event_type="admin.moderator_action",
            details={"discord_id": target_id},
            target_type="discord_user",
            target_id=str(target_id),
        )

    await interaction.response.send_message(
        f"Remove `{target_id}` from the blocked list? Banned hashes for this user are also deleted.",
        view=ConfirmView(do_remove, confirm_label="Remove block"),
        ephemeral=True,
    )


@security_group.command(name="exempt-list", description="Show members exempt from verification checks")
@app_commands.default_permissions(manage_guild=True)
async def vouch_exemption_list(interaction: discord.Interaction):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    rows = await bot.repo.list_exemptions(guild.id, limit=30) if hasattr(bot.repo, "list_exemptions") else []
    embed = discord.Embed(title=f"{BRAND} · Verification exemptions", color=ACCENT)
    if not rows:
        embed.description = "No exemptions. All members go through verification checks."
    else:
        lines = [
            f"• `{r['discord_id']}` {r.get('username') or 'unknown'} — {str(r.get('reason') or 'no reason')[:80]}"
            for r in rows
        ]
        embed.description = "\n".join(lines)[:4000]
    await interaction.response.send_message(embed=embed, ephemeral=True)


@security_group.command(name="exempt-add", description="Exempt a member from automatic verification checks")
@app_commands.describe(member="Member to exempt", reason="Why this member is exempt")
@app_commands.default_permissions(manage_guild=True)
async def vouch_exemption_add(
    interaction: discord.Interaction, member: discord.Member, reason: app_commands.Range[str, 1, 300] = "Trusted member"
):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    if member.bot:
        await _error(interaction, "Bots do not verify.")
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    await bot.repo.add_exemption(guild.id, member.id, str(member), reason, int(interaction.user.id))
    await _audit(
        bot,
        guild,
        interaction.user,
        "exemption.created",
        event_type="admin.exemption_created",
        details={"discord_id": member.id, "username": str(member), "reason": reason},
        target_type="discord_user",
        target_id=str(member.id),
    )
    await interaction.response.send_message(
        f"{BRAND}: {member.mention} is exempt from automatic checks. Confirmed prohibited connections can still be rejected.",
        ephemeral=True,
        allowed_mentions=discord.AllowedMentions.none(),
    )


@security_group.command(name="exempt-remove", description="Remove a member's verification exemption")
@app_commands.describe(member="Member whose exemption should be removed")
@app_commands.default_permissions(manage_guild=True)
async def vouch_exemption_remove(interaction: discord.Interaction, member: discord.Member):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]

    async def do_remove(confirm_interaction: discord.Interaction) -> None:
        removed = await bot.repo.remove_exemption(guild.id, member.id)
        await _audit(
            bot,
            guild,
            confirm_interaction.user,
            "exemption.removed",
            event_type="admin.exemption_removed",
            details={"discord_id": member.id, "removed": removed},
            target_type="discord_user",
            target_id=str(member.id),
        )
        if not removed:
            await confirm_interaction.edit_original_response(
                content=f"{member} had no exemption. Nothing changed.", view=None
            )

    await interaction.response.send_message(
        f"Remove the verification exemption for {member.mention}?",
        view=ConfirmView(do_remove, confirm_label="Remove exemption"),
        ephemeral=True,
        allowed_mentions=discord.AllowedMentions.none(),
    )


# ---------------------------------------------------------------------------
# Logging commands
# ---------------------------------------------------------------------------


@logging_group.command(name="channel", description="Set the channel for verification and security log events")
@app_commands.describe(channel="Channel for structured logs. Leave empty to show the current setting")
@app_commands.default_permissions(manage_guild=True)
async def vouch_logging_channel(interaction: discord.Interaction, channel: discord.TextChannel | None = None):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot, row = await _guild_configured(interaction, guild)
    if bot is None or row is None:
        return
    if channel is None:
        current = row.get("log_channel_id")
        await interaction.response.send_message(
            f"{BRAND}: current log channel is {f'<#{current}>' if current else 'not set'}.",
            ephemeral=True,
            allowed_mentions=discord.AllowedMentions.none(),
        )
        return
    await bot.repo.update_guild(guild.id, {"log_channel_id": channel.id})
    await _audit(
        bot,
        guild,
        interaction.user,
        "settings.log_channel_updated",
        event_type="admin.logging_changed",
        details={"log_channel_id": channel.id},
    )
    await interaction.response.send_message(
        f"{BRAND}: log channel set to {channel.mention}.",
        ephemeral=True,
        allowed_mentions=discord.AllowedMentions.none(),
    )


@logs_group.command(name="config", description="Choose up to four roles to ping when an alt is detected")
@app_commands.describe(
    role1="First role to ping when an alt is detected",
    role2="Optional second role",
    role3="Optional third role",
    role4="Optional fourth role",
    clear="Set to true to remove all ping roles",
)
@app_commands.default_permissions(manage_guild=True)
async def vouch_logs_config(
    interaction: discord.Interaction,
    role1: discord.Role | None = None,
    role2: discord.Role | None = None,
    role3: discord.Role | None = None,
    role4: discord.Role | None = None,
    clear: bool = False,
):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot, row = await _guild_configured(interaction, guild)
    if bot is None or row is None:
        return
    security_settings = dict(row.get("security_settings") or {})
    current = alt_alert_role_ids(security_settings)
    given = [role for role in (role1, role2, role3, role4) if role is not None]
    if clear:
        role_ids: list[int] = []
    elif given:
        role_ids = []
        for role in given:
            if int(role.id) not in role_ids:
                role_ids.append(int(role.id))
        role_ids = role_ids[:ALT_ALERT_MAX_ROLES]
    else:
        current_text = ", ".join(f"<@&{rid}>" for rid in current) if current else "none"
        await interaction.response.send_message(
            f"{BRAND}: alt alert roles — {current_text}. Use `/cta logs config` with roles to change them.",
            ephemeral=True,
            allowed_mentions=discord.AllowedMentions.none(),
        )
        return
    security_settings["alt_alert_role_ids"] = role_ids
    await bot.repo.update_guild(guild.id, {"security_settings": security_settings})
    await _audit(
        bot,
        guild,
        interaction.user,
        "settings.alt_alert_roles_updated",
        event_type="admin.logging_changed",
        details={"alt_alert_role_ids": role_ids},
    )
    role_text = ", ".join(f"<@&{rid}>" for rid in role_ids) if role_ids else "none"
    await interaction.response.send_message(
        f"{BRAND}: alt alerts in the log channel will ping {role_text}.",
        ephemeral=True,
        allowed_mentions=discord.AllowedMentions.none(),
    )


@logging_group.command(name="categories", description="Turn log event categories on or off")
@app_commands.describe(
    verification="Log verification events", security="Log security events", admin="Log administrative events"
)
@app_commands.default_permissions(manage_guild=True)
async def vouch_logging_categories(
    interaction: discord.Interaction,
    verification: bool | None = None,
    security: bool | None = None,
    admin: bool | None = None,
):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot, row = await _guild_configured(interaction, guild)
    if bot is None or row is None:
        return
    current = normalize_log_categories(row.get("log_categories"))
    updates = {"verification": verification, "security": security, "admin": admin}
    changed = {k: bool(v) for k, v in updates.items() if v is not None}
    if not changed:
        await interaction.response.send_message(
            f"{BRAND}: category status — " + ", ".join(f"{k}: {'on' if v else 'off'}" for k, v in current.items()),
            ephemeral=True,
        )
        return
    current.update(changed)
    await bot.repo.update_guild(guild.id, {"log_categories": current})
    await _audit(
        bot,
        guild,
        interaction.user,
        "settings.log_categories_updated",
        event_type="admin.logging_changed",
        details=current,
    )
    await interaction.response.send_message(
        f"{BRAND}: log categories — " + ", ".join(f"{k}: {'on' if v else 'off'}" for k, v in current.items()),
        ephemeral=True,
    )


@logging_group.command(name="retention", description="Set how many days structured log events are kept")
@app_commands.describe(days="Log retention in days (1-3650)")
@app_commands.default_permissions(manage_guild=True)
async def vouch_logging_retention(interaction: discord.Interaction, days: app_commands.Range[int, 1, 3650]):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot, row = await _guild_configured(interaction, guild)
    if bot is None or row is None:
        return
    await bot.repo.update_guild(guild.id, {"log_retention_days": int(days)})
    await _audit(
        bot,
        guild,
        interaction.user,
        "settings.log_retention_updated",
        event_type="admin.logging_changed",
        details={"log_retention_days": int(days)},
    )
    await interaction.response.send_message(f"{BRAND}: log events are kept for **{days}** days.", ephemeral=True)


@logging_group.command(name="test", description="Send a test log event to the configured log channel")
@app_commands.default_permissions(manage_guild=True)
async def vouch_logging_test(interaction: discord.Interaction):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot, row = await _guild_configured(interaction, guild)
    if bot is None or row is None:
        return
    channel_id = row.get("log_channel_id")
    channel = guild.get_channel(int(channel_id)) if channel_id else None
    if not isinstance(channel, discord.TextChannel):
        await _error(interaction, "No usable log channel is set. Run `/cta logging channel` first.")
        return
    embed = discord.Embed(
        title="🧪 Logging test",
        description=f"This is a test event from {BRAND}. Structured verification, security and admin events will appear in this channel.",
        color=ACCENT,
    )
    embed.add_field(name="Moderator", value=f"{interaction.user} (`{interaction.user.id}`)", inline=True)
    embed.add_field(name="Server", value=guild.name, inline=True)
    embed.set_footer(text=f"{BRAND} · No personal or network data is included in this test.")
    try:
        await channel.send(embed=embed)
    except discord.Forbidden:
        await _error(interaction, f"I cannot send messages in {channel.mention}. Check my permissions.")
        return
    await interaction.response.send_message(
        f"{BRAND}: test event sent to {channel.mention}.",
        ephemeral=True,
        allowed_mentions=discord.AllowedMentions.none(),
    )


@logging_group.command(name="events", description="Show recent structured log events")
@app_commands.describe(category="Filter by category", limit="How many events to show (1-20)")
@app_commands.autocomplete(category=autocomplete_log_category)
@app_commands.default_permissions(manage_guild=True)
async def vouch_logging_events(
    interaction: discord.Interaction, category: str | None = None, limit: app_commands.Range[int, 1, 20] = 10
):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    if category and category not in (CATEGORY_VERIFICATION, CATEGORY_SECURITY, CATEGORY_ADMIN):
        await _error(interaction, "Category must be verification, security or admin.")
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    rows = (
        await bot.repo.list_log_events(guild.id, category, limit=int(limit))
        if hasattr(bot.repo, "list_log_events")
        else []
    )
    embed = discord.Embed(title=f"{BRAND} · Recent log events", color=ACCENT)
    if not rows:
        embed.description = "No log events recorded yet."
    else:
        lines = []
        for r in rows:
            payload = r.get("payload") or {}
            who = payload.get("username") or payload.get("user_id") or payload.get("moderator_name") or "system"
            when = r.get("created_at")
            when_text = when.strftime("%d %b %H:%M") if isinstance(when, dt.datetime) else str(when or "")[:16]
            delivered = "sent" if r.get("delivered_at") else f"queued ({r.get('attempts', 0)} tries)"
            lines.append(f"• `{r.get('event_type')}` · {who} · {when_text} · {delivered}")
        embed.description = "\n".join(lines)[:4000]
    await interaction.response.send_message(embed=embed, ephemeral=True)


# ---------------------------------------------------------------------------
# Config commands
# ---------------------------------------------------------------------------


@config_group.command(name="view", description="View the full server configuration")
@app_commands.default_permissions(manage_guild=True)
async def vouch_config_view(interaction: discord.Interaction):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    row = await bot.repo.get_guild(guild.id)
    if not row:
        await _error(interaction, "This server is not configured yet. Run `/cta verification setup`.")
        return
    weights = merged_weights(row.get("weights"))
    custom_weights = {k: v for k, v in weights.items() if v != DEFAULT_WEIGHTS.get(k)}
    cats = normalize_log_categories(row.get("log_categories"))
    embed = discord.Embed(title=f"{BRAND} · Server configuration", color=ACCENT)
    embed.add_field(
        name="Verified role",
        value=f"<@&{row['verified_role_id']}>" if row.get("verified_role_id") else "Not set",
        inline=True,
    )
    embed.add_field(
        name="Verify channel",
        value=f"<#{row['verification_channel_id']}>" if row.get("verification_channel_id") else "Not set",
        inline=True,
    )
    embed.add_field(
        name="Log channel", value=f"<#{row['log_channel_id']}>" if row.get("log_channel_id") else "Not set", inline=True
    )
    embed.add_field(
        name="Review / block", value=f"{row.get('review_threshold')} / {row.get('block_threshold')} points", inline=True
    )
    embed.add_field(name="Minimum account age", value=f"{row.get('min_account_age_days', 0)} days", inline=True)
    embed.add_field(
        name="Log categories", value=", ".join(f"{k}:{'on' if v else 'off'}" for k, v in cats.items()), inline=True
    )
    alert_roles = alt_alert_role_ids(row.get("security_settings"))
    embed.add_field(
        name="Alt alert roles",
        value=", ".join(f"<@&{rid}>" for rid in alert_roles) if alert_roles else "Not set",
        inline=True,
    )
    embed.add_field(
        name="Retention",
        value=f"hashes {row.get('hash_retention_days')}d · cards {row.get('review_retention_days')}d · logs {row.get('log_retention_days', 30)}d",
        inline=True,
    )
    embed.add_field(name="Custom weights", value=str(custom_weights) if custom_weights else "Defaults", inline=False)
    embed.set_footer(text="Immediate rejection for confirmed VPN, proxy and Tor connections is always on.")
    await interaction.response.send_message(
        embed=embed, ephemeral=True, allowed_mentions=discord.AllowedMentions.none()
    )


async def _config_set_impl(interaction: discord.Interaction, key: str, value: str):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot, row = await _guild_configured(interaction, guild)
    if bot is None or row is None:
        return
    if key not in CONFIG_KEYS:
        await _error(interaction, "Unknown setting. Use autocomplete to pick a valid setting.")
        return
    if key == "name":
        new_value: Any = value.strip()[:100]
        if not new_value:
            await _error(interaction, "The server name cannot be empty.")
            return
    else:
        if not str(value).strip().isdigit():
            await _error(interaction, f"{CONFIG_KEYS[key]} must be a whole number.")
            return
        new_value = int(str(value).strip())
        bounds = CONFIG_INT_RANGES.get(key)
        if bounds is not None and not (bounds[0] <= new_value <= bounds[1]):
            await _error(interaction, f"{CONFIG_KEYS[key]} must be between {bounds[0]} and {bounds[1]}.")
            return
        if key in ("review_threshold", "block_threshold"):
            review = new_value if key == "review_threshold" else int(row.get("review_threshold", 25))
            block = new_value if key == "block_threshold" else int(row.get("block_threshold", 55))
            if block <= review:
                await _error(interaction, "The block threshold must be greater than the review threshold.")
                return
    await bot.repo.update_guild(guild.id, {key: new_value})
    await _audit(
        bot,
        guild,
        interaction.user,
        f"settings.{key}_updated",
        event_type="admin.config_changed",
        details={key: new_value},
    )
    await interaction.response.send_message(f"{BRAND}: `{key}` set to **{new_value}**.", ephemeral=True)


@config_group.command(name="set", description="Change one server setting")
@app_commands.describe(key="Setting to change", value="New value")
@app_commands.autocomplete(key=autocomplete_config_key)
@app_commands.default_permissions(manage_guild=True)
async def vouch_config_set(interaction: discord.Interaction, key: str, value: str):
    await _config_set_impl(interaction, key, value)


@config_group.command(name="reset", description="Reset one server setting to its default")
@app_commands.describe(key="Setting to reset")
@app_commands.autocomplete(key=autocomplete_config_key)
@app_commands.default_permissions(manage_guild=True)
async def vouch_config_reset(interaction: discord.Interaction, key: str):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot, row = await _guild_configured(interaction, guild)
    if bot is None or row is None:
        return
    defaults: dict[str, Any] = {
        "verified_role_id": None,
        "verification_channel_id": None,
        "log_channel_id": None,
        "review_threshold": 25,
        "block_threshold": 55,
        "hash_retention_days": 90,
        "review_retention_days": 30,
        "log_retention_days": 30,
        "min_account_age_days": 0,
        "name": guild.name,
    }
    if key not in defaults:
        await _error(interaction, "Unknown setting. Use autocomplete to pick a valid setting.")
        return

    async def do_reset(confirm_interaction: discord.Interaction) -> None:
        await bot.repo.update_guild(guild.id, {key: defaults[key]})
        await _audit(
            bot,
            guild,
            confirm_interaction.user,
            f"settings.{key}_reset",
            event_type="admin.config_changed",
            details={key: defaults[key]},
        )

    await interaction.response.send_message(
        f"Reset `{key}` to its default value (`{defaults[key]}`)?",
        view=ConfirmView(do_reset, confirm_label="Reset setting"),
        ephemeral=True,
    )


def _export_config(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": "cta-verification-config-v1",
        "verified_role_id": row.get("verified_role_id"),
        "verification_channel_id": row.get("verification_channel_id"),
        "log_channel_id": row.get("log_channel_id"),
        "review_threshold": row.get("review_threshold"),
        "block_threshold": row.get("block_threshold"),
        "min_account_age_days": row.get("min_account_age_days", 0),
        "hash_retention_days": row.get("hash_retention_days"),
        "review_retention_days": row.get("review_retention_days"),
        "log_retention_days": row.get("log_retention_days", 30),
        "log_categories": normalize_log_categories(row.get("log_categories")),
        "alt_alert_role_ids": alt_alert_role_ids(row.get("security_settings")),
        "weights": merged_weights(row.get("weights")),
    }


@config_group.command(name="export", description="Export this server's configuration as a JSON file")
@app_commands.default_permissions(manage_guild=True)
async def vouch_config_export(interaction: discord.Interaction):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    row = await bot.repo.get_guild(guild.id)
    if not row:
        await _error(interaction, "This server is not configured yet.")
        return
    data = json.dumps(_export_config(row), indent=2, default=str).encode("utf-8")
    file = discord.File(io.BytesIO(data), filename=f"cta-config-{guild.id}.json")
    await interaction.response.send_message(
        f"{BRAND}: configuration export for {guild.name}. Keep this file private; it contains server IDs only.",
        file=file,
        ephemeral=True,
    )


@config_group.command(name="import", description="Import a configuration JSON file into this server")
@app_commands.describe(file="A configuration JSON file exported by CTA Verification")
@app_commands.default_permissions(manage_guild=True)
async def vouch_config_import(interaction: discord.Interaction, file: discord.Attachment):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot, row = await _guild_configured(interaction, guild)
    if bot is None or row is None:
        return
    if file.size > 64 * 1024:
        await _error(interaction, "The configuration file is too large (64 KB maximum).")
        return
    try:
        raw = await file.read()
        payload = json.loads(raw.decode("utf-8"))
    except Exception:
        await _error(interaction, "Could not read that file as JSON.")
        return
    if not isinstance(payload, dict):
        await _error(interaction, "The configuration file must contain a JSON object.")
        return
    allowed_int = {
        "verified_role_id",
        "verification_channel_id",
        "log_channel_id",
        "review_threshold",
        "block_threshold",
        "min_account_age_days",
        "hash_retention_days",
        "review_retention_days",
        "log_retention_days",
    }
    fields: dict[str, Any] = {}
    for key in allowed_int:
        if key not in payload:
            continue
        value = payload[key]
        if value is None and key in ("verified_role_id", "verification_channel_id", "log_channel_id"):
            fields[key] = None
            continue
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            await _error(interaction, f"Invalid value for `{key}`. Import cancelled; nothing changed.")
            return
        bounds = CONFIG_INT_RANGES.get(key)
        if bounds is not None and not (bounds[0] <= value <= bounds[1]):
            await _error(interaction, f"Invalid value for `{key}`. Import cancelled; nothing changed.")
            return
        fields[key] = value
    review = fields.get("review_threshold", int(row.get("review_threshold", 25)))
    block = fields.get("block_threshold", int(row.get("block_threshold", 55)))
    if block <= review:
        await _error(interaction, "Import cancelled: the block threshold must be greater than the review threshold.")
        return
    if isinstance(payload.get("log_categories"), dict):
        fields["log_categories"] = normalize_log_categories(payload["log_categories"])
    if "alt_alert_role_ids" in payload:
        raw_roles = payload.get("alt_alert_role_ids")
        if (
            isinstance(raw_roles, list)
            and all(isinstance(v, int) and not isinstance(v, bool) and v > 0 for v in raw_roles)
            and len(raw_roles) <= ALT_ALERT_MAX_ROLES
        ):
            security_settings = dict(row.get("security_settings") or {})
            security_settings["alt_alert_role_ids"] = list(dict.fromkeys(raw_roles))
            fields["security_settings"] = security_settings
        else:
            await _error(interaction, "Invalid value for `alt_alert_role_ids`. Import cancelled; nothing changed.")
            return
    if isinstance(payload.get("weights"), dict):
        weights = {}
        for key, default in DEFAULT_WEIGHTS.items():
            if key in payload["weights"]:
                val = payload["weights"][key]
                if isinstance(val, int) and not isinstance(val, bool) and 0 <= val <= 1000 and val != default:
                    weights[key] = val
        fields["weights"] = weights
    if not fields:
        await _error(interaction, "No valid settings were found in that file. Nothing changed.")
        return

    async def do_import(confirm_interaction: discord.Interaction) -> None:
        await bot.repo.update_guild(guild.id, fields)
        await _audit(
            bot,
            guild,
            confirm_interaction.user,
            "settings.imported",
            event_type="admin.config_changed",
            details={"changed": sorted(fields.keys())},
        )

    await interaction.response.send_message(
        f"Import **{len(fields)} settings** from this file into {guild.name}? Current values for these settings will be overwritten.",
        view=ConfirmView(do_import, confirm_label="Import configuration"),
        ephemeral=True,
    )


@config_group.command(name="history", description="Show recent configuration changes")
@app_commands.describe(limit="How many changes to show (1-20)")
@app_commands.default_permissions(manage_guild=True)
async def vouch_config_history(interaction: discord.Interaction, limit: app_commands.Range[int, 1, 20] = 10):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    rows = await bot.repo.list_audit(guild.id, limit=100)
    config_rows = [r for r in rows if str(r.get("action", "")).startswith("settings.")][: int(limit)]
    embed = discord.Embed(title=f"{BRAND} · Configuration history", color=ACCENT)
    if not config_rows:
        embed.description = "No configuration changes recorded yet."
    else:
        lines = []
        for r in config_rows:
            when = r.get("created_at")
            when_text = when.strftime("%d %b %H:%M") if isinstance(when, dt.datetime) else str(when or "")[:16]
            who = r.get("actor_name") or "system"
            details = r.get("details") or {}
            changed = details.get("changed") or sorted((details or {}).keys())
            lines.append(f"• {when_text} · `{r.get('action')}` by {who} · {', '.join(map(str, changed))[:120]}")
        embed.description = "\n".join(lines)[:4000]
    await interaction.response.send_message(embed=embed, ephemeral=True)


# ---------------------------------------------------------------------------
# User profile and information commands
# ---------------------------------------------------------------------------


async def _latest_verification(bot: VouchBot, guild_id: int, discord_id: int) -> dict[str, Any] | None:
    rows = await bot.repo.list_verifications_by_discord(discord_id, limit=30)
    for row in rows:
        if int(row["guild_id"]) == int(guild_id):
            return row
    return None


@profile_group.command(name="view", description="Show a private verification profile card")
@app_commands.describe(member="Member to view. Moderators can view others; members can view themselves")
async def vouch_profile_view(interaction: discord.Interaction, member: discord.Member | None = None):
    if interaction.guild is None or not isinstance(interaction.user, discord.Member):
        await _error(interaction, "Use this command inside a server.")
        return
    guild = interaction.guild
    target = member or interaction.user
    is_self = target.id == interaction.user.id
    moderator = _is_moderator(interaction.user)
    if not is_self and not moderator:
        await _error(interaction, "You can only view your own profile card. Ask a moderator to inspect another member.")
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    row = await _latest_verification(bot, guild.id, target.id)
    if not row:
        await _error(interaction, "No verification record exists for this member in this server yet.")
        return
    card = ProfileCard.from_dict(row.get("card") or {}).to_dict()
    card["discord_id"] = target.id
    card["username"] = card.get("username") or getattr(target, "name", str(target))
    card["display_name"] = (
        card.get("display_name") or getattr(target, "global_name", "") or getattr(target, "display_name", "") or ""
    )
    status = row.get("status") or ""
    view = "moderator" if (moderator and not is_self) else "user"
    if moderator:
        view = "moderator"
    # Users only see their own card; moderators inspecting others get the mod view.
    file = await build_profile_file(
        card,
        member=target,
        view=view,
        guild_name=guild.name,
        status=status,
        verified_at=row.get("decided_at") or card.get("checked_at"),
        member_since=getattr(target, "joined_at", None),
    )
    embed = discord.Embed(
        title=f"{BRAND} · {'Moderator view' if view == 'moderator' else 'Member view'}",
        description="This card is shown only to you.",
        color=ACCENT,
    )
    embed.set_image(url="attachment://cta-verification-card.png")
    if view == "moderator":
        embed.set_footer(text="Private moderation view. Do not share outside the moderation team.")
    else:
        embed.set_footer(text="Your private profile card. It contains no raw network address or device fingerprint.")
    await interaction.response.send_message(embed=embed, file=file, ephemeral=True)


@profile_group.command(name="status", description="Check your verification status in this server")
async def vouch_profile_status(interaction: discord.Interaction):
    if interaction.guild is None or not isinstance(interaction.user, discord.Member):
        await _error(interaction, "Use this command inside a server.")
        return
    guild = interaction.guild
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    row = await bot.repo.get_guild(guild.id)
    if not row or not row.get("verified_role_id"):
        await _error(interaction, "Verification is not set up in this server yet. Ask a moderator.")
        return
    role = guild.get_role(int(row["verified_role_id"]))
    has_role = role is not None and role in interaction.user.roles
    latest = await _latest_verification(bot, guild.id, interaction.user.id)
    embed = discord.Embed(title=f"{BRAND} · Your verification status", color=ACCENT)
    embed.add_field(name="Verified role", value="Granted" if has_role else "Not granted", inline=True)
    if latest:
        embed.add_field(name="Latest attempt", value=str(latest.get("status") or "unknown"), inline=True)
        embed.add_field(
            name="Last update",
            value=(
                latest.get("updated_at").strftime("%d %b %Y %H:%M UTC")
                if isinstance(latest.get("updated_at"), dt.datetime)
                else "unknown"
            ),
            inline=True,
        )
        if latest.get("rejection_code") == "prohibited_connection":
            embed.add_field(
                name="Note",
                value="A confirmed unsupported network connection ended the last attempt. Disconnect from VPN, proxy or Tor services and ask a moderator for a new private link.",
                inline=False,
            )
        elif latest.get("status") == STATUS_BLOCKED:
            embed.add_field(
                name="Note",
                value="The last attempt was rejected. You can contact a moderator if you think this is a mistake.",
                inline=False,
            )
    else:
        embed.add_field(name="Latest attempt", value="No attempt recorded yet", inline=True)
    if not has_role:
        embed.add_field(
            name="Get a private link",
            value="Run `/cta verify` or click **Verify** on the verification panel.",
            inline=False,
        )
    await interaction.response.send_message(embed=embed, ephemeral=True)


@profile_group.command(name="history", description="View your own verification history in this server")
@app_commands.describe(member="Moderators can view another member's history")
async def vouch_profile_history(interaction: discord.Interaction, member: discord.Member | None = None):
    if interaction.guild is None or not isinstance(interaction.user, discord.Member):
        await _error(interaction, "Use this command inside a server.")
        return
    guild = interaction.guild
    target = member or interaction.user
    if target.id != interaction.user.id and not _is_moderator(interaction.user):
        await _error(interaction, "You can only view your own verification history.")
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    rows = [
        r for r in await bot.repo.list_verifications_by_discord(target.id, limit=50) if int(r["guild_id"]) == guild.id
    ][:10]
    embed = discord.Embed(title=f"{BRAND} · Verification history", color=ACCENT)
    if not rows:
        embed.description = "No verification attempts are recorded in this server."
    else:
        lines = []
        for r in rows:
            when = r.get("created_at")
            when_text = when.strftime("%d %b %Y %H:%M UTC") if isinstance(when, dt.datetime) else str(when or "")[:16]
            lines.append(f"• {when_text} · **{r.get('status')}** · reference `{str(r['id'])[:8]}`")
        embed.description = "\n".join(lines)[:4000]
    embed.set_footer(text="Private to you and authorized moderators.")
    await interaction.response.send_message(embed=embed, ephemeral=True)


@profile_group.command(name="inspect", description="Moderator-only security inspection for one member")
@app_commands.describe(member="Member to inspect")
@app_commands.default_permissions(manage_messages=True)
async def vouch_profile_inspect(interaction: discord.Interaction, member: discord.Member):
    if interaction.guild is None or not isinstance(interaction.user, discord.Member):
        await _error(interaction, "Use this command inside a server.")
        return
    if not _is_moderator(interaction.user):
        await _error(
            interaction, "You need moderator permissions (Manage Messages, Moderate Members or Manage Server)."
        )
        return
    guild = interaction.guild
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    row = await _latest_verification(bot, guild.id, member.id)
    if not row:
        await _error(interaction, "No verification record exists for this member in this server.")
        return
    card = ProfileCard.from_dict(row.get("card") or {}).to_dict()
    if not card.get("alt_evidence"):
        card["alt_evidence"] = list(row.get("alt_evidence") or [])
    status = row.get("status") or "unknown"
    exempt = await bot.repo.is_exempt(guild.id, member.id) if hasattr(bot.repo, "is_exempt") else False
    flags = (
        [f for f in (await bot.repo.list_flags(guild.id)) if int(f["discord_id"]) == member.id]
        if hasattr(bot.repo, "list_flags")
        else []
    )
    embed = discord.Embed(title=f"{BRAND} · Moderator inspection", color=ACCENT)
    embed.add_field(name="Member", value=f"{member} (`{member.id}`)", inline=True)
    embed.add_field(name="Verification", value=f"**{status}**", inline=True)
    embed.add_field(
        name="Security", value=str(card.get("security_status") or card.get("verdict") or "unknown"), inline=True
    )
    inspect_pct = effective_clean_pct(
        row.get("clean_pct", 100),
        status=status,
        points=row.get("points", 0),
        alt_decision=str(row.get("alt_decision") or ""),
        alt_confidence=row.get("alt_confidence") or 0.0,
    )
    embed.add_field(
        name="Risk", value=f"{row.get('points', 0)} points · {inspect_pct}% clean", inline=True
    )
    embed.add_field(name="Exempt", value="Yes" if exempt else "No", inline=True)
    embed.add_field(name="Linked accounts", value=str(len(card.get("linked_accounts") or [])), inline=True)
    signals = card.get("signals") or []
    if signals:
        lines = [f"• {s.get('label')} (+{s.get('points')})" for s in signals[:12]]
        embed.add_field(name="Signals", value="\n".join(lines)[:1024], inline=False)
    else:
        embed.add_field(name="Signals", value="None", inline=False)
    alt_evidence = [
        e
        for e in (card.get("alt_evidence") or [])
        if isinstance(e, dict)
        and (
            float(e.get("confidence") or 0) > 0
            or e.get("conflicts")
            or e.get("evidence_type") in ("manipulation_or_inconsistency", "evidence_retrieval_failure")
        )
    ]
    if alt_evidence:
        lines = []
        for evidence in alt_evidence[:6]:
            reason = str(evidence.get("reason") or evidence.get("evidence_type") or "Correlation evidence")[:160]
            confidence = int(round(float(evidence.get("confidence") or 0) * 100))
            lines.append(f"• {reason} ({confidence}%)")
        embed.add_field(name="Correlation evidence", value="\n".join(lines)[:1024], inline=False)
    if row.get("decision_note"):
        embed.add_field(name="Decision note", value=str(row["decision_note"])[:1024], inline=False)
    if flags:
        embed.add_field(
            name="Active flags",
            value="\n".join(str(f.get("reason") or "flagged")[:120] for f in flags[:5]),
            inline=False,
        )
    embed.set_footer(
        text="Private moderator view. Raw network addresses, fingerprints and provider data are never stored or shown."
    )
    await interaction.response.send_message(
        embed=embed, ephemeral=True, allowed_mentions=discord.AllowedMentions.none()
    )


@vouch_group.command(name="catch", description="Run a fresh alt scan on one member and show their profile card")
@app_commands.describe(member="Member to scan for alt accounts")
@app_commands.default_permissions(manage_guild=True)
async def vouch_catch(interaction: discord.Interaction, member: discord.Member):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    if getattr(member, "bot", False):
        await _error(interaction, "Bots do not have verification records.")
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    guild_row = await bot.repo.get_guild(guild.id)
    if not guild_row:
        await _error(interaction, "Verification is not set up here yet. Run `/cta verification setup` first.")
        return
    row = await _latest_verification(bot, guild.id, member.id)
    if not row:
        await _error(interaction, "No verification record exists for this member in this server. Issue a verification link first.")
        return

    await interaction.response.defer(ephemeral=True)
    try:
        result = await run_catch_scan(bot.repo, bot.settings, guild_row, row, member)
    except Exception:
        log.exception("Catch scan failed for %s in guild %s", member.id, guild.id)
        await interaction.followup.send(
            "The scan could not finish. Try again later.", ephemeral=True
        )
        return

    color = {
        "clear": 0x22C55E,
        "advisory": 0xF59E0B,
        "review": 0xF59E0B,
        "strong": 0xEF4444,
        "incomplete": ACCENT,
    }.get(result.scan_state, ACCENT)
    embed = discord.Embed(
        title=f"{BRAND} · Catch scan: {result.card.get('username') or member}",
        color=color,
        timestamp=dt.datetime.now(dt.timezone.utc),
    )
    embed.add_field(name="Member", value=f"{member} (`{member.id}`)", inline=True)
    embed.add_field(
        name="Scan result",
        value=f"**{result.scan_label}**\n`{result.alt_decision}` · {int(round(result.alt_confidence * 100))}% confidence · risk {result.account_risk}",
        inline=True,
    )
    embed.add_field(
        name="Clean", value=f"**{result.clean_pct}%** ({result.points} points)", inline=True
    )
    stored = result.stored_status or "unknown"
    if result.stored_decision:
        stored += f" · `{result.stored_decision}`"
    embed.add_field(name="Stored verification", value=stored[:1024], inline=True)
    embed.add_field(
        name="Account age", value=f"{float(result.card.get('account_age_days') or 0):.1f} days", inline=True
    )
    embed.add_field(name="Avatar", value=str(result.card.get("avatar_status") or "unknown"), inline=True)
    join = str(result.card.get("join_method") or "unknown")
    if result.card.get("invite_code"):
        join += f" (`{result.card.get('invite_code')}`)"
    embed.add_field(name="Join", value=join, inline=True)

    signals = result.card.get("signals") or []
    if signals:
        lines = [f"• {s.get('label')} **+{s.get('points')}**" for s in signals[:12]]
        embed.add_field(name="Signals (from first check)", value="\n".join(lines)[:1024], inline=False)
    else:
        embed.add_field(name="Signals (from first check)", value="None", inline=False)

    linked = result.card.get("linked_accounts") or []
    if linked:
        lines = []
        for link in linked[:8]:
            status_text = f" ({link.get('status')})" if link.get("status") else ""
            lines.append(f"• `{link.get('discord_id')}` {link.get('relation')}{status_text}")
        embed.add_field(name="Linked accounts", value="\n".join(lines)[:1024], inline=False)

    alt_evidence = [
        e
        for e in result.evidence
        if isinstance(e, dict)
        and (
            float(e.get("confidence") or 0) > 0
            or e.get("conflicts")
            or e.get("evidence_type") in ("manipulation_or_inconsistency", "evidence_retrieval_failure")
        )
    ]
    if alt_evidence:
        lines = []
        for evidence in alt_evidence[:8]:
            reason = str(evidence.get("reason") or evidence.get("evidence_type") or "Correlation evidence")[:140]
            conf = int(round(float(evidence.get("confidence") or 0) * 100))
            related = evidence.get("related_account_id")
            suffix = f" ({conf}%" + (f", account `{related}`" if related else "") + ")"
            lines.append(f"• {reason}{suffix}")
        embed.add_field(name="Correlation evidence", value="\n".join(lines)[:1024], inline=False)

    link_issued = False
    try:
        await issue_verify_link(bot.settings, bot.repo, guild, member, None, "catch", notify=True)
        link_issued = True
        await _audit(
            bot,
            guild,
            interaction.user,
            "verification.link_issued",
            details={"target_id": member.id, "source": "catch"},
        )
    except Exception:
        log.exception("Catch link issue failed for %s in guild %s", member.id, guild.id)
    if link_issued:
        link_text = (
            "A new private verification link was sent to the member by DM. "
            "The link runs a live check of IP, VPN, proxy and Tor. "
            "If their DMs are closed, they can click **Verify** or run `/cta verify`."
        )
    else:
        link_text = "A new private link could not be issued. Run `/cta verification link` to try again."
    embed.add_field(name="Live check link", value=link_text, inline=False)

    notes = (
        "The card and correlation scan use the hashes and device observation from the last verification. "
        "They cannot see a live IP, VPN, proxy or browser; the new link covers that check. "
        "This scan does not change roles or the stored decision."
    )
    if result.scan_state == "incomplete" and result.degradation:
        notes += "\nFailed sources: " + ", ".join(result.degradation[:8])
    embed.add_field(name="Scan notes", value=notes[:1024], inline=False)
    embed.set_footer(text=f"{BRAND} · Scan only. No roles or decisions changed.")

    file = await build_profile_file(
        result.card,
        member=member,
        view="moderator",
        guild_name=guild.name,
        status=result.status,
        verified_at=row.get("decided_at") or result.card.get("checked_at"),
        member_since=getattr(member, "joined_at", None),
    )
    embed.set_image(url="attachment://cta-verification-card.png")
    await interaction.followup.send(embed=embed, file=file, ephemeral=True)


@vouch_group.command(name="verify", description="Get your own private one-time verification link in this server")
async def vouch_verify(interaction: discord.Interaction):
    if interaction.guild is None or not isinstance(interaction.user, discord.Member):
        await _error(interaction, "Use this command inside a server.")
        return
    guild = interaction.guild
    member = interaction.user
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    row = await bot.repo.get_guild(guild.id)
    if not row or not row.get("verified_role_id"):
        await _error(interaction, "Verification is not set up in this server yet. Ask a moderator.")
        return
    role = guild.get_role(int(row["verified_role_id"]))
    if role is not None and role in member.roles:
        await interaction.response.send_message("You are already verified in this server.", ephemeral=True)
        return
    if member.bot:
        await _error(interaction, "Bots do not verify.")
        return
    link = await issue_verify_link(bot.settings, bot.repo, guild, member, None, "command", notify=False)
    hours = max(1, bot.settings.token_ttl_minutes // 60)
    embed = discord.Embed(
        title="My private verification link",
        description=(
            "Open this one-time link and sign in with Discord:\n"
            f"{link}\n\n"
            f"Only you can see this message. The link expires in {hours} hours and works once."
        ),
        color=ACCENT,
    )
    embed.set_footer(text="CTA Verification · Never share this link.")
    await interaction.response.send_message(embed=embed, ephemeral=True)


@vouch_group.command(name="help", description="Show how CTA Verification works and list command groups")
async def vouch_help(interaction: discord.Interaction):
    embed = discord.Embed(
        title=f"{BRAND} · Help",
        description="CTA Verification protects servers with private, privacy-first verification.",
        color=ACCENT,
    )
    embed.add_field(
        name="For members",
        value="`/cta verify` — get your private link\n`/cta profile status` — check your status\n`/cta profile view` — your private profile card\n`/cta profile history` — your attempts",
        inline=False,
    )
    embed.add_field(
        name="Verification",
        value="`/cta verification setup | panel | link | requirements | stats | attempts | test`",
        inline=False,
    )
    embed.add_field(
        name="Security",
        value="`/cta catch <member>` — fresh alt scan and profile card (Manage Server)\n`/cta security overview | age | detection | events`\n`/cta security blocklist | block-add | block-remove`\n`/cta security exempt-list | exempt-add | exempt-remove`",
        inline=False,
    )
    embed.add_field(
        name="Logging and configuration",
        value="`/cta logging channel | categories | retention | test | events`\n`/cta logs config` — roles to ping when an alt is detected\n`/cta config view | set | reset | export | import | history`",
        inline=False,
    )
    embed.set_footer(text="Administrator commands need Manage Server. Private replies are visible only to you.")
    await interaction.response.send_message(embed=embed, ephemeral=True)


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------


async def main() -> None:
    settings = get_settings()
    configure_logging(
        level=getattr(settings, "log_level", "INFO"),
        json_output=bool(getattr(settings, "log_json", True)),
    )
    logging.getLogger("discord").setLevel(logging.WARNING)
    settings.require("discord_bot_token", "database_url", "session_secret", "hash_pepper")
    repo = await Repository.connect(settings.database_url)
    applied = await repo.run_migrations()
    if applied:
        log.info("Applied migrations: %s", ", ".join(applied))
    bot = VouchBot(settings, repo)
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, lambda: asyncio.create_task(bot.close()))
        except (NotImplementedError, RuntimeError):
            pass
    try:
        await bot.start(settings.discord_bot_token)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            if not bot.is_closed():
                await bot.close()
        finally:
            await repo.close()
        log.info("bot_process_stopped")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
