"""Vouch Discord bot (gateway process).

Run on the owner's server (Orihost):  python vouch/bot/bot.py
Also works as a module:  python -m vouch.bot.bot

The bot is the ONLY process that talks to the Discord gateway and changes
roles or bans. The web app writes decisions to PostgreSQL; this process polls
the database every few seconds and applies them. No Redis is required.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import logging
import sys
from pathlib import Path

# Allow direct execution as a file: python vouch/bot/bot.py
_PROJECT_ROOT = str(Path(__file__).resolve().parents[2])
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

import discord
from discord import app_commands
from discord.ext import commands, tasks

from vouch.config import Settings, get_settings
from vouch.crypto import new_token, token_hash
from vouch.db import Repository
from vouch.models import STATUS_REVIEW

log = logging.getLogger("vouch.bot")

POLL_SECONDS = 10
CLEANUP_SECONDS = 15 * 60
VERIFY_PANEL_CUSTOM_ID = "vouch:verify_panel"


async def issue_verify_link(
    settings: Settings,
    repo: Repository,
    guild: discord.Guild,
    member: discord.abc.User,
    invite_code: str | None,
    join_method: str,
    notify: bool = True,
) -> str:
    """Create a one-time verification link and optionally DM/post it."""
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

    embed = discord.Embed(
        title=f"Verify to enter {guild.name}",
        description=(
            "Vouch keeps new members on hold until they verify.\n\n"
            f"Open this one-time link and sign in with Discord:\n{link}\n\n"
            "The link is tied to your account. It expires in "
            f"{settings.token_ttl_minutes // 60} hours."
        ),
        color=0x1F6FEB,
    )
    embed.set_footer(text="Vouch never stores your raw IP or email.")
    try:
        await member.send(embed=embed)
    except Exception:
        pass  # DMs closed; the channel message below is the fallback

    channel = None
    guild_row = await repo.get_guild(guild.id)
    if guild_row and guild_row.get("verification_channel_id"):
        channel = guild.get_channel(int(guild_row["verification_channel_id"]))
    if channel is not None and isinstance(channel, discord.TextChannel):
        try:
            await channel.send(
                f"{member.mention} please verify to get access: {link}",
                allowed_mentions=discord.AllowedMentions(users=[member], everyone=False, roles=False),
            )
        except Exception:
            log.exception("Could not post verification link in channel for guild %s", guild.id)
    return link


def build_panel_embed(guild_name: str) -> discord.Embed:
    embed = discord.Embed(
        title="Verification required",
        description=(
            f"To get access to **{guild_name}**, click the **Verify** button below.\n\n"
            "You will get a one-time link to sign in with Discord. "
            "Vouch checks new accounts for alts and VPNs, then gives you the verified role."
        ),
        color=0x1F6FEB,
    )
    embed.set_footer(text="Vouch never stores your raw IP or email.")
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
                "Vouch is not set up here yet. Ask a moderator to run /vouch setup.",
                ephemeral=True,
            )
            return
        verified_role_id = int(guild_row["verified_role_id"])
        if any(getattr(role, "id", None) == verified_role_id for role in member.roles):
            await interaction.response.send_message("You are already verified.", ephemeral=True)
            return
        link = await issue_verify_link(
            self.settings,
            self.repo,
            guild,
            member,
            None,
            "panel",
            notify=False,
        )
        hours = max(1, self.settings.token_ttl_minutes // 60)
        await interaction.response.send_message(
            "Open this one-time link and sign in with Discord to verify:\n"
            f"{link}\n\n"
            f"The link is tied to your account and expires in {hours} hours.",
            ephemeral=True,
        )


def build_card_embed(card: dict) -> discord.Embed:
    verdict = card.get("verdict") or "review"
    status = card.get("status") or ""
    color = {"pass": 0x157F3D, "review": 0x9A6700, "block": 0xB42318}.get(verdict, 0x1F6FEB)
    title = f"Verification {card.get('verdict', 'result')}: {card.get('username') or card.get('discord_id')}"
    embed = discord.Embed(title=title[:256], color=color, timestamp=dt.datetime.now(dt.timezone.utc))
    embed.add_field(name="Discord ID", value=f"`{card.get('discord_id')}`", inline=True)
    embed.add_field(name="Clean", value=f"**{card.get('clean_pct', 0)}%** ({card.get('points', 0)} points)", inline=True)
    embed.add_field(name="Account age", value=f"{float(card.get('account_age_days') or 0):.1f} days", inline=True)
    embed.add_field(name="Avatar", value=str(card.get("avatar_status") or "unknown"), inline=True)
    join = str(card.get("join_method") or "unknown")
    if card.get("invite_code"):
        join += f" (`{card.get('invite_code')}`)"
    embed.add_field(name="Join", value=join, inline=True)
    loc = card.get("ip_country") or "unknown"
    if card.get("ip_city"):
        loc += f", {card.get('ip_city')}"
    embed.add_field(name="IP location", value=loc, inline=True)
    flags = card.get("ip_flags") or []
    embed.add_field(name="IP flags", value=", ".join(flags) if flags else "none", inline=True)
    if card.get("ip_asn") or card.get("ip_organization"):
        embed.add_field(name="Network", value=str(card.get("ip_asn") or card.get("ip_organization"))[:1024], inline=False)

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

    if card.get("review_reason"):
        embed.set_footer(text=str(card.get("review_reason"))[:200])
    return embed


class VouchBot(commands.Bot):
    def __init__(self, settings: Settings, repo: Repository) -> None:
        intents = discord.Intents.default()
        intents.members = True          # needed for member join events and role grants
        intents.guilds = True
        intents.invites = True          # invite tracking
        super().__init__(command_prefix="!vouch ", intents=intents, help_command=None)
        self.settings = settings
        self.repo = repo
        # guild_id -> {invite_code: uses}
        self.invite_cache: dict[int, dict[str, int]] = {}

    # ------------------------------------------------------------------ setup
    async def setup_hook(self) -> None:
        self.tree.add_command(vouch_group)
        # Register before connecting so the Verify button works after a restart.
        self.add_view(VerifyPanelView(self.settings, self.repo))
        try:
            await self.tree.sync()
        except Exception:
            log.exception("Slash command sync failed; commands may still work in old guilds")
        self.apply_decisions.start()
        self.cleanup_worker.start()

    async def on_ready(self) -> None:
        log.info("Vouch bot online as %s (%s)", self.user, getattr(self.user, "id", "?"))
        for guild in self.guilds:
            try:
                await self.repo.ensure_guild(guild.id, guild.name, {
                    "hash_retention_days": self.settings.hash_retention_days,
                    "review_retention_days": self.settings.review_retention_days,
                })
            except Exception:
                log.exception("Could not register guild %s", guild.id)
            await self.refresh_invites(guild)

    # --------------------------------------------------------------- invites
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
        """Compare current invite uses with the cache to find the invite used."""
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
        # Vanity URL fallback
        if getattr(guild, "vanity_url_code", None):
            return guild.vanity_url_code, "vanity"
        return None, "unknown"

    # ------------------------------------------------------------ member join
    async def on_member_join(self, member: discord.Member) -> None:
        guild = member.guild
        try:
            guild_row = await self.repo.ensure_guild(guild.id, guild.name, {
                "hash_retention_days": self.settings.hash_retention_days,
                "review_retention_days": self.settings.review_retention_days,
            })
            if not guild_row.get("verified_role_id"):
                return
            verified_role = guild.get_role(int(guild_row["verified_role_id"]))
            if verified_role and verified_role in member.roles:
                return
            if member.bot:
                return
            invite_code, join_method = await self.track_join_invite(guild)
            await self.issue_link(guild, member, invite_code, join_method, notify=True)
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
        return await issue_verify_link(
            self.settings,
            self.repo,
            guild,
            member,
            invite_code,
            join_method,
            notify=notify,
        )

    # ------------------------------------------------- decision work (polling)
    @tasks.loop(seconds=POLL_SECONDS)
    async def apply_decisions(self) -> None:
        await self.apply_grants()
        await self.apply_bans()
        await self.apply_flag_role_removals()
        await self.post_logs()

    @apply_decisions.before_loop
    async def before_apply(self) -> None:
        await self.wait_until_ready()

    async def apply_grants(self) -> None:
        try:
            pending = await self.repo.pending_role_grants()
        except Exception:
            log.exception("pending_role_grants failed")
            return
        for row in pending:
            guild = self.get_guild(int(row["guild_id"]))
            try:
                if guild is None:
                    await self.repo.mark_role_applied(row["id"])
                    continue
                role = guild.get_role(int(row["verified_role_id"]))
                member = guild.get_member(int(row["discord_id"]))
                if member is None:
                    try:
                        member = await guild.fetch_member(int(row["discord_id"]))
                    except discord.NotFound:
                        member = None
                if role is not None and member is not None and role not in member.roles:
                    await member.add_roles(role, reason="Vouch verification passed")
                    try:
                        await member.send(f"You are verified in **{guild.name}**. Welcome in.")
                    except Exception:
                        pass
                await self.repo.mark_role_applied(row["id"])
            except discord.Forbidden:
                log.error("Missing permission to add verified role in guild %s", row["guild_id"])
                await self.repo.mark_role_applied(row["id"])
            except Exception:
                log.exception("Grant failed for verification %s", row["id"])

    async def apply_bans(self) -> None:
        try:
            pending = await self.repo.pending_ban_applications()
        except Exception:
            log.exception("pending_ban_applications failed")
            return
        for row in pending:
            guild = self.get_guild(int(row["guild_id"]))
            try:
                if guild is None:
                    await self.repo.mark_ban_applied(row["id"])
                    continue
                reason = str(row.get("decision_note") or "Confirmed alt account")[:400]
                try:
                    await guild.ban(discord.Object(id=int(row["discord_id"])), reason=f"Vouch: {reason}", delete_message_seconds=0)
                except discord.NotFound:
                    pass
                except discord.Forbidden:
                    log.error("Missing ban permission in guild %s", row["guild_id"])
                await self.repo.mark_ban_applied(row["id"])
            except Exception:
                log.exception("Ban failed for verification %s", row["id"])

    async def apply_flag_role_removals(self) -> None:
        try:
            flags = await self.repo.flags_pending_role_removal()
        except Exception:
            log.exception("flags_pending_role_removal failed")
            return
        for flag in flags:
            guild = self.get_guild(int(flag["guild_id"]))
            try:
                if guild is None:
                    await self.repo.mark_flag_role_removed(flag["id"])
                    continue
                role = guild.get_role(int(flag["verified_role_id"])) if flag.get("verified_role_id") else None
                member = guild.get_member(int(flag["discord_id"]))
                if role is not None and member is not None and role in member.roles:
                    await member.remove_roles(role, reason=f"Vouch: flagged linked account ({flag.get('reason', '')})")
                await self.repo.mark_flag_role_removed(flag["id"])
            except discord.Forbidden:
                log.error("Missing permission to remove role in guild %s", flag["guild_id"])
                await self.repo.mark_flag_role_removed(flag["id"])
            except Exception:
                log.exception("Flag role removal failed for flag %s", flag["id"])

    async def post_logs(self) -> None:
        try:
            pending = await self.repo.pending_log_posts()
        except Exception:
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
                    embed = build_card_embed(card)
                    await channel.send(embed=embed)
                await self.repo.mark_log_posted(row["id"])
            except Exception:
                log.exception("Log post failed for verification %s", row["id"])

    # --------------------------------------------------------- cleanup worker
    @tasks.loop(seconds=CLEANUP_SECONDS)
    async def cleanup_worker(self) -> None:
        try:
            counts = await self.repo.cleanup()
            if any(counts.values()):
                log.info("Cleanup: %s", counts)
        except Exception:
            log.exception("Cleanup failed")

    @cleanup_worker.before_loop
    async def before_cleanup(self) -> None:
        await self.wait_until_ready()
        await asyncio.sleep(30)


# ---------------------------------------------------------------------------
# Slash commands
# ---------------------------------------------------------------------------

vouch_group = app_commands.Group(name="vouch", description="Vouch verification controls")


async def _require_manage(interaction: discord.Interaction) -> discord.Guild | None:
    if interaction.guild is None or not isinstance(interaction.user, discord.Member):
        await interaction.response.send_message("Use this command inside a server.", ephemeral=True)
        return None
    if not interaction.user.guild_permissions.manage_guild:
        await interaction.response.send_message("You need the Manage Server permission.", ephemeral=True)
        return None
    return interaction.guild


@vouch_group.command(name="setup", description="Set the verified role and verification channel")
@app_commands.describe(
    role="Role granted after a member passes verification",
    channel="Channel where new members see their verification link",
    logs="Optional channel for profile cards of each decision",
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
    await bot.repo.ensure_guild(guild.id, guild.name, {
        "hash_retention_days": bot.settings.hash_retention_days,
        "review_retention_days": bot.settings.review_retention_days,
    })
    fields = {
        "verified_role_id": role.id,
        "verification_channel_id": channel.id,
        "log_channel_id": logs.id if logs else None,
    }
    await bot.repo.update_guild(guild.id, fields)
    await bot.repo.add_audit(
        guild_id=guild.id,
        actor_id=interaction.user.id,
        actor_name=str(interaction.user),
        action="settings.updated",
        target_type="guild",
        target_id=str(guild.id),
        details={"changed": sorted(fields.keys()), "via": "discord"},
    )
    await interaction.response.send_message(
        f"Vouch is set up.\nVerified role: {role.mention}\nVerification channel: {channel.mention}"
        + (f"\nLog channel: {logs.mention}" if logs else ""),
        ephemeral=True,
        allowed_mentions=discord.AllowedMentions.none(),
    )


@vouch_group.command(name="status", description="Show current Vouch settings and queue size")
@app_commands.default_permissions(manage_guild=True)
async def vouch_status(interaction: discord.Interaction):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    row = await bot.repo.get_guild(guild.id)
    if not row:
        await interaction.response.send_message("Vouch is not set up here yet. Run /vouch setup.", ephemeral=True)
        return
    counts = await bot.repo.count_by_status(guild.id)
    embed = discord.Embed(title=f"Vouch status · {guild.name}", color=0x1F6FEB)
    embed.add_field(name="Verified role", value=str(row.get("verified_role_id") or "not set"), inline=True)
    embed.add_field(name="Verify channel", value=str(row.get("verification_channel_id") or "not set"), inline=True)
    embed.add_field(name="Log channel", value=str(row.get("log_channel_id") or "not set"), inline=True)
    embed.add_field(name="Thresholds", value=f"review {row['review_threshold']} / block {row['block_threshold']}", inline=True)
    embed.add_field(name="Review queue", value=str(counts.get(STATUS_REVIEW, 0)), inline=True)
    embed.add_field(name="Retention", value=f"hashes {row['hash_retention_days']}d / cards {row['review_retention_days']}d", inline=True)
    await interaction.response.send_message(embed=embed, ephemeral=True)


@vouch_group.command(name="link", description="Create a new verification link for a member")
@app_commands.default_permissions(manage_guild=True)
async def vouch_link(interaction: discord.Interaction, member: discord.Member):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    row = await bot.repo.get_guild(guild.id)
    if not row or not row.get("verified_role_id"):
        await interaction.response.send_message("Run /vouch setup first.", ephemeral=True)
        return
    await interaction.response.defer(ephemeral=True)
    link = await bot.issue_link(guild, member, None, "mod_link", notify=True)
    await interaction.followup.send(f"New link sent to {member.mention} by DM and posted in the verify channel.", ephemeral=True)


@vouch_group.command(name="panel", description="Post a verification panel with a Verify button in this channel")
@app_commands.default_permissions(manage_guild=True)
async def vouch_panel(interaction: discord.Interaction):
    guild = await _require_manage(interaction)
    if guild is None:
        return
    bot: VouchBot = interaction.client  # type: ignore[assignment]
    row = await bot.repo.get_guild(guild.id)
    if not row or not row.get("verified_role_id"):
        await interaction.response.send_message("Run /vouch setup first.", ephemeral=True)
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
        await interaction.response.send_message("Could not post the panel in this channel.", ephemeral=True)
        return
    await interaction.response.send_message("Verification panel posted.", ephemeral=True)


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------


async def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    logging.getLogger("discord").setLevel(logging.WARNING)
    settings = get_settings()
    settings.require("discord_bot_token", "database_url", "session_secret", "hash_pepper")
    repo = await Repository.connect(settings.database_url)
    applied = await repo.run_migrations()
    if applied:
        log.info("Applied migrations: %s", ", ".join(applied))
    bot = VouchBot(settings, repo)
    try:
        await bot.start(settings.discord_bot_token)
    finally:
        await repo.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
