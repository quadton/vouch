"""Moderator dashboard (server-rendered). Every action requires a session for a
user with MANAGE_GUILD on the server (checked from Discord OAuth) and a valid
CSRF token. Every write is written to the audit log."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse

from ..logging_system import emit_event
from ..models import STATUS_REVIEW
from ..monitoring.dashboard import build_dashboard_snapshot
from ..scoring import DEFAULT_WEIGHTS, SIGNAL_LABELS, merged_weights
from .deps import (
    check_csrf,
    clear_cookie,
    get_session,
    load_guild_for_mod,
    mod_from_post,
    render,
)
from .settings_utils import parse_settings

router = APIRouter(prefix="/dashboard")


def _login_url(path: str) -> str:
    return f"/auth/login?flow=dashboard&next={quote(path, safe='/?=&')}"


async def _accessible_guilds(request: Request) -> list[dict[str, Any]]:
    settings = request.app.state.settings
    session = get_session(request)
    repo = request.app.state.repo
    all_guilds = await repo.list_guilds()
    if not session:
        return []
    if int(session["uid"]) in settings.superadmin_ids:
        return all_guilds
    allowed = {int(g) for g in session.get("admin_guilds", [])}
    return [g for g in all_guilds if int(g["id"]) in allowed]


@router.get("")
async def dashboard_home(request: Request):
    session = get_session(request)
    if not session:
        return RedirectResponse(url=_login_url("/dashboard"), status_code=303)
    guilds = await _accessible_guilds(request)
    is_superadmin = int(session["uid"]) in request.app.state.settings.superadmin_ids
    needs_scope = not guilds and not is_superadmin and not session.get("guilds_loaded", False)
    return render(
        request,
        "dashboard/guilds.html",
        {
            "guilds": guilds,
            "needs_scope": needs_scope,
            "reauth_url": _login_url("/dashboard"),
            "is_superadmin": int(session["uid"]) in request.app.state.settings.superadmin_ids,
        },
    )


@router.post("/logout")
async def logout(request: Request):
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf_token", ""))):
        raise HTTPException(status_code=403, detail="CSRF check failed.")
    response = RedirectResponse(url="/", status_code=303)
    clear_cookie(response, request, "vouch_session")
    clear_cookie(response, request, "vouch_pending")
    return response


@router.get("/guild/{guild_id}")
async def guild_overview(request: Request, guild_id: int):
    session, guild = await load_guild_for_mod(request, guild_id)
    repo = request.app.state.repo
    counts = await repo.count_by_status(guild_id)
    audit = await repo.list_audit(guild_id, limit=8)
    appeals = await repo.list_appeals(guild_id, status="open", limit=5)
    flags = await repo.list_flags(guild_id)
    return render(
        request,
        "dashboard/overview.html",
        {
            "guild": guild,
            "active": "overview",
            "counts": counts,
            "review_count": counts.get(STATUS_REVIEW, 0),
            "appeal_count": len(appeals),
            "flag_count": len(flags),
            "audit": audit,
            "weights": merged_weights(guild.get("weights")),
        },
    )


@router.get("/guild/{guild_id}/queue")
async def queue_page(request: Request, guild_id: int):
    session, guild = await load_guild_for_mod(request, guild_id)
    repo = request.app.state.repo
    rows = await repo.list_verifications(guild_id, [STATUS_REVIEW], limit=100)
    return render(
        request,
        "dashboard/queue.html",
        {
            "guild": guild,
            "active": "queue",
            "rows": rows,
            "saved": request.query_params.get("saved"),
        },
    )


@router.post("/guild/{guild_id}/queue/{verification_id}/approve")
async def queue_approve(request: Request, guild_id: int, verification_id: str):
    session = await mod_from_post(request, guild_id)
    form = await request.form()
    repo = request.app.state.repo
    verification = await repo.get_verification(verification_id)
    if not verification or int(verification["guild_id"]) != int(guild_id):
        raise HTTPException(status_code=404, detail="Verification not found.")
    if verification.get("rejection_code") == "prohibited_connection":
        raise HTTPException(status_code=409, detail="A confirmed unsupported network rejection cannot be overridden.")
    note = str(form.get("note", ""))[:500]
    approved = await repo.approve_verification(
        verification_id,
        actor_id=int(session["uid"]),
        actor_name=session.get("uname") or "",
        note=note,
    )
    if approved is None:
        raise HTTPException(status_code=409, detail="This verification is not in the review queue.")
    await emit_event(
        repo,
        guild_id,
        "admin.moderator_action",
        moderator_id=int(session["uid"]),
        moderator_name=session.get("uname") or "",
        user_id=int(verification["discord_id"]),
        username=verification.get("username") or "",
        decision="approved",
        risk="medium",
        detection="review_queue",
        summary="Moderator approved a held verification",
        details={"verification_id": str(verification_id), "note": note},
    )
    return RedirectResponse(url=f"/dashboard/guild/{guild_id}/queue?saved=approved", status_code=303)


@router.post("/guild/{guild_id}/queue/{verification_id}/confirm-alt")
async def queue_confirm_alt(request: Request, guild_id: int, verification_id: str):
    session = await mod_from_post(request, guild_id)
    form = await request.form()
    repo = request.app.state.repo
    verification = await repo.get_verification(verification_id)
    if not verification or int(verification["guild_id"]) != int(guild_id):
        raise HTTPException(status_code=404, detail="Verification not found.")
    note = str(form.get("note", ""))[:500]
    await repo.confirm_alt(
        verification_id,
        actor_id=int(session["uid"]),
        actor_name=session.get("uname") or "",
        note=note,
    )
    await emit_event(
        repo,
        guild_id,
        "admin.moderator_action",
        moderator_id=int(session["uid"]),
        moderator_name=session.get("uname") or "",
        user_id=int(verification["discord_id"]),
        username=verification.get("username") or "",
        decision="alt confirmed",
        risk="high",
        detection="review_queue",
        summary="Moderator confirmed an alt account",
        details={"verification_id": str(verification_id), "note": note},
    )
    return RedirectResponse(url=f"/dashboard/guild/{guild_id}/queue?saved=alt", status_code=303)


@router.get("/guild/{guild_id}/settings")
async def settings_page(request: Request, guild_id: int):
    session, guild = await load_guild_for_mod(request, guild_id)
    return render(
        request,
        "dashboard/settings.html",
        {
            "guild": guild,
            "active": "settings",
            "weights": merged_weights(guild.get("weights")),
            "default_weights": DEFAULT_WEIGHTS,
            "signal_labels": SIGNAL_LABELS,
            "saved": request.query_params.get("saved") == "1",
        },
    )


@router.post("/guild/{guild_id}/settings")
async def settings_save(request: Request, guild_id: int):
    session = await mod_from_post(request, guild_id)
    form = await request.form()
    repo = request.app.state.repo
    guild = await repo.get_guild(guild_id)
    if not guild:
        raise HTTPException(status_code=404, detail="Server not found.")
    fields, errors = parse_settings(dict(form), guild)
    if errors:
        return render(
            request,
            "dashboard/settings.html",
            {
                "guild": {
                    **guild,
                    **{k: v for k, v in fields.items() if k != "weights"},
                    "weights": fields.get("weights", guild.get("weights")),
                },
                "active": "settings",
                "weights": merged_weights(fields.get("weights", guild.get("weights"))),
                "default_weights": DEFAULT_WEIGHTS,
                "signal_labels": SIGNAL_LABELS,
                "errors": errors,
                "saved": False,
            },
            status_code=400,
        )
    changed = {k: fields[k] for k in fields if guild.get(k) != fields[k]}
    await repo.update_guild(guild_id, fields)
    if changed:
        await repo.add_audit(
            guild_id=guild_id,
            actor_id=int(session["uid"]),
            actor_name=session.get("uname") or "",
            action="settings.updated",
            target_type="guild",
            target_id=str(guild_id),
            details={"changed": sorted(changed.keys()), "weights": fields.get("weights")},
        )
        await emit_event(
            repo,
            guild_id,
            "admin.config_changed",
            moderator_id=int(session["uid"]),
            moderator_name=session.get("uname") or "",
            decision="settings updated",
            risk="low",
            detection="dashboard",
            summary="Server configuration changed in the dashboard",
            details={"changed": sorted(changed.keys())},
        )
    return RedirectResponse(url=f"/dashboard/guild/{guild_id}/settings?saved=1", status_code=303)


@router.get("/guild/{guild_id}/banned")
async def banned_page(request: Request, guild_id: int):
    session, guild = await load_guild_for_mod(request, guild_id)
    repo = request.app.state.repo
    banned = await repo.list_banned(guild_id)
    return render(
        request,
        "dashboard/banned.html",
        {"guild": guild, "active": "banned", "banned": banned, "saved": request.query_params.get("saved")},
    )


@router.post("/guild/{guild_id}/banned/add")
async def banned_add(request: Request, guild_id: int):
    session = await mod_from_post(request, guild_id)
    form = await request.form()
    repo = request.app.state.repo
    discord_raw = str(form.get("discord_id", "")).strip()
    username = str(form.get("username", "")).strip()[:100]
    reason = str(form.get("reason", "")).strip()[:300]
    if not discord_raw.isdigit() or not username:
        raise HTTPException(status_code=400, detail="Enter a numeric Discord ID and a username.")
    await repo.add_banned_account(guild_id, int(discord_raw), username, "", reason or "manual ban", int(session["uid"]))
    await repo.add_audit(
        guild_id=guild_id,
        actor_id=int(session["uid"]),
        actor_name=session.get("uname") or "",
        action="banned.added",
        target_type="discord_user",
        target_id=discord_raw,
        details={"username": username, "reason": reason},
    )
    return RedirectResponse(url=f"/dashboard/guild/{guild_id}/banned?saved=added", status_code=303)


@router.post("/guild/{guild_id}/banned/{discord_id}/remove")
async def banned_remove(request: Request, guild_id: int, discord_id: int):
    session = await mod_from_post(request, guild_id)
    repo = request.app.state.repo
    await repo.remove_banned(guild_id, discord_id)
    await repo.add_audit(
        guild_id=guild_id,
        actor_id=int(session["uid"]),
        actor_name=session.get("uname") or "",
        action="banned.removed",
        target_type="discord_user",
        target_id=str(discord_id),
        details={},
    )
    return RedirectResponse(url=f"/dashboard/guild/{guild_id}/banned?saved=removed", status_code=303)


@router.get("/guild/{guild_id}/flags")
async def flags_page(request: Request, guild_id: int):
    session, guild = await load_guild_for_mod(request, guild_id)
    repo = request.app.state.repo
    flags = await repo.list_flags(guild_id)
    return render(
        request,
        "dashboard/flags.html",
        {"guild": guild, "active": "flags", "flags": flags, "saved": request.query_params.get("saved")},
    )


@router.post("/guild/{guild_id}/flags/{flag_id}/clear")
async def flag_clear(request: Request, guild_id: int, flag_id: int):
    session = await mod_from_post(request, guild_id)
    await request.app.state.repo.clear_flag(guild_id, flag_id, int(session["uid"]), session.get("uname") or "")
    return RedirectResponse(url=f"/dashboard/guild/{guild_id}/flags?saved=cleared", status_code=303)


@router.get("/guild/{guild_id}/audit")
async def audit_page(request: Request, guild_id: int):
    session, guild = await load_guild_for_mod(request, guild_id)
    repo = request.app.state.repo
    rows = await repo.list_audit(guild_id, limit=200)
    return render(request, "dashboard/audit.html", {"guild": guild, "active": "audit", "rows": rows})


@router.get("/guild/{guild_id}/appeals")
async def appeals_page(request: Request, guild_id: int):
    session, guild = await load_guild_for_mod(request, guild_id)
    repo = request.app.state.repo
    appeals = await repo.list_appeals(guild_id)
    return render(
        request,
        "dashboard/appeals.html",
        {"guild": guild, "active": "appeals", "appeals": appeals, "saved": request.query_params.get("saved")},
    )


@router.post("/guild/{guild_id}/appeals/{appeal_id}/{decision}")
async def appeal_decide(request: Request, guild_id: int, appeal_id: str, decision: str):
    if decision not in ("approve", "deny"):
        raise HTTPException(status_code=400, detail="Unknown decision")
    session = await mod_from_post(request, guild_id)
    form = await request.form()
    repo = request.app.state.repo
    appeal = await repo.get_appeal(appeal_id)
    if not appeal or int(appeal["guild_id"]) != int(guild_id):
        raise HTTPException(status_code=404, detail="Appeal not found.")
    if decision == "approve":
        rows = [
            r
            for r in await repo.list_verifications_by_discord(int(appeal["discord_id"]), limit=10)
            if int(r["guild_id"]) == int(guild_id)
        ]
        if any(r.get("rejection_code") == "prohibited_connection" for r in rows):
            raise HTTPException(
                status_code=409, detail="A confirmed unsupported network rejection cannot be overridden."
            )
    note = str(form.get("note", ""))[:500]
    resolved = await repo.resolve_appeal(
        appeal_id,
        approve=(decision == "approve"),
        actor_id=int(session["uid"]),
        actor_name=session.get("uname") or "",
        note=note,
    )
    if resolved is None:
        raise HTTPException(status_code=409, detail="Appeal was already resolved or cannot be approved.")
    await emit_event(
        repo,
        guild_id,
        "admin.moderator_action",
        moderator_id=int(session["uid"]),
        moderator_name=session.get("uname") or "",
        user_id=int(appeal["discord_id"]),
        username=appeal.get("username") or "",
        decision=decision,
        risk="medium",
        detection="appeal",
        summary=f"Moderator {decision}d an appeal",
        details={"appeal_id": str(appeal_id), "note": note},
    )
    return RedirectResponse(url=f"/dashboard/guild/{guild_id}/appeals?saved={decision}d", status_code=303)


@router.get("/monitoring")
async def monitoring_page(request: Request):
    session = get_session(request)
    if not session:
        return RedirectResponse(url=_login_url("/dashboard/monitoring"), status_code=303)
    settings = request.app.state.settings
    if int(session.get("uid", 0)) not in settings.superadmin_ids:
        raise HTTPException(status_code=403, detail="Monitoring is restricted to platform administrators.")
    snapshot = await build_dashboard_snapshot(request.app, request.app.state.repo)
    return render(
        request,
        "dashboard/monitoring.html",
        {
            "guild": None,
            "active": "monitoring",
            "snapshot": snapshot,
            "health": snapshot["health"],
        },
    )


@router.get("/security")
async def dashboard_security(request: Request):
    return render(request, "security.html", {"dashboard_mode": True})
