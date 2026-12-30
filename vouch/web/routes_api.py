"""JSON API for moderators and health checks.

Reads need a valid moderator session. Writes also need the ``X-CSRF-Token``
header that matches the session (same token as the dashboard forms use).
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request

from .. import __version__
from ..logging_system import emit_event
from ..models import STATUS_REVIEW, effective_clean_pct, strip_location_fields
from .deps import check_csrf, get_session
from .settings_utils import parse_settings

router = APIRouter(prefix="/api")


def _iso(value: Any) -> Any:
    from datetime import datetime

    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {k: _iso(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_iso(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


async def _mod_session(request: Request) -> dict[str, Any]:
    session = get_session(request)
    if not session:
        from ..monitoring.metrics import record_auth_failure

        record_auth_failure("unauthenticated")
        raise HTTPException(status_code=401, detail="Sign in with Discord.")
    return session


def _check_access(request: Request, session: dict[str, Any], guild_id: int) -> None:
    settings = request.app.state.settings
    if int(session["uid"]) in settings.superadmin_ids:
        return
    allowed = {int(g) for g in session.get("admin_guilds", [])}
    if int(guild_id) not in allowed:
        from ..monitoring.metrics import record_auth_failure

        record_auth_failure("forbidden")
        raise HTTPException(status_code=403, detail="You do not have permission to manage this server.")


async def _guild_or_404(request: Request, guild_id: int) -> dict[str, Any]:
    guild = await request.app.state.repo.get_guild(guild_id)
    if not guild:
        raise HTTPException(status_code=404, detail="Server not configured.")
    return guild


def _moderator_view(row: dict[str, Any] | None) -> dict[str, Any] | None:
    """Remove internal hash fields and location data from API responses."""
    if not isinstance(row, dict):
        return row
    clean = {k: v for k, v in row.items() if k not in ("ip_hash", "subnet_hash", "fingerprint_hash", "token_hash")}
    if clean.get("clean_pct") is not None:
        display_pct = effective_clean_pct(
            clean.get("clean_pct"),
            status=str(clean.get("status") or ""),
            points=clean.get("points") or 0,
            alt_decision=str(clean.get("alt_decision") or ""),
            alt_confidence=clean.get("alt_confidence") or 0.0,
        )
        clean["clean_pct"] = display_pct
        if isinstance(clean.get("card"), dict):
            card = dict(clean["card"])
            card["clean_pct"] = display_pct
            clean["card"] = card
    if isinstance(clean.get("card"), dict):
        clean["card"] = strip_location_fields(clean["card"])
    return clean


def _audit_view(row: dict[str, Any] | None) -> dict[str, Any] | None:
    """Remove location data from card snapshots in audit API responses."""
    if not isinstance(row, dict):
        return row
    details = row.get("details")
    if isinstance(details, dict) and isinstance(details.get("card"), dict):
        clean = dict(row)
        clean["details"] = {**details, "card": strip_location_fields(details["card"])}
        return clean
    return row


def _require_api_csrf(request: Request) -> None:
    if not check_csrf(request, request.headers.get("x-csrf-token")):
        from ..monitoring.metrics import record_auth_failure

        record_auth_failure("csrf")
        raise HTTPException(status_code=403, detail="CSRF check failed.")


@router.get("/health")
async def health():
    return {"status": "ok", "service": "vouch", "version": __version__}


@router.get("/guilds")
async def api_guilds(request: Request):
    session = await _mod_session(request)
    repo = request.app.state.repo
    settings = request.app.state.settings
    guilds = await repo.list_guilds()
    if int(session["uid"]) in settings.superadmin_ids:
        visible = guilds
    else:
        allowed = {int(g) for g in session.get("admin_guilds", [])}
        visible = [g for g in guilds if int(g["id"]) in allowed]
    return {"guilds": [_iso(g) for g in visible]}


@router.get("/guilds/{guild_id}/queue")
async def api_queue(request: Request, guild_id: int):
    session = await _mod_session(request)
    _check_access(request, session, guild_id)
    rows = await request.app.state.repo.list_verifications(guild_id, [STATUS_REVIEW], limit=100)
    return {"queue": [_iso(_moderator_view(r)) for r in rows]}


@router.get("/guilds/{guild_id}/settings")
async def api_settings_get(request: Request, guild_id: int):
    session = await _mod_session(request)
    _check_access(request, session, guild_id)
    guild = await _guild_or_404(request, guild_id)
    return {"settings": _iso(guild)}


@router.put("/guilds/{guild_id}/settings")
async def api_settings_put(request: Request, guild_id: int):
    session = await _mod_session(request)
    _require_api_csrf(request)
    _check_access(request, session, guild_id)
    guild = await _guild_or_404(request, guild_id)
    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON body.")
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="JSON object expected.")
    fields, errors = parse_settings(payload, guild)
    if errors:
        raise HTTPException(status_code=400, detail={"errors": errors})
    changed = {k: fields[k] for k in fields if guild.get(k) != fields[k]}
    updated = await request.app.state.repo.update_guild(guild_id, fields)
    if changed:
        await request.app.state.repo.add_audit(
            guild_id=guild_id,
            actor_id=int(session["uid"]),
            actor_name=session.get("uname") or "",
            action="settings.updated",
            target_type="guild",
            target_id=str(guild_id),
            details={"changed": sorted(changed.keys()), "via": "api"},
        )
        await emit_event(
            request.app.state.repo,
            guild_id,
            "admin.config_changed",
            moderator_id=int(session["uid"]),
            moderator_name=session.get("uname") or "",
            decision="settings updated",
            risk="low",
            detection="api",
            summary="Server configuration changed through the API",
            details={"changed": sorted(changed.keys())},
        )
    return {"settings": _iso(updated)}


@router.post("/guilds/{guild_id}/queue/{verification_id}/approve")
async def api_approve(request: Request, guild_id: int, verification_id: str):
    session = await _mod_session(request)
    _require_api_csrf(request)
    _check_access(request, session, guild_id)
    repo = request.app.state.repo
    verification = await repo.get_verification(verification_id)
    if not verification or int(verification["guild_id"]) != int(guild_id):
        raise HTTPException(status_code=404, detail="Verification not found.")
    if verification.get("rejection_code") == "prohibited_connection":
        raise HTTPException(status_code=409, detail="A confirmed unsupported network rejection cannot be overridden.")
    note = ""
    try:
        body = await request.json()
        if isinstance(body, dict):
            note = str(body.get("note", ""))[:500]
    except Exception:
        pass
    row = await repo.approve_verification(
        verification_id, actor_id=int(session["uid"]), actor_name=session.get("uname") or "", note=note
    )
    if row is None:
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
        detection="api",
        summary="Moderator approved a held verification",
        details={"verification_id": str(verification_id), "note": note},
    )
    return {"verification": _iso(_moderator_view(row))}


@router.post("/guilds/{guild_id}/queue/{verification_id}/confirm-alt")
async def api_confirm_alt(request: Request, guild_id: int, verification_id: str):
    session = await _mod_session(request)
    _require_api_csrf(request)
    _check_access(request, session, guild_id)
    repo = request.app.state.repo
    verification = await repo.get_verification(verification_id)
    if not verification or int(verification["guild_id"]) != int(guild_id):
        raise HTTPException(status_code=404, detail="Verification not found.")
    note = ""
    try:
        body = await request.json()
        if isinstance(body, dict):
            note = str(body.get("note", ""))[:500]
    except Exception:
        pass
    row = await repo.confirm_alt(
        verification_id, actor_id=int(session["uid"]), actor_name=session.get("uname") or "", note=note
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
        detection="api",
        summary="Moderator confirmed an alt account",
        details={"verification_id": str(verification_id), "note": note},
    )
    return {"verification": _iso(_moderator_view(row))}


@router.get("/guilds/{guild_id}/audit")
async def api_audit(request: Request, guild_id: int):
    session = await _mod_session(request)
    _check_access(request, session, guild_id)
    rows = await request.app.state.repo.list_audit(guild_id, limit=200)
    return {"audit": [_iso(_audit_view(r)) for r in rows]}


@router.get("/guilds/{guild_id}/banned")
async def api_banned(request: Request, guild_id: int):
    session = await _mod_session(request)
    _check_access(request, session, guild_id)
    rows = await request.app.state.repo.list_banned(guild_id)
    return {"banned": [_iso(r) for r in rows]}


@router.get("/guilds/{guild_id}/appeals")
async def api_appeals(request: Request, guild_id: int):
    session = await _mod_session(request)
    _check_access(request, session, guild_id)
    rows = await request.app.state.repo.list_appeals(guild_id)
    return {"appeals": [_iso(r) for r in rows]}


@router.post("/guilds/{guild_id}/appeals/{appeal_id}/{decision}")
async def api_appeal_decide(request: Request, guild_id: int, appeal_id: str, decision: str):
    if decision not in ("approve", "deny"):
        raise HTTPException(status_code=400, detail="decision must be approve or deny")
    session = await _mod_session(request)
    _require_api_csrf(request)
    _check_access(request, session, guild_id)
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
    note = ""
    try:
        body = await request.json()
        if isinstance(body, dict):
            note = str(body.get("note", ""))[:500]
    except Exception:
        pass
    row = await repo.resolve_appeal(
        appeal_id,
        approve=(decision == "approve"),
        actor_id=int(session["uid"]),
        actor_name=session.get("uname") or "",
        note=note,
    )
    if row is None:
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
        detection="api",
        summary=f"Moderator {decision}d an appeal",
        details={"appeal_id": str(appeal_id), "note": note},
    )
    return {"appeal": _iso(row), "ok": True}
