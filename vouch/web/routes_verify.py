"""Member-facing routes: verify landing, OAuth, check, appeals, privacy."""

from __future__ import annotations

import datetime as dt
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

from ..cloudflare.turnstile import verify_turnstile_token
from ..crypto import new_token, normalize_ip, pkce_challenge, state_hash, token_hash
from ..logging_system import emit_event
from ..models import (
    STATUS_APPROVED,
    STATUS_BANNED,
    STATUS_BLOCKED,
    STATUS_RETRY,
    STATUS_REVIEW,
    STATUS_VERIFYING,
    effective_clean_pct,
)
from ..verify_service import USER_MESSAGES, CheckInput, perform_check
from .deps import (
    STATE_COOKIE,
    STATE_TTL,
    check_csrf,
    clear_cookie,
    clear_pending,
    client_ip,
    get_pending,
    get_session,
    rate_limit,
    render,
    safe_next,
    set_cookie,
    set_pending,
    set_session,
)
from .oauth import ALLOWED_FLOWS, DiscordOAuthError, DiscordUser

router = APIRouter()


class CheckRequest(BaseModel):
    fingerprint: str = Field(default="", max_length=512)
    device_fingerprint: str = Field(default="", max_length=512)
    timezone: str | None = Field(default=None, max_length=64)
    fingerprint_version: str = Field(default="", max_length=16)
    turnstile_token: str = Field(default="", max_length=4096)
    # Structured categorized signals. Validated and normalized server-side;
    # invalid or oversized data is treated as uncertainty, never as proof.
    fingerprint_data: Any = None


def _verify_path_parts(path: str) -> tuple[int, str] | None:
    """Parse /verify/{guild_id}/{token} (ignores query string)."""
    clean = path.split("?", 1)[0].rstrip("/")
    parts = clean.split("/")
    # ["", "verify", guild_id, token]
    if len(parts) == 4 and parts[1] == "verify" and parts[2].isdigit():
        return int(parts[2]), parts[3]
    return None


# ---------------------------------------------------------------------------
# Landing
# ---------------------------------------------------------------------------


@router.get("/")
async def index(request: Request):
    return render(request, "index.html", {"session": get_session(request)})


@router.get("/verify/{guild_id}/{token}")
async def verify_landing(request: Request, guild_id: int, token: str):
    settings = request.app.state.settings
    repo = request.app.state.repo
    if not settings.session_secret:
        raise HTTPException(status_code=500, detail="Server is not configured")

    t_hash = token_hash(settings.session_secret, token)
    token_row = await repo.get_token(t_hash)
    guild = await repo.get_guild(guild_id)
    guild_name = guild["name"] if guild else "this server"

    state = "valid"
    now = dt.datetime.now(dt.timezone.utc)
    if not token_row or int(token_row["guild_id"]) != int(guild_id):
        state = "invalid"
    elif token_row.get("used_at") is not None:
        state = "used"
    elif token_row["expires_at"] <= now:
        state = "expired"
    elif not guild:
        state = "not_configured"

    next_url = f"/verify/{guild_id}/{token}"
    return render(
        request,
        "verify_landing.html",
        {
            "state": state,
            "guild_id": guild_id,
            "guild_name": guild_name,
            "login_url": f"/auth/login?flow=verify&next={next_url}",
            "token": token if state == "valid" else "",
        },
        status_code=200,
    )


# ---------------------------------------------------------------------------
# OAuth2 (identify for members, identify+guilds for dashboard moderators)
# ---------------------------------------------------------------------------


@router.get("/auth/login")
async def auth_login(request: Request, flow: str = "verify", next: str = "/dashboard"):
    settings = request.app.state.settings
    await rate_limit(
        request,
        "auth-login",
        limit=max(1, int(getattr(settings, "oauth_rate_limit", 20))),
        window=max(1, int(getattr(settings, "oauth_window_seconds", 60))),
    )
    if not settings.discord_client_id or not settings.discord_client_secret or not settings.session_secret:
        raise HTTPException(status_code=500, detail="Discord OAuth is not configured")
    if flow not in ALLOWED_FLOWS:
        flow = "verify"
    next_url = safe_next(next, "/dashboard" if flow != "verify" else "/")
    state = new_token(32)
    # PKCE S256 is supported by Discord's authorization code grant.
    code_verifier = new_token(48)
    code_challenge = pkce_challenge(code_verifier)
    state_token = sign_state(
        settings.session_secret,
        {"state": state, "next": next_url, "flow": flow, "code_verifier": code_verifier},
    )
    create_state = getattr(request.app.state.repo, "create_oauth_state", None)
    if create_state is not None:
        await create_state(
            state_hash(settings.session_secret, state),
            dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=STATE_TTL),
        )
    scope = "identify guilds" if flow == "dashboard" else "identify"
    try:
        url = request.app.state.oauth.authorize_url(state=state, scopes=scope, code_challenge=code_challenge)
    except DiscordOAuthError:
        raise HTTPException(status_code=500, detail="OAuth is not configured correctly")
    response = RedirectResponse(url=url, status_code=302)
    set_cookie(response, request, STATE_COOKIE, state_token, STATE_TTL)
    return response


def sign_state(secret: str, payload: dict[str, Any]) -> str:
    from ..crypto import sign_value

    return sign_value(secret, "oauth-state", payload, STATE_TTL)


def verify_state(secret: str, token: str) -> dict[str, Any] | None:
    from ..crypto import verify_value

    return verify_value(secret, "oauth-state", token)


@router.get("/auth/callback")
async def auth_callback(request: Request, code: str | None = None, state: str | None = None, error: str | None = None):
    settings = request.app.state.settings
    repo = request.app.state.repo
    await rate_limit(
        request,
        "auth-callback",
        limit=max(1, int(getattr(settings, "oauth_rate_limit", 20))),
        window=max(1, int(getattr(settings, "oauth_window_seconds", 60))),
    )

    if error or not code or not state:
        return render(
            request,
            "error.html",
            {"title": "Sign-in cancelled", "message": "Discord sign-in was cancelled or failed."},
            status_code=400,
        )

    raw_state = request.cookies.get(STATE_COOKIE)
    state_data = verify_state(settings.session_secret, raw_state) if raw_state else None
    from ..crypto import constant_time_equals

    if not state_data or not constant_time_equals(str(state_data.get("state", "")), str(state)):
        return render(
            request,
            "error.html",
            {"title": "Sign-in expired", "message": "Your sign-in session expired. Go back and try again."},
            status_code=400,
        )
    if int(state_data.get("exp", 0)) < int(dt.datetime.now(dt.timezone.utc).timestamp()):
        return render(
            request,
            "error.html",
            {"title": "Sign-in expired", "message": "Your sign-in session expired. Go back and try again."},
            status_code=400,
        )

    # Single-use state: the server-side record must still be unconsumed.
    consume_state = getattr(repo, "consume_oauth_state", None)
    if consume_state is not None:
        if not await consume_state(
            state_hash(settings.session_secret, state),
            dt.datetime.now(dt.timezone.utc),
        ):
            return render(
                request,
                "error.html",
                {"title": "Sign-in expired", "message": "Your sign-in session expired. Go back and try again."},
                status_code=400,
            )

    oauth = request.app.state.oauth
    try:
        code_verifier = str(state_data.get("code_verifier") or "") or None
        try:
            access_token = await oauth.exchange_code(code, code_verifier=code_verifier)
        except TypeError:
            access_token = await oauth.exchange_code(code)
        user: DiscordUser = await oauth.get_user(access_token)
    except Exception:
        # Provider errors are never shown to the user; no token or response
        # body is logged here.
        return render(
            request,
            "error.html",
            {"title": "Sign-in failed", "message": "Discord sign-in failed. Try again in a moment."},
            status_code=502,
        )

    flow = state_data.get("flow", "verify")
    if flow not in ALLOWED_FLOWS:
        flow = "verify"
    next_url = safe_next(state_data.get("next"), "/dashboard")

    session: dict[str, Any] = {
        "uid": int(user.id),
        "uname": user.username,
        "gname": user.global_name or "",
        "avatar": user.avatar or "",
        "csrf": new_token(24),
        "admin_guilds": [],
        "guilds_loaded": False,
    }

    # Moderators: record which configured guilds they can manage.
    if flow == "dashboard":
        try:
            guilds = await oauth.get_user_guilds(access_token)
        except Exception:
            guilds = []
        configured = {int(g["id"]) for g in await repo.list_guilds()}
        manageable = sorted(
            {
                int(g["id"])
                for g in guilds
                if int(g.get("id", 0)) in configured
                and (g.get("owner") is True or (int(g.get("permissions", 0)) & 0x20))  # MANAGE_GUILD
            }
        )
        session["admin_guilds"] = manageable[:100]
        session["guilds_loaded"] = True

    response: Any
    if flow == "verify":
        parsed = _verify_path_parts(next_url)
        if not parsed:
            return render(
                request,
                "error.html",
                {"title": "Broken link", "message": "The verification link is not valid."},
                status_code=400,
            )
        guild_id, token = parsed
        t_hash = token_hash(settings.session_secret, token)
        token_row = await repo.get_token(t_hash)
        now = dt.datetime.now(dt.timezone.utc)
        if not token_row or int(token_row["guild_id"]) != int(guild_id):
            return render(
                request,
                "error.html",
                {
                    "title": "Invalid link",
                    "message": "This verification link is not valid. Ask a moderator for a new link.",
                },
                status_code=400,
            )
        if int(token_row["discord_id"]) != int(user.id):
            return render(
                request,
                "error.html",
                {
                    "title": "Wrong account",
                    "message": "This verification link belongs to a different Discord account. Sign in with the account that joined the server.",
                },
                status_code=403,
            )
        if token_row.get("used_at") is not None or token_row["expires_at"] <= now:
            return render(
                request,
                "error.html",
                {
                    "title": "Link expired",
                    "message": "This verification link was already used or has expired. Ask a moderator for a new link.",
                },
                status_code=400,
            )

        guild = await repo.ensure_guild(guild_id)
        start_fn = getattr(repo, "start_verification_from_token", None)
        if start_fn is not None:
            verification = await start_fn(
                token_hash=t_hash,
                guild_id=guild_id,
                discord_id=int(user.id),
                username=user.username,
                display_name=user.global_name or "",
                now=now,
                review_retention_days=int(guild.get("review_retention_days", 30)),
            )
            if not verification:
                return render(
                    request,
                    "error.html",
                    {"title": "Link expired", "message": "This verification link was already used or has expired."},
                    status_code=400,
                )
        else:
            if not await repo.consume_token(t_hash, now):
                return render(
                    request,
                    "error.html",
                    {"title": "Link expired", "message": "This verification link was already used or has expired."},
                    status_code=400,
                )
            verification = await repo.create_verification(
                guild_id=guild_id,
                discord_id=int(user.id),
                username=user.username,
                display_name=user.global_name or "",
                invite_code=token_row.get("invite_code"),
                join_method=token_row.get("join_method") or "unknown",
                token_hash=t_hash,
                review_retention_days=int(guild.get("review_retention_days", 30)),
            )
        await emit_event(
            repo,
            guild_id,
            "verification.started",
            dedupe_key=f"verification:{verification['id']}:started",
            user_id=int(user.id),
            username=user.username,
            decision="started",
            risk="unknown",
            detection="token_accepted",
            summary="Member opened a private verification link",
        )
        response = RedirectResponse(url="/verify/check", status_code=303)
        set_pending(request, response, {"vid": str(verification["id"]), "guild_id": int(guild_id), "uid": int(user.id)})
    elif flow == "appeal":
        response = RedirectResponse(url=safe_next(next_url, "/appeal"), status_code=303)
    else:
        response = RedirectResponse(url=next_url, status_code=303)

    set_session(request, response, session)
    clear_cookie(response, request, STATE_COOKIE)
    return response


# ---------------------------------------------------------------------------
# Verify check page + API
# ---------------------------------------------------------------------------


async def _pending_context(request: Request) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Return (session, pending, verification, guild) or raise HTTPException."""
    session = get_session(request)
    pending = get_pending(request)
    if not session or not pending:
        raise HTTPException(status_code=303, headers={"Location": "/"})
    if int(pending.get("uid", 0)) != int(session.get("uid", 0)):
        raise HTTPException(status_code=403, detail="Session does not match this verification.")
    repo = request.app.state.repo
    verification = await repo.get_verification(pending["vid"])
    if not verification:
        raise HTTPException(status_code=404, detail="Verification not found.")
    guild = await repo.ensure_guild(int(verification["guild_id"]))
    return session, pending, verification, guild


@router.get("/verify/check")
async def verify_check_page(request: Request):
    try:
        session, pending, verification, guild = await _pending_context(request)
    except HTTPException as exc:
        if exc.status_code == 303:
            return RedirectResponse(url="/", status_code=303)
        raise
    if int(verification["discord_id"]) != int(session["uid"]):
        raise HTTPException(status_code=403, detail="Session does not match this verification.")
    return render(
        request,
        "verify_check.html",
        {
            "guild_name": guild.get("name") or "the server",
            "guild_id": int(guild["id"]),
            "csrf_token": session["csrf"],
            "initial_status": verification.get("status", STATUS_VERIFYING),
        },
    )


@router.post("/api/verify/check")
async def api_verify_check(request: Request, body: CheckRequest):
    settings = request.app.state.settings
    await rate_limit(
        request,
        "verify-check",
        limit=max(1, int(getattr(settings, "verify_check_rate_limit", 8))),
        window=max(1, int(getattr(settings, "verify_check_window_seconds", 60))),
    )
    session = get_session(request)
    pending = get_pending(request)
    if not session or not pending or int(pending.get("uid", 0)) != int(session.get("uid", 0)):
        raise HTTPException(status_code=401, detail="Sign in with Discord first.")
    if not check_csrf(request, request.headers.get("x-csrf-token")):
        raise HTTPException(status_code=403, detail="Security check failed. Reload the page and try again.")
    await rate_limit(
        request,
        "verify-check-account",
        limit=12,
        window=60,
        scope=f"{pending.get('guild_id')}:{pending.get('uid')}",
    )

    repo = request.app.state.repo
    verification = await repo.get_verification(pending["vid"])
    if not verification or int(verification["discord_id"]) != int(session["uid"]):
        raise HTTPException(status_code=404, detail="Verification not found.")
    guild = await repo.ensure_guild(int(verification["guild_id"]))

    status = verification.get("status")
    # Idempotent: once decided, return the stored result instead of re-running.
    if status in (STATUS_APPROVED, STATUS_REVIEW, STATUS_BLOCKED, STATUS_BANNED):
        from ..models import ProfileCard
        from ..verify_service import public_review_explanation

        card = ProfileCard.from_dict(verification.get("card") or {}).to_dict()
        rejection_code = verification.get("rejection_code") or card.get("rejection_code") or ""
        verdict = str(verification.get("verdict") or "block")
        enforced = bool(verification.get("enforced") or card.get("enforced"))
        if status == STATUS_APPROVED:
            reason_code = "approved"
            verdict = "pass"
            enforced = False
        elif status == STATUS_REVIEW:
            reason_code = "review"
        elif rejection_code in ("prohibited_connection", "account_age"):
            reason_code = rejection_code
        else:
            reason_code = "blocked"
        stored_clean = verification.get("clean_pct")
        if stored_clean is None:
            stored_clean = card.get("clean_pct", 100)
        clean_pct = effective_clean_pct(
            stored_clean,
            status=status,
            points=verification.get("points") or 0,
            alt_decision=str(verification.get("alt_decision") or ""),
            alt_confidence=verification.get("alt_confidence") or 0.0,
        )
        return JSONResponse(
            {
                "verification_id": str(verification["id"]),
                "status": status,
                "verdict": verdict,
                "points": int(verification.get("points") or 0),
                "clean_pct": clean_pct,
                "retryable": False,
                "reason_code": reason_code,
                "message": USER_MESSAGES.get(reason_code, USER_MESSAGES["blocked"]),
                "review_reason": (
                    public_review_explanation(
                        str(verification.get("review_reason") or card.get("review_reason") or ""),
                        str(verification.get("alt_decision") or card.get("alt_decision") or ""),
                    )
                    if status == STATUS_REVIEW
                    else ""
                ),
                "enforced": enforced,
                "checks": [
                    {"key": s.get("key"), "label": s.get("label"), "points": s.get("points")}
                    for s in card.get("signals", [])
                ],
            }
        )
    if status not in (STATUS_VERIFYING, "pending", STATUS_RETRY):
        raise HTTPException(
            status_code=409, detail="This verification is no longer active. Ask a moderator for a new link."
        )

    if int(verification.get("attempts") or 0) >= 10:
        await emit_event(
            repo,
            int(verification["guild_id"]),
            "security.potential_abuse",
            dedupe_key=f"verification:{verification['id']}:abuse_limit",
            user_id=int(verification["discord_id"]),
            username=verification.get("username") or "",
            decision="rate_limited",
            risk="high",
            detection="attempt_limit",
            summary="Member reached the attempt limit",
        )
        raise HTTPException(status_code=429, detail="Too many attempts. Ask a moderator for help.")

    # Additional anti-abuse layer. Turnstile never replaces OAuth, CSRF, rate
    # limits or authorization; when disabled this is a no-op.
    turnstile = await verify_turnstile_token(
        body.turnstile_token,
        expected_action="verify_check",
        settings=settings,
    )
    if not turnstile.ok:
        raise HTTPException(status_code=turnstile.status_code, detail=turnstile.message)

    try:
        raw_ip = client_ip(request)
        normalize_ip(raw_ip)
    except ValueError:
        raise HTTPException(
            status_code=400, detail="We could not read your network connection. Please try again later."
        )

    # Optimistic atomic claim prevents two concurrent checks from both
    # deciding the same verification row.
    claimed_attempt: int | None = None
    claim_fn = getattr(repo, "claim_verification_attempt", None)
    if claim_fn is not None:
        claimed_attempt = await claim_fn(verification["id"], int(verification.get("attempts") or 0))
        if claimed_attempt is None:
            raise HTTPException(status_code=409, detail="This verification is already in progress. Reload the page.")

    user = {
        "id": int(session["uid"]),
        "username": session.get("uname") or verification.get("username") or "",
        "global_name": session.get("gname") or "",
        "avatar": session.get("avatar") or None,
    }
    try:
        outcome = await perform_check(
            repo=repo,
            settings=settings,
            intel=request.app.state.intel,
            verification=verification,
            guild=guild,
            user=user,
            inp=CheckInput(
                raw_ip=raw_ip,
                fingerprint=body.fingerprint or "",
                browser_timezone=body.timezone,
                device_fingerprint=body.device_fingerprint or "",
                user_agent=request.headers.get("user-agent", ""),
                accept_language=request.headers.get("accept-language", ""),
                fingerprint_version=body.fingerprint_version or "",
                fingerprint_data=body.fingerprint_data,
            ),
            claimed_attempt=claimed_attempt,
        )
    except Exception:
        await emit_event(
            repo,
            int(verification["guild_id"]),
            "verification.failed",
            dedupe_key=f"verification:{verification['id']}:failed:{int(verification.get('attempts') or 0) + 1}",
            user_id=int(session["uid"]),
            username=session.get("uname") or "",
            decision="failed",
            risk="unknown",
            detection="internal_error",
            summary="The verification check could not finish. The member can try again.",
        )
        raise
    return JSONResponse(outcome.public_payload())


@router.post("/verify/reset")
async def verify_reset(request: Request):
    """Clear the pending verification cookie and leave the flow."""
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf_token", ""))):
        raise HTTPException(status_code=403, detail="CSRF check failed.")
    response = RedirectResponse(url="/", status_code=303)
    clear_pending(request, response)
    return response


# ---------------------------------------------------------------------------
# Appeals
# ---------------------------------------------------------------------------


@router.get("/appeal")
async def appeal_page(request: Request, guild_id: int | None = None):
    session = get_session(request)
    repo = request.app.state.repo
    guild = None
    verification = None
    open_appeal = None
    if guild_id is not None:
        guild = await repo.get_guild(guild_id)
    if session:
        rows = await repo.list_verifications_by_discord(int(session["uid"]))
        if guild_id is not None:
            rows = [r for r in rows if int(r["guild_id"]) == int(guild_id)]
        verification = next(
            (r for r in rows if r.get("status") in (STATUS_BLOCKED, STATUS_BANNED, STATUS_REVIEW, STATUS_RETRY)),
            None,
        )
        if guild_id is None and verification is not None:
            guild_id = int(verification["guild_id"])
            guild = await repo.get_guild(guild_id)
        if guild_id is not None:
            open_appeal = await repo.open_appeal_for(int(guild_id), int(session["uid"]))
    next_url = f"/appeal?guild_id={guild_id}" if guild_id is not None else "/appeal"
    ctx = {
        "session": session,
        "guild": guild,
        "guild_id": guild_id,
        "open_appeal": open_appeal,
        "submitted": request.query_params.get("submitted") == "1",
        "login_url": f"/auth/login?flow=appeal&next={next_url}",
    }
    return render(request, "appeal.html", ctx)


@router.post("/appeal")
async def appeal_submit(request: Request):
    settings = request.app.state.settings
    await rate_limit(
        request,
        "appeal",
        limit=max(1, int(getattr(settings, "appeal_rate_limit", 5))),
        window=max(1, int(getattr(settings, "appeal_window_seconds", 300))),
    )
    session = get_session(request)
    form = await request.form()
    if not check_csrf(request, str(form.get("csrf_token", ""))):
        raise HTTPException(status_code=403, detail="CSRF check failed.")
    if not session:
        raise HTTPException(status_code=401, detail="Sign in with Discord first.")
    turnstile = await verify_turnstile_token(
        str(form.get("cf-turnstile-response", "")),
        expected_action="appeal",
        settings=settings,
    )
    if not turnstile.ok:
        raise HTTPException(status_code=turnstile.status_code, detail=turnstile.message)
    guild_id_raw = str(form.get("guild_id", ""))
    message = str(form.get("message", "")).strip()
    if not guild_id_raw.isdigit() or not (10 <= len(message) <= 2000):
        raise HTTPException(
            status_code=400, detail="Choose a server and write a message between 10 and 2000 characters."
        )
    guild_id = int(guild_id_raw)
    repo = request.app.state.repo
    guild = await repo.get_guild(guild_id)
    if not guild:
        raise HTTPException(status_code=404, detail="Server not found.")
    verification_id = None
    rows = await repo.list_verifications_by_discord(int(session["uid"]))
    for row in rows:
        if int(row["guild_id"]) == guild_id:
            verification_id = row["id"]
            if row.get("rejection_code") == "prohibited_connection":
                return render(
                    request,
                    "error.html",
                    {
                        "title": "Verification could not continue",
                        "message": "A confirmed unsupported network connection ended this verification. Disconnect from VPN, proxy or Tor services and ask a moderator for a new private link. This decision cannot be appealed.",
                    },
                    status_code=403,
                )
            break
    appeal = await repo.create_appeal(
        guild_id=guild_id,
        discord_id=int(session["uid"]),
        username=session.get("uname") or "",
        verification_id=verification_id,
        message=message,
    )
    if appeal is None:
        return render(
            request,
            "error.html",
            {
                "title": "Appeal already open",
                "message": "You already have an open appeal for this server. A moderator will review it.",
            },
            status_code=200,
        )
    await repo.add_audit(
        guild_id=guild_id,
        actor_id=int(session["uid"]),
        actor_name=session.get("uname") or "",
        action="appeal.submitted",
        target_type="appeal",
        target_id=str(appeal["id"]),
        details={"verification_id": str(verification_id) if verification_id else None},
    )
    return RedirectResponse(url=f"/appeal?guild_id={guild_id}&submitted=1", status_code=303)


@router.get("/privacy")
async def privacy_page(request: Request):
    settings = request.app.state.settings
    return render(
        request,
        "privacy.html",
        {
            "hash_retention_days": settings.hash_retention_days,
            "review_retention_days": settings.review_retention_days,
        },
    )


@router.get("/security")
async def security_page(request: Request):
    return render(request, "security.html", {})


@router.get("/docs")
async def docs_page(request: Request):
    return render(request, "docs.html", {})


@router.get("/terms")
async def terms_page(request: Request):
    return render(request, "terms.html", {})
