"""Shared web helpers: cookies, sessions, CSRF, client IP, templates."""
from __future__ import annotations

import datetime as dt
import ipaddress
import time
from typing import Any
from urllib.parse import urlparse

from fastapi import HTTPException, Request
from fastapi.responses import RedirectResponse

from ..crypto import sign_value, verify_value

SESSION_COOKIE = "vouch_session"
STATE_COOKIE = "vouch_oauth_state"
PENDING_COOKIE = "vouch_pending"
SESSION_TTL = 8 * 3600
STATE_TTL = 600
PENDING_TTL = 2 * 3600


def client_ip(request: Request) -> str:
    """Real client IP. Proxy headers are only trusted when configured."""
    settings = request.app.state.settings
    candidates: list[str] = []
    if settings.trust_proxy_headers:
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            candidates.extend(part.strip() for part in xff.split(","))
        real_ip = request.headers.get("x-real-ip", "").strip()
        if real_ip:
            candidates.append(real_ip)
    if request.client and request.client.host:
        candidates.append(request.client.host)
    for cand in candidates:
        if not cand:
            continue
        try:
            ip = ipaddress.ip_address(cand)
        except ValueError:
            continue
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return str(ip)
    return "0.0.0.0"


def cookie_domain_secure(request: Request) -> bool:
    return bool(request.app.state.settings.cookie_secure)


def set_cookie(response: Any, request: Request, name: str, value: str, max_age: int, httponly: bool = True) -> None:
    response.set_cookie(
        key=name,
        value=value,
        max_age=max_age,
        httponly=httponly,
        secure=request.app.state.settings.cookie_secure,
        samesite="lax",
        path="/",
    )


def clear_cookie(response: Any, request: Request, name: str) -> None:
    response.delete_cookie(key=name, path="/")


def get_session(request: Request) -> dict[str, Any] | None:
    settings = request.app.state.settings
    raw = request.cookies.get(SESSION_COOKIE)
    if not raw or not settings.session_secret:
        return None
    return verify_value(settings.session_secret, "session", raw)


def set_session(request: Request, response: Any, session: dict[str, Any]) -> None:
    settings = request.app.state.settings
    payload = {k: v for k, v in session.items() if k != "exp"}
    token = sign_value(settings.session_secret, "session", payload, SESSION_TTL)
    set_cookie(response, request, SESSION_COOKIE, token, SESSION_TTL)


def get_pending(request: Request) -> dict[str, Any] | None:
    settings = request.app.state.settings
    raw = request.cookies.get(PENDING_COOKIE)
    if not raw or not settings.session_secret:
        return None
    return verify_value(settings.session_secret, "pending", raw)


def set_pending(request: Request, response: Any, payload: dict[str, Any]) -> None:
    settings = request.app.state.settings
    token = sign_value(settings.session_secret, "pending", payload, PENDING_TTL)
    set_cookie(response, request, PENDING_COOKIE, token, PENDING_TTL)


def clear_pending(request: Request, response: Any) -> None:
    clear_cookie(response, request, PENDING_COOKIE)


def render(request: Request, template: str, ctx: dict[str, Any] | None = None, status_code: int = 200) -> Any:
    from .app import templates

    session = get_session(request)
    base: dict[str, Any] = {
        "request": request,
        "session": session,
        "csrf_token": session.get("csrf", "") if session else "",
        "public_base_url": request.app.state.settings.public_base_url,
    }
    if ctx:
        base.update(ctx)
    return templates.TemplateResponse(request, template, base, status_code=status_code)


def login_redirect(next_url: str, flow: str = "dashboard") -> RedirectResponse:
    from urllib.parse import quote

    return RedirectResponse(
        url=f"/auth/login?flow={flow}&next={quote(next_url, safe='/?=&')}",
        status_code=303,
    )


def safe_next(next_url: str | None, fallback: str = "/dashboard") -> str:
    """Only allow local paths, never absolute URLs or protocol-relative links."""
    if not next_url:
        return fallback
    if not next_url.startswith("/") or next_url.startswith("//") or "\\" in next_url:
        return fallback
    parsed = urlparse(next_url)
    if parsed.scheme or parsed.netloc:
        return fallback
    return next_url


def check_csrf(request: Request, token: str | None) -> bool:
    session = get_session(request)
    if not session or not token:
        return False
    from ..crypto import constant_time_equals

    return constant_time_equals(str(session.get("csrf", "")), str(token))


def require_csrf(request: Request, token: str | None) -> None:
    if not check_csrf(request, token):
        raise HTTPException(status_code=403, detail="CSRF check failed. Reload the page and try again.")


def require_session(request: Request, next_url: str) -> dict[str, Any]:
    session = get_session(request)
    if not session:
        raise HTTPException(status_code=303, headers={"Location": f"/auth/login?flow=dashboard&next={next_url}"})
    return session


def is_superadmin(request: Request, uid: int) -> bool:
    return int(uid) in request.app.state.settings.superadmin_ids


def can_manage_guild(request: Request, session: dict[str, Any], guild_id: int) -> bool:
    if is_superadmin(request, int(session["uid"])):
        return True
    return int(guild_id) in {int(g) for g in session.get("admin_guilds", [])}


async def load_guild_for_mod(request: Request, guild_id: int) -> tuple[dict[str, Any], dict[str, Any]]:
    session = get_session(request)
    path = request.url.path
    if not session:
        raise HTTPException(status_code=303, headers={"Location": f"/auth/login?flow=dashboard&next={path}"})
    if not can_manage_guild(request, session, guild_id):
        raise HTTPException(status_code=403, detail="You do not have permission to manage this server.")
    guild = await request.app.state.repo.get_guild(guild_id)
    if not guild:
        raise HTTPException(status_code=404, detail="Server not configured. Invite CTA Verification and run /vouch verification setup in the server.")
    return session, guild


async def mod_from_post(request: Request, guild_id: int) -> dict[str, Any]:
    """For POST form handlers: verify session + CSRF, then return the session."""
    form = await request.form()
    token = str(form.get("csrf_token", ""))
    if not check_csrf(request, token):
        raise HTTPException(status_code=403, detail="CSRF check failed. Reload the page and try again.")
    session, _ = await load_guild_for_mod(request, guild_id)
    return session


def rate_limit(request: Request, key: str, limit: int, window: float) -> None:
    ip = client_ip(request)
    # Rate-limit key uses the IP in memory only; nothing is stored.
    allowed = request.app.state.limiter.allow(f"{key}:{ip}", limit, window)
    if not allowed:
        raise HTTPException(status_code=429, detail="Too many requests. Wait a moment and try again.")


def now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def ts(value: Any) -> float:
    if isinstance(value, dt.datetime):
        return value.timestamp()
    if isinstance(value, (int, float)):
        return float(value)
    return time.time()
