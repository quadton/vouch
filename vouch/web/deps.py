"""Shared web helpers: trusted client IP, cookies, sessions, CSRF, templates."""

from __future__ import annotations

import datetime as dt
import ipaddress
import time
from typing import Any
from urllib.parse import urlparse

from fastapi import HTTPException, Request
from fastapi.responses import RedirectResponse

from ..crypto import sign_value, verify_value
from ..intel.iputil import normalize_ip

SESSION_COOKIE = "vouch_session"
STATE_COOKIE = "vouch_oauth_state"
PENDING_COOKIE = "vouch_pending"
SESSION_TTL = 8 * 3600
STATE_TTL = 600
PENDING_TTL = 2 * 3600

_PROXY_NETWORKS_CACHE: dict[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]] = {}


def trusted_proxy_networks(settings: Any) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse TRUSTED_PROXY_CIDRS. Invalid entries are ignored (fail closed)."""
    if not bool(getattr(settings, "trust_proxy_headers", False)):
        return []
    raw = str(getattr(settings, "trusted_proxy_cidrs", "") or "")
    if raw in _PROXY_NETWORKS_CACHE:
        return _PROXY_NETWORKS_CACHE[raw]
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for part in raw.replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            network = ipaddress.ip_network(part, strict=False)
        except ValueError:
            # A malformed CIDR must not silently become "trust everything".
            continue
        if network.version == 4 and network.prefixlen == 0:
            continue
        if network.version == 6 and network.prefixlen == 0:
            continue
        networks.append(network)
    _PROXY_NETWORKS_CACHE[raw] = networks
    return networks


def _canonical_ip(value: str) -> str | None:
    try:
        return normalize_ip(value)
    except ValueError:
        return None


def _ip_in_networks(ip: str, networks: list[Any]) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in networks)


def _parse_hop_value(raw: str) -> str:
    """Parse one Forwarded for= value or X-Forwarded-For entry.

    Accepts quotes, IPv4, IPv6, [IPv6]:port and IPv4:port. Raises ValueError on
    malformed or ambiguous values.
    """
    value = raw.strip().strip('"').strip()
    if not value or value.lower() == "unknown" or len(value) > 80:
        raise ValueError("malformed forwarding entry")
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            raise ValueError("malformed IPv6 forwarding entry")
        host = value[1:end]
        rest = value[end + 1 :]
        if rest and not (rest.startswith(":") and rest[1:].isdigit()):
            raise ValueError("malformed port in forwarding entry")
        canonical = _canonical_ip(host)
        if canonical is None:
            raise ValueError("invalid forwarding address")
        return canonical
    # IPv4 with optional port (single colon), or bare IPv4/IPv6.
    if value.count(":") == 1 and "." in value:
        host, _, port = value.partition(":")
        if not port.isdigit():
            raise ValueError("malformed port in forwarding entry")
        canonical = _canonical_ip(host)
        if canonical is None or ":" in canonical:
            raise ValueError("invalid forwarding address")
        return canonical
    canonical = _canonical_ip(value)
    if canonical is None:
        raise ValueError("invalid forwarding address")
    return canonical


def _parse_forwarded_header(value: str) -> list[str]:
    entries: list[str] = []
    for element in value.split(","):
        element = element.strip()
        if not element:
            raise ValueError("malformed Forwarded header")
        found_for = False
        for param in element.split(";"):
            param = param.strip()
            if not param:
                continue
            name, sep, val = param.partition("=")
            if not sep:
                raise ValueError("malformed Forwarded parameter")
            if name.strip().lower() == "for":
                entries.append(_parse_hop_value(val))
                found_for = True
        if not found_for:
            raise ValueError("Forwarded element has no for= value")
    if not entries:
        raise ValueError("empty Forwarded header")
    return entries


def _parse_xff_header(value: str) -> list[str]:
    if not value.strip():
        raise ValueError("empty X-Forwarded-For header")
    entries = []
    for part in value.split(","):
        entries.append(_parse_hop_value(part))
    if len(entries) > 20:
        raise ValueError("forwarding chain is too long")
    return entries


def _parse_cf_ip(raw: str) -> str:
    """Parse a single CF-Connecting-IP value; reject ports, lists and junk."""
    if not isinstance(raw, str):
        raise ValueError("malformed Cloudflare client IP header")
    value = raw.strip()
    if (
        not value
        or len(value) > 64
        or any(ch in value for ch in ' ,"[]')
        or not all(33 <= ord(ch) <= 126 for ch in value)
    ):
        raise ValueError("malformed Cloudflare client IP header")
    canonical = _canonical_ip(value)
    if canonical is None:
        raise ValueError("malformed Cloudflare client IP header")
    return canonical


def resolve_client_ip(request: Request) -> str:
    """Return the real client address, or raise ValueError on a bad chain.

    Cloudflare: CF-Connecting-IP is trusted ONLY when TRUST_CLOUDFLARE_HEADERS
    is true AND the direct TCP peer belongs to a verified official Cloudflare
    IP range. From a verified Cloudflare peer the header is authoritative and
    X-Forwarded-For/Forwarded are ignored. A non-Cloudflare peer can never use
    CF-Connecting-IP to spoof the client address.

    Forwarded headers are trusted ONLY when TRUST_PROXY_HEADERS is true AND the
    direct TCP peer belongs to a configured TRUSTED_PROXY_CIDRS network. The
    chain is walked from the trusted side; the first untrusted hop is the
    client. Earlier entries cannot be trusted because the client can add them.
    """
    settings = request.app.state.settings
    peer_host = request.client.host if request.client else ""
    peer = _canonical_ip(peer_host) if peer_host else None
    if peer is None:
        # No valid direct peer (in-process test clients, unix sockets): fail
        # closed and ignore forwarding headers.
        # Sentinel address, not a bind address.
        return "0.0.0.0"  # nosec B104
    if bool(getattr(settings, "trust_cloudflare_headers", False)):
        from ..cloudflare.ip_ranges import is_cloudflare_ip

        if is_cloudflare_ip(peer, settings):
            cf_raw = request.headers.get("cf-connecting-ip")
            if cf_raw is None:
                return peer
            return _parse_cf_ip(cf_raw)
    networks = trusted_proxy_networks(settings)
    if not networks or not _ip_in_networks(peer, networks):
        return peer

    forwarded = request.headers.get("forwarded")
    xff = request.headers.get("x-forwarded-for")
    x_real = request.headers.get("x-real-ip")
    chain: list[str] | None = None
    if forwarded is not None:
        chain = _parse_forwarded_header(forwarded)
    elif xff is not None:
        chain = _parse_xff_header(xff)
    elif x_real is not None:
        chain = [_parse_hop_value(x_real)]
    if not chain:
        return peer

    current = peer
    for hop in reversed(chain):
        if not _ip_in_networks(current, networks):
            break
        if _ip_in_networks(hop, networks):
            current = hop
            continue
        return hop
    return current


def client_ip(request: Request) -> str:
    """Client IP safe for rate limiting and verification.

    Raises ValueError when a trusted proxy sends a malformed forwarding chain.
    """
    return resolve_client_ip(request)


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
    settings = request.app.state.settings
    from ..cloudflare.turnstile import turnstile_enabled

    ts_enabled = turnstile_enabled(settings)
    base: dict[str, Any] = {
        "request": request,
        "session": session,
        "csrf_token": session.get("csrf", "") if session else "",
        "public_base_url": settings.public_base_url,
        "is_superadmin": bool(session and int(session.get("uid", 0)) in settings.superadmin_ids),
        "turnstile_enabled": ts_enabled,
        "turnstile_site_key": str(getattr(settings, "turnstile_site_key", "") or "") if ts_enabled else "",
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
    if "\r" in next_url or "\n" in next_url or "\t" in next_url:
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
        from ..monitoring.metrics import record_auth_failure

        record_auth_failure("csrf")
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
        raise HTTPException(
            status_code=404,
            detail="Server not configured. Invite CTA Verification and run /cta verification setup in the server.",
        )
    return session, guild


async def mod_from_post(request: Request, guild_id: int) -> dict[str, Any]:
    """For POST form handlers: verify session + CSRF, then return the session."""
    form = await request.form()
    token = str(form.get("csrf_token", ""))
    if not check_csrf(request, token):
        from ..monitoring.metrics import record_auth_failure

        record_auth_failure("csrf")
        raise HTTPException(status_code=403, detail="CSRF check failed. Reload the page and try again.")
    session, _ = await load_guild_for_mod(request, guild_id)
    return session


async def rate_limit(
    request: Request,
    key: str,
    limit: int,
    window: float,
    *,
    scope: str = "",
) -> None:
    try:
        ip = client_ip(request)
    except ValueError:
        # Malformed proxy chain: key on the direct peer so the request cannot
        # evade limits by sending garbage headers.
        peer = request.client.host if request.client else "unknown"
        ip = f"badchain:{peer}"
    composite = f"{key}:{scope}:{ip}" if scope else f"{key}:{ip}"
    limiter = request.app.state.limiter
    allow_async = getattr(limiter, "allow_async", None)
    if allow_async is not None:
        allowed = await allow_async(composite, limit, window)
    else:
        allowed = limiter.allow(composite, limit, window)
    if not allowed:
        from ..monitoring.metrics import record_rate_limit_rejection

        record_rate_limit_rejection(key)
        raise HTTPException(status_code=429, detail="Too many requests. Wait a moment and try again.")


def now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def ts(value: Any) -> float:
    if isinstance(value, dt.datetime):
        return value.timestamp()
    if isinstance(value, (int, float)):
        return float(value)
    return time.time()
