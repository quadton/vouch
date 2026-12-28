"""FastAPI application factory.

Runs as one process for the verify page, moderator dashboard and JSON API.
A plain Vercel Python serverless deployment can serve this app; the Discord
gateway bot is a separate long-running process (see vouch/bot/bot.py).
"""
from __future__ import annotations

import ipaddress
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .. import __version__
from ..config import Settings, get_settings
from ..intel.service import IntelService
from ..ratelimit import RateLimiter
from .deps import get_session, trusted_proxy_networks
from .oauth import DiscordOAuth
from . import routes_api, routes_dashboard, routes_verify

log = logging.getLogger("vouch.web")
BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


def _fmt_dt(value: Any, fmt: str = "%Y-%m-%d %H:%M UTC") -> str:
    if value is None:
        return "-"
    try:
        if hasattr(value, "strftime"):
            return value.strftime(fmt)
    except Exception:
        pass
    return str(value)


def _discord_avatar_url(discord_id: Any, avatar: Any) -> str:
    if not avatar:
        try:
            idx = (int(discord_id) >> 22) % 6
        except Exception:
            idx = 0
        return f"https://cdn.discordapp.com/embed/avatars/{idx}.png"
    if str(avatar).startswith("a_"):
        return f"https://cdn.discordapp.com/avatars/{discord_id}/{avatar}.gif?size=64"
    return f"https://cdn.discordapp.com/avatars/{discord_id}/{avatar}.png?size=64"


templates.env.filters["dt"] = _fmt_dt
templates.env.globals["avatar_url"] = _discord_avatar_url
templates.env.globals["version"] = __version__


def create_app(
    settings: Settings | None = None,
    repo: Any | None = None,
    intel: IntelService | None = None,
    oauth: DiscordOAuth | None = None,
    limiter: RateLimiter | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    owns_repo = repo is None
    owns_intel = intel is None
    owns_oauth = oauth is None

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.settings = settings
        app.state.limiter = limiter or RateLimiter(redis_url=settings.redis_url)
        if app.state.repo is None:
            from ..db import Repository

            app.state.repo = await Repository.connect(settings.database_url)
        if app.state.intel is None:
            disabled = settings.disabled_providers
            app.state.intel = IntelService.build(
                ipqs_api_key="" if "ipqs" in disabled else settings.ipqs_api_key,
                enable_free_geo=settings.enable_free_geo_lookup,
                ipqs_strictness=settings.ipqs_strictness,
                ipqs_allow_public_access_points=settings.ipqs_allow_public_access_points,
                ipinfo_token="" if "ipinfo" in disabled else settings.ipinfo_token,
                maxmind_account_id="" if "maxmind" in disabled else settings.maxmind_account_id,
                maxmind_license_key="" if "maxmind" in disabled else settings.maxmind_license_key,
                ip2proxy_api_key="" if "ip2proxy" in disabled else settings.ip2proxy_api_key,
                ip2proxy_package=settings.ip2proxy_package,
                provider_timeout=settings.provider_timeout,
                provider_retries=settings.provider_retries,
                provider_cache_ttl=settings.provider_cache_ttl,
                provider_concurrency=settings.provider_concurrency,
                circuit_failure_threshold=settings.circuit_failure_threshold,
                circuit_reset_seconds=settings.circuit_reset_seconds,
                intel_cache_dir=settings.intel_cache_dir,
                confirmed_min_confidence=settings.intel_confirmed_min_confidence,
                probable_min_confidence=settings.intel_probable_min_confidence,
            )
        if app.state.oauth is None:
            app.state.oauth = DiscordOAuth(
                client_id=settings.discord_client_id,
                client_secret=settings.discord_client_secret,
                redirect_url=settings.oauth_redirect_url,
            )
        if settings.intel_refresh_enabled and hasattr(app.state.intel, "start_background_refresh"):
            try:
                await app.state.intel.start_background_refresh(settings.intel_refresh_interval_seconds)
            except Exception:
                log.exception("Could not start intelligence dataset refresh")
        try:
            yield
        finally:
            if owns_repo and app.state.repo is not None:
                await app.state.repo.close()
            if owns_intel and app.state.intel is not None:
                await app.state.intel.close()
            if owns_oauth and app.state.oauth is not None:
                close_oauth = getattr(app.state.oauth, "close", None)
                if close_oauth is not None:
                    await close_oauth()
            close_limiter = getattr(app.state.limiter, "close", None)
            if close_limiter is not None:
                await close_limiter()

    app = FastAPI(
        title="CTA Verification",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.repo = repo
    app.state.intel = intel
    app.state.oauth = oauth
    app.state.limiter = limiter or RateLimiter()

    app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

    @app.middleware("http")
    async def request_size_limit(request: Request, call_next):
        try:
            limit = int(getattr(settings, "max_request_bytes", 131072) or 131072)
        except (TypeError, ValueError):
            limit = 131072
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > limit:
                    if request.url.path.startswith("/api/"):
                        return JSONResponse({"error": "Request is too large."}, status_code=413)
                    return templates.TemplateResponse(
                        request,
                        "error.html",
                        {"title": "Request too large", "message": "The request is too large."},
                        status_code=413,
                    )
            except ValueError:
                if request.url.path.startswith("/api/"):
                    return JSONResponse({"error": "Invalid Content-Length."}, status_code=400)
                return templates.TemplateResponse(
                    request,
                    "error.html",
                    {"title": "Bad request", "message": "The request could not be read."},
                    status_code=400,
                )
        return await call_next(request)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' https://cdn.discordapp.com data:; "
            "style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        )
        # CORS is intentionally disabled: no Access-Control-Allow-Origin header.
        is_https = request.url.scheme == "https"
        if not is_https and settings.trust_proxy_headers and request.headers.get("x-forwarded-proto", "").lower() == "https":
            # Only trust X-Forwarded-Proto from a configured trusted proxy peer.
            peer = request.client.host if request.client else ""
            networks = trusted_proxy_networks(settings)
            try:
                address = ipaddress.ip_address(peer)
                is_https = any(address in network for network in networks)
            except ValueError:
                is_https = False
        hsts_seconds = int(getattr(settings, "hsts_seconds", 0) or 0)
        if is_https and (settings.cookie_secure or hsts_seconds > 0):
            response.headers.setdefault(
                "Strict-Transport-Security",
                f"max-age={hsts_seconds or 31536000}; includeSubDomains",
            )
        if request.url.path.startswith(("/verify", "/api", "/dashboard", "/auth")):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        log.exception("Unhandled request error on %s", request.url.path)
        if request.url.path.startswith("/api/"):
            return JSONResponse({"error": "Something went wrong."}, status_code=500)
        return templates.TemplateResponse(
            request,
            "error.html",
            {"title": "Request failed", "message": "Something went wrong. Try again in a moment."},
            status_code=500,
        )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        if exc.status_code == 303 and "Location" in (exc.headers or {}):
            return RedirectResponse(url=exc.headers["Location"], status_code=303)
        if request.url.path.startswith("/api/"):
            return JSONResponse({"error": exc.detail}, status_code=exc.status_code)
        if exc.status_code == 404 and request.url.path.startswith("/verify/"):
            return templates.TemplateResponse(
                request,
                "error.html",
                {"title": "Link not valid", "message": "This verification link is not valid or has expired. Ask a moderator for a new link."},
                status_code=404,
            )
        message = exc.detail if isinstance(exc.detail, str) else "Something went wrong."
        return templates.TemplateResponse(
            request,
            "error.html",
            {"title": "Request failed", "message": message},
            status_code=exc.status_code,
        )

    @app.exception_handler(404)
    async def not_found_handler(request: Request, exc: Exception):
        if request.url.path.startswith("/api/"):
            return JSONResponse({"error": "Not found"}, status_code=404)
        return templates.TemplateResponse(
            request,
            "error.html",
            {"title": "Page not found", "message": "That page does not exist."},
            status_code=404,
        )

    app.include_router(routes_verify.router)
    app.include_router(routes_dashboard.router)
    app.include_router(routes_api.router)

    return app


# Exposed for `uvicorn vouch.web.app:app` style launches when env is configured.
def _lazy_app() -> FastAPI:  # pragma: no cover
    return create_app()
