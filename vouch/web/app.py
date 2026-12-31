"""FastAPI application factory.

Runs as one process for the verify page, moderator dashboard and JSON API.
A plain Vercel Python serverless deployment can serve this app; the Discord
gateway bot is a separate long-running process (see vouch/bot/bot.py).
"""

from __future__ import annotations

import asyncio
import ipaddress
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .. import __version__
from ..cloudflare.events import CloudflareEventsMonitor
from ..cloudflare.ip_ranges import cloudflare_ip_ranges_loop, is_cloudflare_ip
from ..cloudflare.turnstile import turnstile_enabled
from ..config import Settings, get_settings
from ..intel.service import IntelService
from ..models import effective_clean_pct
from ..monitoring.alerts import AlertManager, collect_snapshot
from ..monitoring.logging_setup import configure_logging, get_logger
from ..monitoring.middleware import MonitoringMiddleware
from ..monitoring.metrics import record_background_task_failure
from ..monitoring.runtime import start_loop_lag_monitor
from ..monitoring.sentry import capture_exception, init_sentry
from ..ratelimit import RateLimiter
from .deps import trusted_proxy_networks
from .oauth import DiscordOAuth
from . import routes_api, routes_dashboard, routes_monitoring, routes_verify

log = get_logger("vouch.web")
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


def _clean_pct_filter(
    value: Any,
    status: Any = "",
    points: Any = 0,
    alt_decision: Any = "",
    alt_confidence: Any = 0.0,
) -> int:
    return effective_clean_pct(
        value,
        status=str(status or ""),
        points=points,
        alt_decision=str(alt_decision or ""),
        alt_confidence=alt_confidence,
    )


templates.env.filters["dt"] = _fmt_dt
templates.env.filters["clean_pct"] = _clean_pct_filter
templates.env.globals["avatar_url"] = _discord_avatar_url
templates.env.globals["version"] = __version__


class RequestSizeLimitMiddleware:
    """Reject request bodies larger than the configured limit.

    Checks Content-Length when present and also counts streamed/chunked bytes,
    so a body without a length header cannot bypass the limit.
    """

    def __init__(self, app: Any, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def _fail(
        self,
        scope,
        receive,
        send,
        status_code: int,
        api_message: str,
        page_title: str,
        page_message: str,
    ) -> None:
        if str(scope.get("path") or "").startswith("/api/"):
            response = JSONResponse({"error": api_message}, status_code=status_code)
        else:
            request = Request(scope, receive)
            response = templates.TemplateResponse(
                request,
                "error.html",
                {"title": page_title, "message": page_message},
                status_code=status_code,
            )
        await response(scope, receive, send)

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        headers: dict[bytes, bytes] = {}
        for key, value in scope.get("headers") or []:
            headers[bytes(key).lower()] = value
        raw_length = headers.get(b"content-length")
        if raw_length is not None:
            try:
                content_length = int(raw_length.decode("latin-1").strip())
            except (UnicodeDecodeError, ValueError):
                await self._fail(
                    scope,
                    receive,
                    send,
                    400,
                    "Invalid Content-Length.",
                    "Bad request",
                    "The request could not be read.",
                )
                return
            if content_length < 0:
                await self._fail(
                    scope,
                    receive,
                    send,
                    400,
                    "Invalid Content-Length.",
                    "Bad request",
                    "The request could not be read.",
                )
                return
            if content_length > self.max_bytes:
                await self._fail(
                    scope,
                    receive,
                    send,
                    413,
                    "Request is too large.",
                    "Request too large",
                    "The request is too large.",
                )
                return
        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if message.get("type") == "http.disconnect":
                return
            body = message.get("body") or b""
            total += len(body)
            if total > self.max_bytes:
                await self._fail(
                    scope,
                    receive,
                    send,
                    413,
                    "Request is too large.",
                    "Request too large",
                    "The request is too large.",
                )
                return
            if body:
                chunks.append(body)
            if not message.get("more_body", False):
                break
        body = b"".join(chunks)
        delivered = False

        async def replay_receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send)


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

    configure_logging(
        level=getattr(settings, "log_level", "INFO"), json_output=bool(getattr(settings, "log_json", True))
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        started_at = time.time()
        app.state.settings = settings
        app.state.started_at = started_at
        environment = str(getattr(settings, "environment", "production") or "production").lower()
        if environment not in ("test", "development"):
            # Fail clearly when mandatory production settings are missing. The
            # message lists variable names only, never values.
            missing: list[str] = []
            if not settings.session_secret:
                missing.append("SESSION_SECRET")
            if not settings.hash_pepper:
                missing.append("HASH_PEPPER")
            if not settings.public_base_url:
                missing.append("PUBLIC_BASE_URL")
            if app.state.repo is None and not settings.database_url:
                missing.append("DATABASE_URL")
            if app.state.oauth is None:
                if not settings.discord_client_id:
                    missing.append("DISCORD_CLIENT_ID")
                if not settings.discord_client_secret:
                    missing.append("DISCORD_CLIENT_SECRET")
            if missing:
                log.error("startup_configuration_invalid", missing=missing, environment=environment)
                raise RuntimeError("Missing required environment variables: " + ", ".join(missing))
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
        app.state.sentry_enabled = init_sentry(settings)
        app.state.alerts = AlertManager(settings, repo=app.state.repo)
        app.state.monitoring_tasks: list[asyncio.Task] = []
        if getattr(app.state, "cloudflare_events", None) is None:
            app.state.cloudflare_events = CloudflareEventsMonitor(settings)
        if settings.intel_refresh_enabled and hasattr(app.state.intel, "start_background_refresh"):
            try:
                await app.state.intel.start_background_refresh(settings.intel_refresh_interval_seconds)
            except Exception:
                log.exception("Could not start intelligence dataset refresh")

        async def _monitoring_loop() -> None:
            interval = max(1.0, float(getattr(settings, "monitoring_interval_seconds", 30.0) or 30.0))
            while True:
                try:
                    snapshot = await collect_snapshot(app)
                    await app.state.alerts.evaluate(snapshot)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    record_background_task_failure("monitoring")
                    log.exception("monitoring_loop_failed", error_type=type(exc).__name__)
                    capture_exception(exc)
                await asyncio.sleep(interval)

        app.state.monitoring_tasks = [
            start_loop_lag_monitor(0.5),
            asyncio.create_task(_monitoring_loop(), name="monitoring-loop"),
        ]
        if bool(getattr(settings, "cloudflare_ip_ranges_auto_refresh", False)):
            app.state.monitoring_tasks.append(
                asyncio.create_task(cloudflare_ip_ranges_loop(settings), name="cloudflare-ip-ranges")
            )
        if app.state.cloudflare_events.enabled:
            app.state.monitoring_tasks.append(
                asyncio.create_task(app.state.cloudflare_events.run_forever(), name="cloudflare-security-events")
            )
        log.info(
            "app_startup",
            environment=getattr(settings, "environment", "production"),
            release=getattr(settings, "release", "1.0.0"),
            sentry_enabled=bool(getattr(app.state, "sentry_enabled", False)),
        )
        try:
            yield
        finally:
            tasks = list(getattr(app.state, "monitoring_tasks", []))
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            log.info("app_shutdown", uptime_seconds=round(time.time() - started_at, 2))
            # Each close step is isolated so one failed dependency never blocks
            # the graceful shutdown of the others.
            if owns_repo and app.state.repo is not None:
                try:
                    await app.state.repo.close()
                except Exception as exc:
                    log.exception("repo_close_failed", error_type=type(exc).__name__)
            if owns_intel and app.state.intel is not None:
                try:
                    await app.state.intel.close()
                except Exception as exc:
                    log.exception("intel_close_failed", error_type=type(exc).__name__)
            if owns_oauth and app.state.oauth is not None:
                close_oauth = getattr(app.state.oauth, "close", None)
                if close_oauth is not None:
                    try:
                        await close_oauth()
                    except Exception as exc:
                        log.exception("oauth_close_failed", error_type=type(exc).__name__)
            close_limiter = getattr(app.state.limiter, "close", None)
            if close_limiter is not None:
                try:
                    await close_limiter()
                except Exception as exc:
                    log.exception("limiter_close_failed", error_type=type(exc).__name__)

    app = FastAPI(
        title="Vouch",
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
    app.state.cloudflare_events = CloudflareEventsMonitor(settings)

    app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

    try:
        request_limit = int(getattr(settings, "max_request_bytes", 131072) or 131072)
    except (TypeError, ValueError):
        request_limit = 131072
    app.add_middleware(RequestSizeLimitMiddleware, max_bytes=request_limit)

    @app.middleware("http")
    async def cloudflare_origin_guard(request: Request, call_next):
        """Optional origin lock: only Cloudflare edge peers (or loopback) pass.

        Only enable CLOUDFLARE_ONLY when Cloudflare is the direct network peer
        (self-hosted origin behind a proxied zone). On Vercel the peer is the
        Vercel edge, so this option must stay off. The decision uses the socket
        peer address only; headers cannot satisfy it.
        """
        if not bool(getattr(settings, "cloudflare_only", False)):
            return await call_next(request)
        peer = request.client.host if request.client else ""
        try:
            loopback = ipaddress.ip_address(peer).is_loopback
        except ValueError:
            loopback = False
        if loopback or is_cloudflare_ip(peer, settings):
            return await call_next(request)
        return JSONResponse({"error": "Forbidden."}, status_code=403)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        csp = (
            "default-src 'self'; img-src 'self' https://cdn.discordapp.com data:; "
            "style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )
        if turnstile_enabled(settings):
            # Cloudflare Turnstile is the only allowed third-party origin, and
            # only while both Turnstile keys are configured.
            csp = (
                "default-src 'self'; img-src 'self' https://cdn.discordapp.com data:; "
                "style-src 'self' https://challenges.cloudflare.com; "
                "script-src 'self' https://challenges.cloudflare.com; "
                "connect-src 'self' https://challenges.cloudflare.com; "
                "frame-src https://challenges.cloudflare.com; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
            )
        response.headers.setdefault("Content-Security-Policy", csp)
        # CORS is intentionally disabled: no Access-Control-Allow-Origin header.
        is_https = request.url.scheme == "https"
        if (
            not is_https
            and settings.trust_proxy_headers
            and request.headers.get("x-forwarded-proto", "").lower() == "https"
        ):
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
        if request.url.path.startswith(("/verify", "/api", "/dashboard", "/auth", "/metrics", "/health")):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    # Outermost middleware: request IDs, correlation context and HTTP metrics.
    app.add_middleware(MonitoringMiddleware)

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        log.exception(
            "unhandled_request_error",
            path=request.url.path,
            method=request.method,
            error_type=type(exc).__name__,
        )
        capture_exception(exc)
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
                {
                    "title": "Link not valid",
                    "message": "This verification link is not valid or has expired. Ask a moderator for a new link.",
                },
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
    app.include_router(routes_monitoring.router)

    return app


# Exposed for `uvicorn vouch.web.app:app` style launches when env is configured.
def _lazy_app() -> FastAPI:  # pragma: no cover
    return create_app()
