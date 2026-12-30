"""Health checks for liveness, readiness and full diagnostics.

Liveness never depends on external providers. Readiness checks the database.
The full health report degrades when the database or providers fail, without
exposing secrets, connection strings, stack traces or internal addresses.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from .. import __version__
from .metrics import record_db_connection_failure, record_db_query


async def check_database(app: Any, *, timeout: float = 3.0) -> dict[str, Any]:
    repo = getattr(app.state, "repo", None)
    if repo is None:
        return {"status": "fail", "latency_ms": None, "detail": "database not configured"}
    started = time.perf_counter()
    try:
        ping = getattr(repo, "ping", None)
        if callable(ping):
            result = ping()
        else:
            pool = getattr(repo, "pool", None)
            if pool is None:
                return {"status": "fail", "latency_ms": None, "detail": "database not initialized"}
            result = pool.fetchval("select 1")
        if asyncio.iscoroutine(result) or hasattr(result, "__await__"):
            await asyncio.wait_for(result, timeout=timeout)
        elapsed = time.perf_counter() - started
        record_db_query("ping", elapsed)
        return {"status": "ok", "latency_ms": round(elapsed * 1000, 3), "detail": ""}
    except Exception as exc:
        elapsed = time.perf_counter() - started
        record_db_query("ping", elapsed, failed=True)
        record_db_connection_failure()
        return {
            "status": "fail",
            "latency_ms": round(elapsed * 1000, 3),
            "detail": f"database check failed ({type(exc).__name__})",
        }


def provider_health(app: Any) -> dict[str, Any]:
    intel = getattr(app.state, "intel", None)
    providers: list[dict[str, Any]] = []
    if intel is not None:
        try:
            raw = intel.health() if hasattr(intel, "health") else {}
            for item in raw.get("providers", []) if isinstance(raw, dict) else []:
                if not isinstance(item, dict):
                    continue
                status = str(item.get("status") or "unknown")
                providers.append(
                    {
                        "provider": str(item.get("provider") or "unknown")[:48],
                        "dataset_family": str(item.get("dataset_family") or "")[:48],
                        "status": status,
                        "open_seconds_remaining": item.get("open_seconds_remaining"),
                    }
                )
        except Exception:
            providers = []
    failing = [p for p in providers if p["status"] == "open"]
    configured = len(providers)
    if configured == 0:
        status = "unavailable"
    elif failing:
        status = "degraded"
    else:
        status = "ok"
    return {
        "status": status,
        "configured": configured,
        "failing": len(failing),
        "providers": providers,
    }


async def bot_health(app: Any, *, max_age_seconds: float = 90.0) -> dict[str, Any]:
    repo = getattr(app.state, "repo", None)
    heartbeat = None
    getter = getattr(repo, "get_bot_heartbeat", None) if repo is not None else None
    if callable(getter):
        try:
            heartbeat = await getter()
        except Exception:
            heartbeat = None
    if not isinstance(heartbeat, dict):
        return {"status": "unknown", "connected": False, "last_seen_age_seconds": None}
    last_seen = heartbeat.get("last_seen_at")
    age: float | None = None
    try:
        import datetime as dt

        if isinstance(last_seen, dt.datetime):
            if last_seen.tzinfo is None:
                last_seen = last_seen.replace(tzinfo=dt.timezone.utc)
            age = max(0.0, (dt.datetime.now(dt.timezone.utc) - last_seen).total_seconds())
    except Exception:
        age = None
    healthy = age is not None and age <= max_age_seconds
    return {
        "status": "online" if healthy else "stale",
        "connected": healthy,
        "last_seen_age_seconds": round(age, 1) if age is not None else None,
        "guild_count": heartbeat.get("guild_count"),
        "latency_ms": heartbeat.get("latency_ms"),
    }


def cloudflare_status(app: Any) -> dict[str, Any]:
    """Coarse Cloudflare integration state for health and monitoring.

    Contains configuration modes and counts only: no tokens, hostnames or IPs.
    """
    settings = getattr(app.state, "settings", None)
    try:
        from ..cloudflare.ip_ranges import cloudflare_networks
        from ..cloudflare.turnstile import turnstile_enabled

        range_count = len(cloudflare_networks(settings))
        has_custom_file = bool(str(getattr(settings, "cloudflare_ip_ranges_file", "") or "").strip())
        ts = turnstile_enabled(settings)
    except Exception:
        range_count = 0
        has_custom_file = False
        ts = False
    monitor = getattr(app.state, "cloudflare_events", None)
    last_success = getattr(monitor, "last_success_at", None) if monitor is not None else None
    return {
        "trusted_client_ip": "enabled" if bool(getattr(settings, "trust_cloudflare_headers", False)) else "disabled",
        "origin_lock": "enabled" if bool(getattr(settings, "cloudflare_only", False)) else "disabled",
        "turnstile": "enabled" if ts else "disabled",
        "turnstile_unavailable_policy": str(getattr(settings, "turnstile_unavailable_policy", "reject") or "reject"),
        "security_events": "enabled" if getattr(monitor, "enabled", False) else "disabled",
        "ip_range_source": "custom" if has_custom_file else "official",
        "ip_range_count": range_count,
        "events_last_success_at": str(last_success.isoformat())
        if last_success is not None and hasattr(last_success, "isoformat")
        else None,
    }


async def build_health(app: Any) -> dict[str, Any]:
    settings = getattr(app.state, "settings", None)
    environment = str(getattr(settings, "environment", "production") or "production")
    database = await check_database(app)
    providers = provider_health(app)
    bot = await bot_health(app)
    app_state = getattr(app.state, "started_at", None)
    uptime = round(max(0.0, time.time() - app_state), 1) if app_state else None

    components = {
        "database": database["status"],
        "providers": providers["status"],
        "discord_bot": bot["status"],
    }
    if database["status"] == "fail":
        overall = "error"
    elif providers["status"] in ("degraded", "unavailable") or bot["status"] == "stale":
        overall = "degraded"
    else:
        overall = "ok"
    return {
        "status": overall,
        "service": "vouch",
        "version": __version__,
        "environment": environment,
        "uptime_seconds": uptime,
        "components": components,
        "database": {
            "status": database["status"],
            "latency_ms": database["latency_ms"],
        },
        "providers": {
            "status": providers["status"],
            "configured": providers["configured"],
            "failing": providers["failing"],
        },
        "discord_bot": {
            "status": bot["status"],
            "connected": bot["connected"],
            "last_seen_age_seconds": bot["last_seen_age_seconds"],
        },
        "cloudflare": cloudflare_status(app),
    }


def liveness_payload() -> dict[str, Any]:
    return {"status": "ok", "service": "vouch", "version": __version__}


async def readiness_payload(app: Any) -> tuple[int, dict[str, Any]]:
    database = await check_database(app)
    providers = provider_health(app)
    ready = database["status"] == "ok"
    body = {
        "status": "ready" if ready else "not_ready",
        "service": "vouch",
        "version": __version__,
        "checks": {
            "database": database["status"],
            "providers": providers["status"],
        },
    }
    return (200 if ready else 503), body
