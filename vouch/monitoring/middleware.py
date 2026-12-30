"""ASGI request monitoring middleware.

Adds request and correlation identifiers, binds logging context, measures
duration and records low-cardinality HTTP metrics. It never logs raw headers,
cookies, IP addresses or request bodies.
"""

from __future__ import annotations

import re
import time
import uuid
from typing import Any

from .logging_setup import bind_request_context, clear_request_context, get_logger
from .metrics import HTTP_IN_FLIGHT, observe_http

_SAFE_ID = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


def _clean_id(value: str | None) -> str:
    if value and _SAFE_ID.match(value):
        return value
    return uuid.uuid4().hex


def _route_template(scope: dict[str, Any]) -> str:
    route = scope.get("route")
    path = getattr(route, "path_format", None) or getattr(route, "path", None)
    if path:
        return str(path)
    return "unmatched"


class MonitoringMiddleware:
    """Pure ASGI middleware so body streaming limits remain intact."""

    def __init__(self, app: Any) -> None:
        self.app = app
        self.log = get_logger("vouch.http")

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        headers = {bytes(k).lower(): bytes(v) for k, v in (scope.get("headers") or [])}
        raw_request_id = headers.get(b"x-request-id", b"").decode("latin-1", "ignore").strip()
        raw_correlation = headers.get(b"x-correlation-id", b"").decode("latin-1", "ignore").strip()
        request_id = _clean_id(raw_request_id or None)
        correlation_id = _clean_id(raw_correlation or request_id)
        scope.setdefault("state", {})
        try:
            scope["state"]["request_id"] = request_id
            scope["state"]["correlation_id"] = correlation_id
        except Exception:
            pass

        method = str(scope.get("method") or "GET").upper()
        started = time.perf_counter()
        status_code = 500
        response_started = False
        bind_request_context(request_id, correlation_id)
        HTTP_IN_FLIGHT.inc()

        async def send_wrapper(message):
            nonlocal status_code, response_started
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status") or 500)
                response_started = True
                raw_headers = list(message.get("headers") or [])
                raw_headers.append((b"x-request-id", request_id.encode("latin-1")))
                raw_headers.append((b"x-correlation-id", correlation_id.encode("latin-1")))
                message = {**message, "headers": raw_headers}
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception:
            elapsed = time.perf_counter() - started
            observe_http(method, _route_template(scope), 500, elapsed)
            self.log.exception(
                "request_failed",
                method=method,
                route=_route_template(scope),
                status=500,
                duration_ms=round(elapsed * 1000, 2),
            )
            raise
        finally:
            HTTP_IN_FLIGHT.dec()
            elapsed = time.perf_counter() - started
            route = _route_template(scope)
            if response_started:
                observe_http(method, route, status_code, elapsed)
                self.log.info(
                    "request_completed",
                    method=method,
                    route=route,
                    status=status_code,
                    duration_ms=round(elapsed * 1000, 2),
                )
            clear_request_context()
