"""Health, readiness and Prometheus metrics endpoints.

* /health/live  - process liveness; never depends on external providers.
* /health/ready - readiness; checks the database.
* /health       - coarse full report (no secrets, stack traces or addresses).
* /metrics      - Prometheus exposition; requires the monitoring token or a
                  superadmin dashboard session.
"""

from __future__ import annotations


from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

from ..crypto import constant_time_equals
from ..monitoring.health import build_health, liveness_payload, readiness_payload
from ..monitoring.metrics import render_metrics
from .deps import get_session

router = APIRouter()


def _presented_token(request: Request) -> str:
    header = request.headers.get("x-monitoring-token")
    if header:
        return header.strip()
    authorization = request.headers.get("authorization", "")
    if authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return ""


def is_metrics_authorized(request: Request) -> tuple[bool, bool]:
    """Return (allowed, authenticated). Monitoring token grants access; a
    superadmin dashboard session also grants access."""
    settings = request.app.state.settings
    expected = str(getattr(settings, "monitoring_token", "") or "")
    supplied = _presented_token(request)
    if expected and supplied and constant_time_equals(expected, supplied):
        return True, True
    session = get_session(request)
    if session and int(session.get("uid", 0)) in settings.superadmin_ids:
        return True, True
    return False, bool(session or supplied)


@router.get("/health/live")
async def health_live():
    return JSONResponse(liveness_payload())


@router.get("/health/ready")
async def health_ready(request: Request):
    status, body = await readiness_payload(request.app)
    return JSONResponse(body, status_code=status)


@router.get("/health")
async def health_full(request: Request):
    body = await build_health(request.app)
    return JSONResponse(body)


@router.get("/metrics")
async def metrics(request: Request):
    allowed, authenticated = is_metrics_authorized(request)
    if not allowed:
        status = 403 if authenticated else 401
        response = JSONResponse({"error": "Monitoring access is required."}, status_code=status)
        if status == 401:
            response.headers["WWW-Authenticate"] = 'Bearer realm="vouch-metrics"'
        return response
    return Response(
        content=render_metrics(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )
