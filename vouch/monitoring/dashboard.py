"""Build live operational snapshots for the monitoring dashboard.

All values come from real process counters, gauges, health checks and stored
incidents. No historical time series is fabricated: counters are labelled as
"since process start" and incident history comes from the database when the
deployment has collected it.
"""

from __future__ import annotations

from typing import Any

from .health import build_health
from .metrics import REGISTRY, _read_memory_bytes


def _samples() -> list[tuple[str, dict[str, str], float]]:
    out: list[tuple[str, dict[str, str], float]] = []
    for family in REGISTRY.collect():
        for sample in family.samples:
            out.append((sample.name, dict(sample.labels), float(sample.value)))
    return out


def _sum(samples: list[tuple[str, dict[str, str], float]], name: str, **match: str) -> float:
    total = 0.0
    for sample_name, labels, value in samples:
        if sample_name != name:
            continue
        if all(labels.get(k) == v for k, v in match.items()):
            total += value
    return total


def _histogram(samples: list[tuple[str, dict[str, str], float]], metric: str) -> dict[str, float]:
    count = _sum(samples, f"{metric}_count")
    total = _sum(samples, f"{metric}_sum")
    avg = (total / count) if count > 0 else 0.0
    buckets: dict[float, float] = {}
    for name, labels, value in samples:
        if name == f"{metric}_bucket" and labels.get("le") not in (None, "+Inf"):
            try:
                bound = float(labels["le"])
            except (TypeError, ValueError):
                continue
            buckets[bound] = buckets.get(bound, 0.0) + value
    quantiles: dict[str, float] = {}
    for label, q in (("p50", 0.50), ("p95", 0.95), ("p99", 0.99)):
        quantiles[label] = 0.0
        if count > 0:
            target = q * count
            for bound in sorted(buckets):
                if buckets[bound] >= target:
                    quantiles[label] = bound
                    break
    return {"count": count, "sum": total, "avg": avg, **quantiles}


def _grouped(samples: list[tuple[str, dict[str, str], float]], name: str, label: str) -> dict[str, float]:
    out: dict[str, float] = {}
    for sample_name, labels, value in samples:
        if sample_name != name:
            continue
        key = str(labels.get(label) or "unknown")
        out[key] = out.get(key, 0.0) + value
    return out


async def build_dashboard_snapshot(app: Any, repo: Any | None = None) -> dict[str, Any]:
    samples = _samples()
    health = await build_health(app)

    total_requests = _sum(samples, "vouch_http_requests_total")
    errors_4xx = _sum(samples, "vouch_http_errors_total", status_class="4xx")
    errors_5xx = _sum(samples, "vouch_http_errors_total", status_class="5xx")
    error_rate = (errors_5xx / total_requests) if total_requests > 0 else 0.0
    latency = _histogram(samples, "vouch_http_request_duration_seconds")
    by_status = _grouped(samples, "vouch_http_requests_total", "status")

    verification = {
        "attempts": _sum(samples, "vouch_verification_attempts_total"),
        "approved": _sum(samples, "vouch_verification_approved_total"),
        "blocked": _sum(samples, "vouch_verification_blocked_total"),
        "manual_review": _sum(samples, "vouch_verification_manual_review_total"),
        "retry": _sum(samples, "vouch_verification_retry_total"),
        "provider_unavailable": _sum(samples, "vouch_verification_provider_unavailable_total"),
        "duration": _histogram(samples, "vouch_verification_processing_seconds"),
        "failure_reasons": _grouped(samples, "vouch_verification_failures_total", "reason"),
    }
    anti_alt = {
        "decisions": _grouped(samples, "vouch_anti_alt_decisions_total", "classification"),
        "strong": _sum(samples, "vouch_anti_alt_strong_detections_total"),
        "manual_review": _sum(samples, "vouch_anti_alt_manual_review_decisions_total"),
        "degraded": _grouped(samples, "vouch_anti_alt_degraded_assessments_total", "source"),
        "retrieval_failures": _grouped(samples, "vouch_anti_alt_retrieval_failures_total", "source"),
        "expired_evidence": _sum(samples, "vouch_anti_alt_expired_evidence_total"),
        "categories": _grouped(samples, "vouch_anti_alt_evidence_categories_total", "category"),
        "similarity": _histogram(samples, "vouch_anti_alt_similarity"),
        "duration": _histogram(samples, "vouch_anti_alt_decision_seconds"),
    }

    provider_names = sorted(
        {labels.get("provider", "unknown") for name, labels, _ in samples if name.startswith("vouch_provider_")}
    )
    providers: list[dict[str, Any]] = []
    for provider in provider_names:
        requests = {
            outcome: _sum(samples, "vouch_provider_requests_total", provider=provider, outcome=outcome)
            for outcome in ("success", "failed", "timeout", "rate_limited", "unsupported", "invalid_input", "disabled")
        }
        latency_samples = [
            s for s in samples if s[0].startswith("vouch_provider_latency_seconds") and s[1].get("provider") == provider
        ]
        lat = _histogram(latency_samples, "vouch_provider_latency_seconds")
        circuit = _sum(samples, "vouch_provider_circuit_state", provider=provider)
        providers.append(
            {
                "provider": provider,
                "requests": requests,
                "cache_hits": _sum(samples, "vouch_provider_cache_total", provider=provider, result="hit"),
                "cache_misses": _sum(samples, "vouch_provider_cache_total", provider=provider, result="miss"),
                "latency_avg": lat["avg"],
                "latency_p95": lat["p95"],
                "circuit_open": circuit >= 0.5,
            }
        )

    resources = {
        "uptime_seconds": health.get("uptime_seconds") or 0.0,
        "memory_bytes": _read_memory_bytes(),
        "cpu_percent": validate_cpu(),
        "event_loop_lag_seconds": _sum(samples, "vouch_event_loop_lag_seconds"),
        "background_task_failures": _grouped(samples, "vouch_background_task_failures_total", "task"),
    }
    database = {
        "status": health["database"]["status"],
        "latency_ms": health["database"]["latency_ms"],
        "connection_failures": _sum(samples, "vouch_db_connection_failures_total"),
        "query": _histogram(samples, "vouch_db_query_duration_seconds"),
    }

    incidents: list[dict[str, Any]] = []
    history_available = False
    if repo is not None:
        lister = getattr(repo, "list_monitoring_incidents", None)
        if callable(lister):
            try:
                incidents = await lister(limit=25)
                history_available = bool(incidents)
            except Exception:
                incidents = []
    if not incidents:
        alerts = getattr(app.state, "alerts", None)
        if alerts is not None:
            incidents = alerts.recent_incidents(limit=25)

    alerts_state = getattr(app.state, "alerts", None)
    return {
        "health": health,
        "cloudflare": {
            "events": _grouped(samples, "vouch_cloudflare_security_events_total", "action"),
            "turnstile": _grouped(samples, "vouch_turnstile_validations_total", "outcome"),
            "poll_failures": _sum(samples, "vouch_cloudflare_security_events_poll_failures_total"),
        },
        "http": {
            "total_requests": total_requests,
            "errors_4xx": errors_4xx,
            "errors_5xx": errors_5xx,
            "error_rate_5xx": error_rate,
            "latency": latency,
            "by_status": by_status,
            "rate_limit_rejections": _sum(samples, "vouch_rate_limit_rejections_total"),
            "auth_failures": _grouped(samples, "vouch_auth_failures_total", "reason"),
            "in_flight": _sum(samples, "vouch_http_requests_in_flight"),
        },
        "verification": verification,
        "anti_alt": anti_alt,
        "providers": providers,
        "resources": resources,
        "database": database,
        "incidents": incidents,
        "incident_history_available": history_available,
        "alerts": (getattr(alerts_state, "snapshot")() if alerts_state is not None else {}),
        "counter_scope": "since process start",
    }


def validate_cpu() -> float:
    """Read current CPU usage percentage without relying on private internals."""
    try:
        from .metrics import REGISTRY as _registry

        for family in _registry.collect():
            if family.name == "vouch_process_cpu_percent":
                for sample in family.samples:
                    return float(sample.value)
    except Exception:
        pass
    return 0.0
