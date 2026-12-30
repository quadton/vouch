"""Prometheus metrics for Vouch.

Only low-cardinality labels are allowed (route templates, providers, decision
classes). Discord IDs, IP addresses, usernames, fingerprint values and free
text error strings are never used as labels.
"""

from __future__ import annotations

import os
import resource
import time
from typing import Any

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, generate_latest
from prometheus_client.core import GaugeMetricFamily

REGISTRY = CollectorRegistry(auto_describe=True)
_START_TIME = time.time()

# --------------------------------------------------------------------- HTTP
HTTP_REQUESTS = Counter(
    "vouch_http_requests_total",
    "Total HTTP requests.",
    ["method", "route", "status"],
    registry=REGISTRY,
)
HTTP_ERRORS = Counter(
    "vouch_http_errors_total",
    "HTTP responses with status 4xx or 5xx.",
    ["method", "route", "status_class"],
    registry=REGISTRY,
)
HTTP_LATENCY = Histogram(
    "vouch_http_request_duration_seconds",
    "HTTP request duration in seconds.",
    ["method", "route"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
    registry=REGISTRY,
)
HTTP_IN_FLIGHT = Gauge(
    "vouch_http_requests_in_flight",
    "HTTP requests currently being handled.",
    registry=REGISTRY,
)
RATE_LIMIT_REJECTIONS = Counter(
    "vouch_rate_limit_rejections_total",
    "Requests rejected by rate limiting.",
    ["scope"],
    registry=REGISTRY,
)
AUTH_FAILURES = Counter(
    "vouch_auth_failures_total",
    "Authentication or authorization failures.",
    ["reason"],
    registry=REGISTRY,
)

# ------------------------------------------------------------- Verification
VERIFICATION_ATTEMPTS = Counter(
    "vouch_verification_attempts_total",
    "Total verification attempts processed.",
    registry=REGISTRY,
)
VERIFICATION_APPROVED = Counter(
    "vouch_verification_approved_total",
    "Approved verifications.",
    registry=REGISTRY,
)
VERIFICATION_BLOCKED = Counter(
    "vouch_verification_blocked_total",
    "Blocked verifications.",
    registry=REGISTRY,
)
VERIFICATION_REVIEW = Counter(
    "vouch_verification_manual_review_total",
    "Verifications held for manual review.",
    registry=REGISTRY,
)
VERIFICATION_RETRY = Counter(
    "vouch_verification_retry_total",
    "Verifications returned as retryable.",
    registry=REGISTRY,
)
VERIFICATION_FAILURES = Counter(
    "vouch_verification_failures_total",
    "Verification outcome reasons.",
    ["reason"],
    registry=REGISTRY,
)
VERIFICATION_PROVIDER_UNAVAILABLE = Counter(
    "vouch_verification_provider_unavailable_total",
    "Verification checks where network intelligence was unavailable.",
    registry=REGISTRY,
)
VERIFICATION_DURATION = Histogram(
    "vouch_verification_processing_seconds",
    "Time spent processing a verification check.",
    buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0),
    registry=REGISTRY,
)

# ----------------------------------------------------------------- Anti-alt
ANTI_ALT_DECISIONS = Counter(
    "vouch_anti_alt_decisions_total",
    "Anti-alt correlation decisions by classification.",
    ["classification"],
    registry=REGISTRY,
)
ANTI_ALT_STRONG = Counter(
    "vouch_anti_alt_strong_detections_total",
    "Strong anti-alt detections.",
    registry=REGISTRY,
)
ANTI_ALT_MANUAL_REVIEW = Counter(
    "vouch_anti_alt_manual_review_decisions_total",
    "Anti-alt decisions that require manual review.",
    registry=REGISTRY,
)
ANTI_ALT_DEGRADED = Counter(
    "vouch_anti_alt_degraded_assessments_total",
    "Anti-alt assessments with a degraded retrieval outcome.",
    ["source"],
    registry=REGISTRY,
)
ANTI_ALT_RETRIEVAL_FAILURES = Counter(
    "vouch_anti_alt_retrieval_failures_total",
    "Anti-alt evidence retrieval failures by source.",
    ["source"],
    registry=REGISTRY,
)
ANTI_ALT_EXPIRED = Counter(
    "vouch_anti_alt_expired_evidence_total",
    "Historical evidence records that expired or were stale.",
    registry=REGISTRY,
)
ANTI_ALT_SIMILARITY = Histogram(
    "vouch_anti_alt_similarity",
    "Distribution of weighted fingerprint similarity confidence.",
    buckets=(0.1, 0.2, 0.3, 0.45, 0.6, 0.7, 0.8, 0.9, 1.0),
    registry=REGISTRY,
)
ANTI_ALT_CATEGORIES = Counter(
    "vouch_anti_alt_evidence_categories_total",
    "Evidence records by category.",
    ["category"],
    registry=REGISTRY,
)
ANTI_ALT_DURATION = Histogram(
    "vouch_anti_alt_decision_seconds",
    "Time spent in anti-alt evaluation and evidence retrieval.",
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
    registry=REGISTRY,
)

# ---------------------------------------------------------------- Providers
PROVIDER_REQUESTS = Counter(
    "vouch_provider_requests_total",
    "Provider lookups by provider and outcome.",
    ["provider", "outcome"],
    registry=REGISTRY,
)
PROVIDER_LATENCY = Histogram(
    "vouch_provider_latency_seconds",
    "Provider lookup latency in seconds.",
    ["provider"],
    buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
    registry=REGISTRY,
)
PROVIDER_CACHE = Counter(
    "vouch_provider_cache_total",
    "Provider cache hits and misses.",
    ["provider", "result"],
    registry=REGISTRY,
)
PROVIDER_CIRCUIT = Gauge(
    "vouch_provider_circuit_state",
    "Provider circuit breaker state (1 = open, 0 = closed).",
    ["provider"],
    registry=REGISTRY,
)
PROVIDER_UNSUPPORTED = Counter(
    "vouch_provider_unsupported_plan_total",
    "Provider responses reporting an unsupported plan.",
    ["provider"],
    registry=REGISTRY,
)
PROVIDER_CIRCUIT_OPENINGS = Counter(
    "vouch_provider_circuit_openings_total",
    "Provider circuit-breaker closed-to-open transitions.",
    ["provider"],
    registry=REGISTRY,
)
_CIRCUIT_OPEN_STATE: dict[str, bool] = {}

# ----------------------------------------------------------- Infrastructure
DB_CONNECTION_FAILURES = Counter(
    "vouch_db_connection_failures_total",
    "Database connection and pool failures.",
    registry=REGISTRY,
)
DB_QUERY_DURATION = Histogram(
    "vouch_db_query_duration_seconds",
    "Database query latency in seconds.",
    ["operation"],
    buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
    registry=REGISTRY,
)
BACKGROUND_TASK_FAILURES = Counter(
    "vouch_background_task_failures_total",
    "Background task failures by task name.",
    ["task"],
    registry=REGISTRY,
)
EVENT_LOOP_LAG = Gauge(
    "vouch_event_loop_lag_seconds",
    "Measured asyncio event loop lag in seconds.",
    registry=REGISTRY,
)
BOT_CONNECTED = Gauge(
    "vouch_discord_bot_connected",
    "Discord bot gateway state (1 = connected, 0 = disconnected).",
    registry=REGISTRY,
)
BOT_LATENCY = Gauge(
    "vouch_discord_bot_latency_seconds",
    "Discord gateway latency in seconds.",
    registry=REGISTRY,
)
ALERTS_FIRED = Counter(
    "vouch_alerts_fired_total",
    "Operational alerts fired by kind.",
    ["kind"],
    registry=REGISTRY,
)

# --------------------------------------------------------------- Cloudflare
TURNSTILE_VALIDATIONS = Counter(
    "vouch_turnstile_validations_total",
    "Turnstile server-side validation outcomes.",
    ["outcome"],
    registry=REGISTRY,
)
CLOUDFLARE_SECURITY_EVENTS = Counter(
    "vouch_cloudflare_security_events_total",
    "Cloudflare firewall security events by action.",
    ["action"],
    registry=REGISTRY,
)
CLOUDFLARE_EVENTS_LAST_SUCCESS = Gauge(
    "vouch_cloudflare_security_events_last_success_timestamp_seconds",
    "Unix time of the last successful Cloudflare security-event poll.",
    registry=REGISTRY,
)
CLOUDFLARE_EVENTS_POLL_FAILURES = Counter(
    "vouch_cloudflare_security_events_poll_failures_total",
    "Cloudflare security-event polls that failed.",
    registry=REGISTRY,
)
CLOUDFLARE_IP_RANGES = Gauge(
    "vouch_cloudflare_ip_ranges",
    "Verified Cloudflare IP networks used for trusted client-IP extraction.",
    registry=REGISTRY,
)
CLOUDFLARE_IP_RANGES_LAST_REFRESH = Gauge(
    "vouch_cloudflare_ip_ranges_last_refresh_timestamp_seconds",
    "Unix time of the last successful Cloudflare IP range refresh.",
    registry=REGISTRY,
)


def _read_memory_bytes() -> float:
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return float(int(parts[1]) * 1024)
    except OSError:
        pass
    try:
        return float(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024)
    except Exception:
        return 0.0


def _read_cpu_seconds() -> float:
    try:
        with open("/proc/self/stat", "r", encoding="utf-8") as handle:
            fields = handle.read().split()
            # utime + stime are fields 14 and 15 (1-indexed) in clock ticks.
            ticks = int(fields[13]) + int(fields[14])
            return ticks / float(os.sysconf("SC_CLK_TCK"))
    except Exception:
        try:
            times = os.times()
            return float(times.user + times.system)
        except Exception:
            return 0.0


class _RuntimeCollector:
    """Collects process resource gauges and app uptime at scrape time."""

    def __init__(self) -> None:
        self._last_cpu: float | None = None
        self._last_time: float | None = None
        self._cpu_percent: float = 0.0

    def collect(self):  # pragma: no cover - exercised through render_metrics
        now = time.time()
        cpu = _read_cpu_seconds()
        if self._last_cpu is not None and self._last_time is not None and now > self._last_time:
            delta = max(0.0, cpu - self._last_cpu)
            self._cpu_percent = (delta / (now - self._last_time)) * 100.0
        self._last_cpu = cpu
        self._last_time = now

        uptime = GaugeMetricFamily("vouch_app_uptime_seconds", "Application uptime in seconds.")
        uptime.add_metric([], max(0.0, now - _START_TIME))
        yield uptime

        memory = GaugeMetricFamily("vouch_process_memory_bytes", "Resident memory usage in bytes.")
        memory.add_metric([], _read_memory_bytes())
        yield memory

        cpu_metric = GaugeMetricFamily("vouch_process_cpu_percent", "Process CPU usage percent since the last scrape.")
        cpu_metric.add_metric([], max(0.0, min(100.0 * max(1, os.cpu_count() or 1), self._cpu_percent)))
        yield cpu_metric


REGISTRY.register(_RuntimeCollector())


def render_metrics() -> bytes:
    """Render the Prometheus text exposition format."""
    return generate_latest(REGISTRY)


def observe_http(method: str, route: str, status: int, duration: float) -> None:
    method = (method or "GET").upper()[:12]
    route = (route or "unmatched")[:160]
    HTTP_REQUESTS.labels(method=method, route=route, status=str(int(status))).inc()
    HTTP_LATENCY.labels(method=method, route=route).observe(max(0.0, float(duration)))
    if status >= 400:
        HTTP_ERRORS.labels(method=method, route=route, status_class=f"{int(status) // 100}xx").inc()


def record_rate_limit_rejection(scope: str) -> None:
    RATE_LIMIT_REJECTIONS.labels(scope=str(scope or "unknown")[:48]).inc()


def record_auth_failure(reason: str) -> None:
    AUTH_FAILURES.labels(reason=str(reason or "unknown")[:48]).inc()


def record_verification_outcome(
    *,
    status: str,
    reason_code: str,
    duration: float,
    intel_pending: bool = False,
    degraded: bool = False,
    anti_decision: str = "",
    anti_confidence: float = 0.0,
    evidence: list[dict[str, Any]] | None = None,
    expired_evidence: int = 0,
) -> None:
    """Record one verification outcome and its anti-alt statistics."""
    VERIFICATION_ATTEMPTS.inc()
    VERIFICATION_DURATION.observe(max(0.0, float(duration)))
    if status == "approved":
        VERIFICATION_APPROVED.inc()
    elif status == "blocked":
        VERIFICATION_BLOCKED.inc()
    elif status == "review":
        VERIFICATION_REVIEW.inc()
    elif status == "retry":
        VERIFICATION_RETRY.inc()
    if reason_code and status != "approved":
        VERIFICATION_FAILURES.labels(reason=str(reason_code)[:48]).inc()
    if intel_pending:
        VERIFICATION_PROVIDER_UNAVAILABLE.inc()
    decision = (anti_decision or "LOW_RISK")[:32]
    ANTI_ALT_DECISIONS.labels(classification=decision).inc()
    if decision == "STRONG_ALT_EVIDENCE":
        ANTI_ALT_STRONG.inc()
    if decision == "MANUAL_REVIEW" or degraded:
        ANTI_ALT_MANUAL_REVIEW.inc()
    try:
        ANTI_ALT_SIMILARITY.observe(max(0.0, min(1.0, float(anti_confidence))))
    except (TypeError, ValueError):
        pass
    for record in evidence or []:
        if isinstance(record, dict):
            category = str(record.get("category") or "unknown")[:32]
            ANTI_ALT_CATEGORIES.labels(category=category).inc()
    if expired_evidence:
        ANTI_ALT_EXPIRED.inc(int(expired_evidence))


def record_provider_result(
    provider: str,
    *,
    status: str,
    duration: float | None = None,
) -> None:
    provider = str(provider or "unknown")[:48]
    outcome_map = {
        "ok": "success",
        "unavailable": "failed",
        "timeout": "timeout",
        "error": "failed",
        "invalid_input": "invalid_input",
        "disabled": "disabled",
        "unsupported": "unsupported",
    }
    outcome = outcome_map.get(str(status or "error"), "failed")
    PROVIDER_REQUESTS.labels(provider=provider, outcome=outcome).inc()
    if duration is not None:
        PROVIDER_LATENCY.labels(provider=provider).observe(max(0.0, float(duration)))
    if status == "unsupported":
        PROVIDER_UNSUPPORTED.labels(provider=provider).inc()


def record_provider_cache(provider: str, hit: bool) -> None:
    PROVIDER_CACHE.labels(provider=str(provider or "unknown")[:48], result="hit" if hit else "miss").inc()


def record_provider_circuit(provider: str, is_open: bool) -> None:
    name = str(provider or "unknown")[:48]
    PROVIDER_CIRCUIT.labels(provider=name).set(1.0 if is_open else 0.0)
    was_open = _CIRCUIT_OPEN_STATE.get(name, False)
    if is_open and not was_open:
        PROVIDER_CIRCUIT_OPENINGS.labels(provider=name).inc()
    _CIRCUIT_OPEN_STATE[name] = bool(is_open)


def record_db_connection_failure() -> None:
    DB_CONNECTION_FAILURES.inc()


def record_db_query(operation: str, duration: float, *, failed: bool = False) -> None:
    DB_QUERY_DURATION.labels(operation=str(operation or "unknown")[:40]).observe(max(0.0, float(duration)))
    if failed:
        DB_CONNECTION_FAILURES.inc()


def record_background_task_failure(task: str) -> None:
    BACKGROUND_TASK_FAILURES.labels(task=str(task or "unknown")[:48]).inc()


def set_event_loop_lag(seconds: float) -> None:
    EVENT_LOOP_LAG.set(max(0.0, float(seconds)))


def set_bot_health(connected: bool, latency: float | None = None) -> None:
    BOT_CONNECTED.set(1.0 if connected else 0.0)
    if latency is not None:
        BOT_LATENCY.set(max(0.0, float(latency)))


def record_alert_fired(kind: str) -> None:
    ALERTS_FIRED.labels(kind=str(kind or "unknown")[:48]).inc()


def record_anti_alt_similarity(value: float) -> None:
    try:
        ANTI_ALT_SIMILARITY.observe(max(0.0, min(1.0, float(value))))
    except (TypeError, ValueError):
        pass


def record_anti_alt_degraded(source: str) -> None:
    provider_source = str(source or "unknown")[:48]
    ANTI_ALT_DEGRADED.labels(source=provider_source).inc()
    ANTI_ALT_RETRIEVAL_FAILURES.labels(source=provider_source).inc()


def record_turnstile_result(outcome: str) -> None:
    TURNSTILE_VALIDATIONS.labels(outcome=str(outcome or "unknown")[:32]).inc()


def record_cloudflare_event(action: str, count: int = 1) -> None:
    safe = str(action or "unknown").strip().lower()[:32] or "unknown"
    if not all(ch.isalnum() or ch == "_" for ch in safe):
        safe = "other"
    try:
        value = max(1, int(count))
    except (TypeError, ValueError):
        value = 1
    CLOUDFLARE_SECURITY_EVENTS.labels(action=safe).inc(value)


def record_cloudflare_poll(success: bool) -> None:
    if success:
        CLOUDFLARE_EVENTS_LAST_SUCCESS.set(time.time())
    else:
        CLOUDFLARE_EVENTS_POLL_FAILURES.inc()


def set_cloudflare_ip_ranges(count: int, *, refreshed: bool = False) -> None:
    CLOUDFLARE_IP_RANGES.set(max(0, int(count)))
    if refreshed:
        CLOUDFLARE_IP_RANGES_LAST_REFRESH.set(time.time())


def update_runtime_gauges() -> None:
    """Refresh runtime gauges on demand (used by tests and health snapshots)."""
    try:
        _read_memory_bytes()
    except Exception:
        pass
