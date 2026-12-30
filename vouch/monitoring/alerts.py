"""Operational alerting with thresholds, durations, deduplication and history.

Alerts never include Discord IDs, usernames, IP addresses, fingerprints or raw
verification evidence. Optional Discord webhook delivery uses a plain message
with only the alert kind, severity and a coarse summary.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .logging_setup import get_logger
from .metrics import REGISTRY, record_alert_fired

log = get_logger("vouch.alerts")
UTC = dt.timezone.utc


def _counter_totals() -> dict[str, float]:
    """Sum counter samples by metric name across all label sets.

    Selected label subsets are also rolled up under stable pseudo-names so
    alert rules can compare deltas between evaluation intervals.
    """
    totals: dict[str, float] = {}
    try:
        for family in REGISTRY.collect():
            for sample in family.samples:
                if not sample.name.endswith("_total"):
                    continue
                value = float(sample.value)
                totals[sample.name] = totals.get(sample.name, 0.0) + value
                if sample.name == "vouch_http_errors_total" and sample.labels.get("status_class") == "5xx":
                    key = "vouch_http_errors_5xx_total"
                    totals[key] = totals.get(key, 0.0) + value
                elif sample.name == "vouch_provider_requests_total" and sample.labels.get("outcome") in (
                    "failed",
                    "timeout",
                ):
                    key = "vouch_provider_failures_total"
                    totals[key] = totals.get(key, 0.0) + value
    except Exception:
        pass
    return totals


@dataclass
class AlertRule:
    kind: str
    severity: str
    summary_template: str
    threshold: float
    duration_seconds: float
    cooldown_seconds: float


@dataclass
class AlertState:
    first_breach_at: float | None = None
    last_fired_at: float | None = None
    active: bool = False
    last_value: float = 0.0


@dataclass
class Incident:
    kind: str
    severity: str
    summary: str
    value: float
    created_at: dt.datetime = field(default_factory=lambda: dt.datetime.now(UTC))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "summary": self.summary,
            "value": round(self.value, 4),
            "created_at": self.created_at,
        }


class AlertManager:
    """Evaluates operational alert rules and records incidents."""

    def __init__(
        self,
        settings: Any,
        repo: Any | None = None,
        *,
        webhook_sender: Callable[[str, str, str], Any] | None = None,
        clock: Callable[[], float] | None = None,
        baseline_counters: bool = True,
    ) -> None:
        self.settings = settings
        self.repo = repo
        self._webhook_sender = webhook_sender
        self._clock = clock or time.monotonic
        self._states: dict[str, AlertState] = {}
        self._incidents: list[Incident] = []
        # Baseline existing counter totals so the first evaluation only
        # measures events observed after this manager started.
        self._previous: dict[str, float] = _counter_totals() if baseline_counters else {}
        self._previous_at: float | None = None
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------ thresholds
    def _f(self, name: str, default: float) -> float:
        try:
            return float(getattr(self.settings, name, default))
        except (TypeError, ValueError):
            return default

    @property
    def webhook_url(self) -> str:
        return str(getattr(self.settings, "alert_webhook_url", "") or "").strip()

    def rules(self) -> list[AlertRule]:
        cooldown = self._f("alert_cooldown_seconds", 300.0)
        duration = self._f("alert_duration_seconds", 30.0)
        return [
            AlertRule(
                "http_error_rate",
                "critical",
                "Elevated HTTP 5xx rate",
                self._f("alert_error_rate_threshold", 0.05),
                duration,
                cooldown,
            ),
            AlertRule(
                "abnormal_latency",
                "warning",
                "Abnormal request latency",
                self._f("alert_latency_p95_seconds", 2.0),
                duration,
                cooldown,
            ),
            AlertRule(
                "verification_failures",
                "warning",
                "Elevated verification failures",
                self._f("alert_verification_failure_threshold", 10),
                self._f("alert_verification_window_seconds", 60.0),
                cooldown,
            ),
            AlertRule(
                "anti_alt_retrieval_failures",
                "warning",
                "Anti-alt evidence retrieval failures",
                self._f("alert_retrieval_failure_threshold", 5),
                self._f("alert_retrieval_window_seconds", 60.0),
                cooldown,
            ),
            AlertRule(
                "provider_outage",
                "warning",
                "Intelligence provider outage",
                self._f("alert_provider_failure_threshold", 5),
                self._f("alert_provider_window_seconds", 60.0),
                cooldown,
            ),
            AlertRule(
                "circuit_breaker",
                "warning",
                "Repeated provider circuit-breaker activation",
                self._f("alert_circuit_breaker_threshold", 3),
                self._f("alert_retrieval_window_seconds", 60.0),
                cooldown,
            ),
            AlertRule(
                "high_memory",
                "warning",
                "High memory usage",
                self._f("alert_memory_bytes", 1024 * 1024 * 1024),
                duration,
                cooldown,
            ),
            AlertRule(
                "background_worker_failure",
                "critical",
                "Background worker failure",
                self._f("alert_worker_failure_threshold", 1),
                duration,
                cooldown,
            ),
            AlertRule("database_down", "critical", "Database connectivity lost", 0.5, 0.0, cooldown),
        ]

    # -------------------------------------------------------------- incidents
    async def record_incident(self, kind: str, severity: str, summary: str, value: float = 0.0) -> Incident:
        incident = Incident(kind=kind, severity=severity, summary=summary[:200], value=float(value))
        self._incidents.insert(0, incident)
        del self._incidents[100:]
        record_alert_fired(kind)
        log.warning(
            "operational_alert",
            kind=kind,
            severity=severity,
            summary=incident.summary,
            value=round(float(value), 4),
        )
        repo = self.repo
        adder = getattr(repo, "add_monitoring_incident", None) if repo is not None else None
        if callable(adder):
            try:
                await adder(kind, severity, incident.summary, round(float(value), 4))
            except Exception:
                log.exception("incident_persist_failed", kind=kind)
        await self._notify(incident)
        return incident

    async def _notify(self, incident: Incident) -> None:
        if self._webhook_sender is not None:
            try:
                result = self._webhook_sender(incident.kind, incident.severity, incident.summary)
                if asyncio.iscoroutine(result):
                    await result
            except Exception as exc:
                log.warning("alert_webhook_failed", error_type=type(exc).__name__)
            return
        url = self.webhook_url
        if not url:
            return
        try:
            import httpx

            payload: dict[str, Any] = {
                "content": None,
                "embeds": [
                    {
                        "title": f"Vouch alert: {incident.kind}",
                        "description": f"{incident.severity.upper()}: {incident.summary}",
                        "color": 0xB42318 if incident.severity == "critical" else 0x9A6700,
                    }
                ],
                "allowed_mentions": {"parse": []},
            }
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                response = await client.post(url, json=payload)
                if response.status_code >= 400:
                    log.warning("alert_webhook_rejected", status=response.status_code)
        except Exception as exc:
            log.warning("alert_webhook_failed", error_type=type(exc).__name__)

    def recent_incidents(self, limit: int = 20) -> list[dict[str, Any]]:
        return [item.to_dict() for item in self._incidents[: max(1, limit)]]

    # --------------------------------------------------------------- evaluate
    def _breach(self, state: AlertState, rule: AlertRule, breached: bool, value: float, now: float) -> bool:
        """Return True when a new alert should fire."""
        state.last_value = value
        if not breached:
            state.first_breach_at = None
            state.active = False
            return False
        if state.first_breach_at is None:
            state.first_breach_at = now
        if state.active:
            return False
        if now - state.first_breach_at < rule.duration_seconds:
            return False
        if state.last_fired_at is not None and now - state.last_fired_at < rule.cooldown_seconds:
            return False
        state.active = True
        state.last_fired_at = now
        return True

    async def evaluate(self, snapshot: dict[str, Any] | None = None) -> list[Incident]:
        """Evaluate alert conditions from a fresh monitoring snapshot."""
        async with self._lock:
            snapshot = snapshot or {}
            now = self._clock()
            fired: list[Incident] = []
            rules = {rule.kind: rule for rule in self.rules()}
            for rule in rules.values():
                self._states.setdefault(rule.kind, AlertState())
            previous = self._previous
            current = _counter_totals()
            self._previous = current
            self._previous_at = now

            def delta(name: str) -> float:
                return max(0.0, current.get(name, 0.0) - previous.get(name, 0.0))

            checks: dict[str, tuple[bool, float, str]] = {}

            # HTTP 5xx rate: use the snapshot ratio when supplied, otherwise
            # the 5xx request delta divided by the request delta for this interval.
            total_requests = delta("vouch_http_requests_total")
            if "error_rate_5xx" in snapshot:
                error_ratio = float(snapshot.get("error_rate_5xx") or 0.0)
            elif total_requests > 0:
                error_ratio = max(0.0, delta("vouch_http_errors_5xx_total") / total_requests)
            else:
                error_ratio = 0.0
            checks["http_error_rate"] = (
                error_ratio >= rules["http_error_rate"].threshold,
                error_ratio,
                f"5xx rate {error_ratio:.1%}",
            )

            latency = float(snapshot.get("latency_p95_seconds", 0.0))
            checks["abnormal_latency"] = (
                latency >= rules["abnormal_latency"].threshold,
                latency,
                f"p95 latency {latency:.2f}s",
            )

            verification_failures = delta("vouch_verification_failures_total")
            checks["verification_failures"] = (
                verification_failures >= rules["verification_failures"].threshold,
                verification_failures,
                f"{int(verification_failures)} verification failure events",
            )

            retrieval_failures = delta("vouch_anti_alt_retrieval_failures_total")
            checks["anti_alt_retrieval_failures"] = (
                retrieval_failures >= rules["anti_alt_retrieval_failures"].threshold,
                retrieval_failures,
                f"{int(retrieval_failures)} anti-alt retrieval failures",
            )

            provider_delta = delta("vouch_provider_failures_total")
            checks["provider_outage"] = (
                provider_delta >= rules["provider_outage"].threshold,
                provider_delta,
                f"{int(provider_delta)} provider failure events",
            )

            circuit_events = delta("vouch_provider_circuit_openings_total")
            checks["circuit_breaker"] = (
                circuit_events >= rules["circuit_breaker"].threshold,
                circuit_events,
                f"{int(circuit_events)} circuit-breaker activations",
            )

            memory = float(snapshot.get("memory_bytes", 0.0))
            checks["high_memory"] = (
                memory >= rules["high_memory"].threshold,
                memory,
                f"memory {memory / (1024 * 1024):.0f} MB",
            )

            worker_failures = delta("vouch_background_task_failures_total")
            checks["background_worker_failure"] = (
                worker_failures >= rules["background_worker_failure"].threshold,
                worker_failures,
                f"{int(worker_failures)} background worker failures",
            )

            db_ok = bool(snapshot.get("database_ok", True))
            database_latency = float(snapshot.get("database_latency_seconds", 0.0))
            checks["database_down"] = (
                (not db_ok),
                database_latency if db_ok else 1.0,
                "database connectivity check failed",
            )

            for kind, (breached, value, summary) in checks.items():
                rule = rules[kind]
                state = self._states[kind]
                if self._breach(state, rule, breached, value, now):
                    incident = await self.record_incident(kind, rule.severity, summary, value)
                    fired.append(incident)
            return fired

    def snapshot(self) -> dict[str, Any]:
        return {
            kind: {
                "active": state.active,
                "last_value": state.last_value,
                "last_fired_at": state.last_fired_at,
            }
            for kind, state in self._states.items()
        }


async def collect_snapshot(app: Any) -> dict[str, Any]:
    """Collect live values for alert evaluation."""
    from .health import check_database, provider_health
    from .metrics import _read_memory_bytes

    database = await check_database(app)
    providers = provider_health(app)
    latency_p95 = _histogram_quantile("vouch_http_request_duration_seconds", 0.95)
    return {
        "memory_bytes": _read_memory_bytes(),
        "database_ok": database["status"] == "ok",
        "database_latency_seconds": (database.get("latency_ms") or 0.0) / 1000.0,
        "providers_status": providers["status"],
        "latency_p95_seconds": latency_p95,
    }


def _histogram_quantile(metric_name: str, quantile: float) -> float:
    """Approximate the quantile across matching histogram buckets."""
    buckets: dict[float, float] = {}
    totals: dict[float, float] = {}
    for family in REGISTRY.collect():
        if family.name != metric_name:
            continue
        for sample in family.samples:
            if sample.name.endswith("_bucket"):
                le = sample.labels.get("le")
                if le is None or le == "+Inf":
                    continue
                try:
                    bound = float(le)
                except ValueError:
                    continue
                buckets[bound] = buckets.get(bound, 0.0) + float(sample.value)
            elif sample.name.endswith("_count"):
                totals[0.0] = totals.get(0.0, 0.0) + float(sample.value)
    total = totals.get(0.0, 0.0)
    if not buckets or total <= 0:
        return 0.0
    target = quantile * total
    cumulative = 0.0
    for bound in sorted(buckets):
        cumulative = buckets[bound]
        if cumulative >= target:
            return bound
    return max(buckets) if buckets else 0.0
