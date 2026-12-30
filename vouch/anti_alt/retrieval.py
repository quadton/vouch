"""Typed evidence retrieval outcomes for the anti-alt engine.

A database failure must never look like "no matching account". Every retrieval
returns an explicit outcome:
  * ok_matches       - retrieval succeeded and returned records
  * ok_no_matches    - retrieval succeeded and returned no records
  * partial_failure  - some sub-queries failed, available evidence is kept
  * complete_failure - retrieval failed, evidence is missing
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable

from ..monitoring.logging_setup import get_logger
from ..monitoring.metrics import ANTI_ALT_RETRIEVAL_FAILURES

log = get_logger("vouch.anti_alt.retrieval")

OUTCOME_OK_MATCHES = "ok_matches"
OUTCOME_OK_NO_MATCHES = "ok_no_matches"
OUTCOME_PARTIAL_FAILURE = "partial_failure"
OUTCOME_COMPLETE_FAILURE = "complete_failure"

FAILED_OUTCOMES = frozenset({OUTCOME_PARTIAL_FAILURE, OUTCOME_COMPLETE_FAILURE})


@dataclass
class RetrievalOutcome:
    source: str
    status: str = OUTCOME_OK_NO_MATCHES
    count: int = 0
    error_type: str = ""
    duration: float = 0.0
    critical: bool = True

    @property
    def failed(self) -> bool:
        return self.status in FAILED_OUTCOMES

    @property
    def degraded(self) -> bool:
        return self.critical and self.failed

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "status": self.status,
            "count": self.count,
            "error_type": self.error_type,
            "duration_ms": round(self.duration * 1000, 2),
            "critical": self.critical,
        }


async def retrieve(
    source: str,
    func: Callable[..., Any],
    *args: Any,
    timeout: float = 5.0,
    critical: bool = True,
    **kwargs: Any,
) -> tuple[RetrievalOutcome, Any]:
    """Run one repository retrieval with a timeout and explicit outcome."""
    started = time.perf_counter()
    try:
        result = func(*args, **kwargs)
        if asyncio.iscoroutine(result) or hasattr(result, "__await__"):
            result = await asyncio.wait_for(result, timeout=max(0.05, float(timeout)))
        elapsed = time.perf_counter() - started
        if result is None:
            count = 0
        elif isinstance(result, (list, tuple, set, dict)):
            count = len(result)
        else:
            count = 1
        outcome = RetrievalOutcome(
            source=source,
            status=OUTCOME_OK_MATCHES if count else OUTCOME_OK_NO_MATCHES,
            count=count,
            duration=elapsed,
            critical=critical,
        )
        return outcome, result
    except Exception as exc:
        elapsed = time.perf_counter() - started
        error_type = "timeout" if isinstance(exc, asyncio.TimeoutError) else type(exc).__name__
        outcome = RetrievalOutcome(
            source=source,
            status=OUTCOME_COMPLETE_FAILURE,
            count=0,
            error_type=error_type,
            duration=elapsed,
            critical=critical,
        )
        ANTI_ALT_RETRIEVAL_FAILURES.labels(source=source[:48]).inc()
        log.error(
            "anti_alt_retrieval_failed",
            source=source,
            outcome=OUTCOME_COMPLETE_FAILURE,
            error_type=error_type,
            critical=critical,
        )
        return outcome, None


def combine(source: str, outcomes: Iterable[RetrievalOutcome], *, critical: bool = True) -> RetrievalOutcome:
    """Combine sub-query outcomes into one outcome for a source."""
    items = list(outcomes)
    if not items:
        return RetrievalOutcome(source=source, status=OUTCOME_OK_NO_MATCHES, critical=critical)
    failures = [o for o in items if o.failed]
    count = sum(o.count for o in items)
    if failures:
        status = OUTCOME_PARTIAL_FAILURE if len(failures) < len(items) else OUTCOME_COMPLETE_FAILURE
        return RetrievalOutcome(
            source=source,
            status=status,
            count=count,
            error_type=",".join(sorted({o.error_type for o in failures if o.error_type}))[:80],
            duration=sum(o.duration for o in items),
            critical=critical,
        )
    return RetrievalOutcome(
        source=source,
        status=OUTCOME_OK_MATCHES if count else OUTCOME_OK_NO_MATCHES,
        count=count,
        duration=sum(o.duration for o in items),
        critical=critical,
    )


def degraded_sources(outcomes: Iterable[RetrievalOutcome]) -> list[str]:
    return sorted({o.source for o in outcomes if o.degraded})
