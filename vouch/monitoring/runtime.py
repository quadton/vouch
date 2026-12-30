"""Background monitoring helpers: event-loop lag and task supervision."""

from __future__ import annotations

import asyncio
import contextlib
import functools
import time
from typing import Any, Awaitable, Callable, TypeVar

from .logging_setup import get_logger
from .metrics import record_background_task_failure, set_event_loop_lag

log = get_logger("vouch.workers")
T = TypeVar("T")


async def measure_loop_lag(interval: float = 0.5) -> None:
    """Continuously measure event-loop lag until cancelled."""
    while True:
        started = time.perf_counter()
        await asyncio.sleep(interval)
        lag = max(0.0, (time.perf_counter() - started) - interval)
        set_event_loop_lag(lag)


def start_loop_lag_monitor(interval: float = 0.5) -> asyncio.Task:
    return asyncio.create_task(measure_loop_lag(interval), name="loop-lag-monitor")


async def run_monitored(
    task_name: str,
    coro: Awaitable[T],
    *,
    on_failure: Callable[[BaseException], Any] | None = None,
) -> T | None:
    """Run one background task and record a failure without swallowing it silently."""
    try:
        return await coro
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        record_background_task_failure(task_name)
        log.exception("background_task_failed", task=task_name, error_type=type(exc).__name__)
        if on_failure is not None:
            try:
                result = on_failure(exc)
                if asyncio.iscoroutine(result):
                    await result
            except Exception:
                log.exception("background_task_failure_handler_failed", task=task_name)
        return None


def monitored_loop(
    task_name: str, interval: float, func: Callable[[], Awaitable[Any]]
) -> Callable[[], Awaitable[None]]:
    """Wrap a periodic worker so each iteration is monitored and never dies silently."""

    @functools.wraps(func)
    async def runner() -> None:
        while True:
            started = time.perf_counter()
            await run_monitored(task_name, func())
            elapsed = time.perf_counter() - started
            with contextlib.suppress(Exception):
                await asyncio.sleep(max(0.0, interval - elapsed))

    return runner
