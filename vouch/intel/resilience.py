"""Shared resilience helpers for HTTP intelligence providers.

Implements timeouts, bounded retries with exponential backoff and jitter,
circuit breakers, concurrency limits, request deduplication, short-lived
result caching and provider health tracking. Outages are never cached as clean
results.
"""

from __future__ import annotations

import asyncio
import copy
import datetime as dt
import random
import time
from dataclasses import dataclass
from typing import Any

import httpx

from ..monitoring.metrics import record_provider_cache, record_provider_circuit
from .base import (
    IPProvider,
    ProviderResult,
    STATUS_ERROR,
    STATUS_INVALID_INPUT,
    STATUS_OK,
    STATUS_TIMEOUT,
    STATUS_UNAVAILABLE,
    utc_now,
)
from .iputil import is_public_ip, normalize_ip

USER_AGENT = "CTA-Verification-Intel/1.0"


@dataclass
class CircuitState:
    failures: int = 0
    opened_until: float = 0.0
    last_error: str = ""
    successes: int = 0
    total_failures: int = 0
    last_success_at: dt.datetime | None = None
    last_failure_at: dt.datetime | None = None


@dataclass
class RetrySettings:
    timeout: float = 4.0
    retries: int = 2
    backoff_base: float = 0.25
    backoff_max: float = 2.0
    circuit_failure_threshold: int = 5
    circuit_reset_seconds: float = 60.0
    cache_ttl: float = 300.0
    cache_max_entries: int = 2048
    concurrency: int = 8
    max_connections: int = 20


def backoff_delay(attempt: int, base: float, maximum: float) -> float:
    """Exponential backoff with full jitter, bounded by ``maximum``."""
    raw = min(maximum, base * (2 ** max(0, attempt)))
    return raw * (0.5 + random.random() * 0.5)


class ResilientProvider(IPProvider):
    """Base class for asynchronous HTTP providers."""

    name = "resilient"
    dataset_family = ""
    supports_privacy = True

    def __init__(self, *, retry: RetrySettings | None = None) -> None:
        self.retry = retry or RetrySettings()
        self._client: httpx.AsyncClient | None = None
        self._semaphore: asyncio.Semaphore | None = None
        self._cache: dict[str, tuple[float, ProviderResult]] = {}
        self._inflight: dict[str, asyncio.Future[ProviderResult]] = {}
        self.circuit = CircuitState()

    def _http(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.retry.timeout, connect=min(2.0, self.retry.timeout)),
                follow_redirects=False,
                limits=httpx.Limits(
                    max_connections=self.retry.max_connections,
                    max_keepalive_connections=10,
                ),
                headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            )
        return self._client

    def _gate(self) -> asyncio.Semaphore:
        if self._semaphore is None:
            self._semaphore = asyncio.Semaphore(max(1, int(self.retry.concurrency)))
        return self._semaphore

    async def close(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
        self._client = None

    # ------------------------------------------------------------------ health
    def health(self) -> dict[str, Any]:
        now = time.monotonic()
        open_now = self.circuit.opened_until > now
        return {
            "provider": self.name,
            "dataset_family": self.dataset_family or self.name,
            "status": "open" if open_now else ("ok" if self.circuit.last_success_at else "unknown"),
            "failures": self.circuit.failures,
            "total_failures": self.circuit.total_failures,
            "successes": self.circuit.successes,
            "last_error": self.circuit.last_error,
            "last_success_at": self.circuit.last_success_at.isoformat(timespec="seconds")
            if self.circuit.last_success_at
            else None,
            "last_failure_at": self.circuit.last_failure_at.isoformat(timespec="seconds")
            if self.circuit.last_failure_at
            else None,
            "open_seconds_remaining": max(0.0, round(self.circuit.opened_until - now, 1)) if open_now else 0.0,
        }

    def _record_success(self) -> None:
        self.circuit.failures = 0
        self.circuit.opened_until = 0.0
        self.circuit.successes += 1
        self.circuit.last_success_at = utc_now()
        self.circuit.last_error = ""
        record_provider_circuit(self.name, False)

    def _record_failure(self, message: str, *, count_breaker: bool = True) -> None:
        self.circuit.last_error = message[:200]
        self.circuit.last_failure_at = utc_now()
        if not count_breaker:
            return
        self.circuit.failures += 1
        self.circuit.total_failures += 1
        if self.circuit.failures >= self.retry.circuit_failure_threshold:
            self.circuit.opened_until = time.monotonic() + self.retry.circuit_reset_seconds
            record_provider_circuit(self.name, True)

    def _cache_get(self, key: str) -> ProviderResult | None:
        entry = self._cache.get(key)
        if not entry:
            record_provider_cache(self.name, False)
            return None
        expires, result = entry
        if expires <= time.monotonic():
            self._cache.pop(key, None)
            record_provider_cache(self.name, False)
            return None
        record_provider_cache(self.name, True)
        return copy.deepcopy(result)

    def _cache_put(self, key: str, result: ProviderResult) -> None:
        # Only healthy, usable results are cached. A failure is never cached as
        # a clean answer and is re-checked after the circuit allows it again.
        if result.status != STATUS_OK or not result.privacy_available:
            # Never cache failures, unsupported plans or malformed results that
            # lack privacy fields. They must be re-checked next time.
            return
        now = time.monotonic()
        if len(self._cache) >= self.retry.cache_max_entries:
            expired = [k for k, (exp, _) in self._cache.items() if exp <= now]
            for k in expired:
                self._cache.pop(k, None)
            if len(self._cache) >= self.retry.cache_max_entries:
                self._cache.pop(next(iter(self._cache)), None)
        self._cache[key] = (now + self.retry.cache_ttl, copy.deepcopy(result))

    # ---------------------------------------------------------------- requests
    async def fetch(self, ip: str, context: dict[str, Any]) -> ProviderResult:  # pragma: no cover - interface
        raise NotImplementedError

    def _invalid_result(self, ip: str, message: str = "invalid input") -> ProviderResult:
        return ProviderResult(
            provider=self.name,
            dataset_family=self.dataset_family or self.name,
            status=STATUS_INVALID_INPUT,
            error=message,
            privacy_available=self.supports_privacy,
        )

    async def lookup_result(self, ip: str, context: dict[str, Any] | None = None) -> ProviderResult:
        context = context or {}
        try:
            canonical = normalize_ip(ip)
        except ValueError:
            return self._invalid_result(str(ip)[:64], "invalid address")
        if not is_public_ip(canonical):
            return self._invalid_result(canonical, "non-public address not sent to provider")

        cache_key = f"{canonical}|{context.get('user_agent', '')[:120]}|{context.get('accept_language', '')[:60]}"
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        # Deduplicate identical in-flight lookups (same IP and browser hints).
        pending = self._inflight.get(cache_key)
        if pending is not None:
            try:
                return copy.deepcopy(await asyncio.shield(pending))
            except Exception:
                pass

        loop = asyncio.get_running_loop()
        future: asyncio.Future[ProviderResult] = loop.create_future()
        self._inflight[cache_key] = future
        try:
            result = await self._run(canonical, context)
            if not future.done():
                future.set_result(copy.deepcopy(result))
            self._cache_put(cache_key, result)
            return result
        except BaseException as exc:
            if not future.done():
                future.set_exception(exc if isinstance(exc, Exception) else RuntimeError("cancelled"))
                future.exception() if future.done() and not future.cancelled() else None
            raise
        finally:
            self._inflight.pop(cache_key, None)

    async def _run(self, ip: str, context: dict[str, Any]) -> ProviderResult:
        now = time.monotonic()
        if self.circuit.opened_until > now:
            record_provider_circuit(self.name, True)
            return ProviderResult(
                provider=self.name,
                dataset_family=self.dataset_family or self.name,
                status=STATUS_UNAVAILABLE,
                error="provider circuit is open",
                privacy_available=self.supports_privacy,
            )

        attempts = max(0, int(self.retry.retries)) + 1
        last_result: ProviderResult | None = None
        async with self._gate():
            for attempt in range(attempts):
                try:
                    result = await self.fetch(ip, context)
                    if not isinstance(result, ProviderResult):
                        raise TypeError("provider returned an invalid result")
                    if not result.dataset_family:
                        result.dataset_family = self.dataset_family or self.name
                    if result.provider == "base":
                        result.provider = self.name
                except httpx.TimeoutException:
                    result = ProviderResult(
                        provider=self.name,
                        dataset_family=self.dataset_family or self.name,
                        status=STATUS_TIMEOUT,
                        error="provider timeout",
                        privacy_available=self.supports_privacy,
                    )
                except httpx.HTTPError as exc:
                    status_code = getattr(getattr(exc, "response", None), "status_code", None)
                    if status_code == 429:
                        result = ProviderResult(
                            provider=self.name,
                            dataset_family=self.dataset_family or self.name,
                            status=STATUS_UNAVAILABLE,
                            error="provider rate limited",
                            privacy_available=self.supports_privacy,
                        )
                    else:
                        result = ProviderResult(
                            provider=self.name,
                            dataset_family=self.dataset_family or self.name,
                            status=STATUS_ERROR,
                            error=type(exc).__name__,
                            privacy_available=self.supports_privacy,
                        )
                except Exception as exc:
                    result = ProviderResult(
                        provider=self.name,
                        dataset_family=self.dataset_family or self.name,
                        status=STATUS_ERROR,
                        error=type(exc).__name__,
                        privacy_available=self.supports_privacy,
                    )

                if result.status == STATUS_OK:
                    self._record_success()
                    return result
                last_result = result
                # Invalid input or unsupported subscription will not change on
                # a retry. Timeouts, unavailability and server errors may.
                if result.status in (STATUS_INVALID_INPUT, "unsupported"):
                    self._record_failure(result.error or result.status, count_breaker=False)
                    return result
                if attempt + 1 < attempts:
                    await asyncio.sleep(backoff_delay(attempt, self.retry.backoff_base, self.retry.backoff_max))
            self._record_failure((last_result.error if last_result else "provider failure") or "provider failure")
            if last_result is not None:
                return last_result
            return ProviderResult(
                provider=self.name,
                dataset_family=self.dataset_family or self.name,
                status=STATUS_ERROR,
                error="provider failed",
                privacy_available=self.supports_privacy,
            )

    # Helper for subclasses that need a bounded JSON GET with fixed endpoint.
    async def _get_json(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        auth: tuple[str, str] | None = None,
    ) -> tuple[int, Any]:
        client = self._http()
        response = await client.get(url, params=params, headers=headers, auth=auth)
        if response.status_code >= 500 or response.status_code == 429:
            raise httpx.HTTPStatusError(
                f"provider returned {response.status_code}",
                request=response.request,
                response=response,
            )
        try:
            data = response.json()
        except ValueError:
            return response.status_code, None
        return response.status_code, data


def extract_client_context(headers: Any) -> dict[str, str]:
    """Keep only bounded browser hints safe to pass to providers."""
    try:
        ua = str(headers.get("user-agent") or "")[:256]
        al = str(headers.get("accept-language") or "")[:128]
    except Exception:
        ua, al = "", ""
    return {"user_agent": ua, "accept_language": al}
