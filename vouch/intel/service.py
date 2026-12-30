"""Provider chain and normalized intelligence service."""

from __future__ import annotations

import asyncio
import time
from typing import Any

from ..monitoring.metrics import record_provider_result

from .base import (
    Assessment,
    IPInfo,
    IPProvider,
    ProviderResult,
    STATE_INVALID_INPUT,
    STATE_UNAVAILABLE,
    STATE_UNKNOWN,
    STATUS_DISABLED,
    STATUS_UNAVAILABLE,
    STATUS_UNSUPPORTED,
)
from .classify import assessment_summary, classify_results
from .ip2proxy import IP2ProxyProvider
from .ipinfo import IPinfoProvider
from .ipqs import DEFAULT_ALLOW_PUBLIC_ACCESS_POINTS, DEFAULT_STRICTNESS, IPQSProvider
from .iputil import is_public_ip, normalize_ip
from .local import LocalProvider
from .maxmind import MaxMindProvider
from .resilience import RetrySettings


class IntelService:
    """Runs all configured providers and returns one normalized assessment."""

    def __init__(
        self,
        providers: list[IPProvider] | None = None,
        *,
        confirmed_min_confidence: float = 0.7,
        probable_min_confidence: float = 0.45,
    ) -> None:
        self.providers: list[IPProvider] = providers or []
        self.confirmed_min_confidence = max(0.0, min(1.0, float(confirmed_min_confidence)))
        self.probable_min_confidence = max(0.0, min(1.0, float(probable_min_confidence)))
        self.local_provider: LocalProvider | None = next(
            (p for p in self.providers if isinstance(p, LocalProvider)), None
        )

    @classmethod
    def build(
        cls,
        ipqs_api_key: str = "",
        enable_free_geo: bool = True,
        *,
        ipqs_strictness: int = DEFAULT_STRICTNESS,
        ipqs_allow_public_access_points: bool = DEFAULT_ALLOW_PUBLIC_ACCESS_POINTS,
        ipinfo_token: str = "",
        maxmind_account_id: str = "",
        maxmind_license_key: str = "",
        ip2proxy_api_key: str = "",
        ip2proxy_package: str = "PX11",
        provider_timeout: float = 4.0,
        provider_retries: int = 2,
        provider_cache_ttl: float = 300.0,
        provider_concurrency: int = 8,
        circuit_failure_threshold: int = 5,
        circuit_reset_seconds: float = 60.0,
        intel_cache_dir: str = "",
        confirmed_min_confidence: float = 0.7,
        probable_min_confidence: float = 0.45,
    ) -> "IntelService":
        retry = RetrySettings(
            timeout=provider_timeout,
            retries=provider_retries,
            cache_ttl=provider_cache_ttl,
            concurrency=provider_concurrency,
            circuit_failure_threshold=circuit_failure_threshold,
            circuit_reset_seconds=circuit_reset_seconds,
        )
        providers: list[IPProvider] = [
            LocalProvider(
                enable_free_geo=enable_free_geo, timeout=min(3.0, provider_timeout), cache_dir=intel_cache_dir or None
            )
        ]
        if ipqs_api_key:
            providers.append(
                IPQSProvider(
                    ipqs_api_key,
                    strictness=ipqs_strictness,
                    allow_public_access_points=ipqs_allow_public_access_points,
                    retry=retry,
                )
            )
        if ipinfo_token:
            providers.append(IPinfoProvider(ipinfo_token, retry=retry))
        if maxmind_account_id and maxmind_license_key:
            providers.append(MaxMindProvider(maxmind_account_id, maxmind_license_key, retry=retry))
        if ip2proxy_api_key:
            providers.append(IP2ProxyProvider(ip2proxy_api_key, ip2proxy_package, retry=retry))
        return cls(
            providers,
            confirmed_min_confidence=confirmed_min_confidence,
            probable_min_confidence=probable_min_confidence,
        )

    async def _provider_result(self, provider: IPProvider, ip: str, context: dict[str, Any]) -> ProviderResult:
        provider_name = str(getattr(provider, "name", "provider") or "provider")
        started = time.perf_counter()
        result: ProviderResult | None = None
        try:
            lookup_result = getattr(provider, "lookup_result", None)
            if lookup_result is not None:
                result = lookup_result(ip, context)
                if asyncio.iscoroutine(result) or hasattr(result, "__await__"):
                    result = await result
            else:
                result = await provider.lookup(ip)
            if not isinstance(result, ProviderResult):
                nxt = getattr(result, "__await__", None)
                if nxt is not None:
                    result = await result
            if isinstance(result, ProviderResult):
                if not result.dataset_family:
                    result.dataset_family = getattr(provider, "dataset_family", "") or result.provider
                record_provider_result(
                    result.provider or provider_name,
                    status=result.status,
                    duration=time.perf_counter() - started,
                )
                return result
            record_provider_result(provider_name, status=STATUS_UNAVAILABLE, duration=time.perf_counter() - started)
            return ProviderResult(
                provider=provider_name,
                dataset_family=getattr(provider, "dataset_family", "") or provider_name,
                status=STATUS_UNAVAILABLE,
                error="provider returned no normalized result",
            )
        except Exception as exc:
            record_provider_result(provider_name, status=STATUS_UNAVAILABLE, duration=time.perf_counter() - started)
            return ProviderResult(
                provider=provider_name,
                dataset_family=getattr(provider, "dataset_family", "") or provider_name,
                status=STATUS_UNAVAILABLE,
                error=type(exc).__name__,
            )

    async def assess(self, raw_ip: str, *, context: dict[str, Any] | None = None) -> Assessment:
        try:
            canonical = normalize_ip(raw_ip)
        except ValueError:
            return Assessment(
                state=STATE_INVALID_INPUT,
                classifications=["unknown"],
                notes=["invalid input address"],
            )
        providers = self.providers
        if not is_public_ip(canonical):
            # Non-public addresses never go to external providers. Only local
            # datasets may inspect them; without local datasets reject safely.
            providers = [p for p in self.providers if isinstance(p, LocalProvider)]
            if not providers:
                return Assessment(
                    state=STATE_INVALID_INPUT,
                    classifications=["unknown"],
                    notes=["non-public address"],
                )
        ctx = dict(context or {})
        results = await asyncio.gather(*(self._provider_result(provider, canonical, ctx) for provider in providers))
        assessment = classify_results(
            list(results),
            confirmed_min_confidence=self.confirmed_min_confidence,
            probable_min_confidence=self.probable_min_confidence,
        )
        # Only local datasets were used (no privacy-capable provider is
        # configured, or every configured privacy provider reports a plan
        # without privacy fields). This is a configuration state, not an
        # outage: continue the check with local flags instead of retrying
        # forever. A configured provider that fails transiently still follows
        # the outage policy.
        if assessment.state in (STATE_UNKNOWN, STATE_UNAVAILABLE):
            privacy_results = [
                result
                for provider, result in zip(providers, results)
                if not isinstance(provider, LocalProvider) and bool(getattr(provider, "supports_privacy", True))
            ]
            if not privacy_results:
                assessment.local_only = True
                assessment.notes.append("no privacy-capable provider configured; local datasets only")
            elif all(result.status in (STATUS_UNSUPPORTED, STATUS_DISABLED) for result in privacy_results):
                assessment.local_only = True
                assessment.notes.append("configured privacy provider plan has no privacy fields; local datasets only")
        return assessment

    async def lookup(self, ip: str, *, context: dict[str, Any] | None = None) -> IPInfo:
        """Backward-compatible coarse lookup. Used by older callers.

        New verification code uses ``assess`` so failures remain explicit.
        """
        assessment = await self.assess(ip, context=context)
        return assessment.info

    async def lookup_assessment(self, ip: str, *, context: dict[str, Any] | None = None) -> Assessment:
        return await self.assess(ip, context=context)

    def health(self) -> dict[str, Any]:
        data: dict[str, Any] = {"providers": []}
        for provider in self.providers:
            try:
                data["providers"].append(provider.health())
            except Exception:
                data["providers"].append({"provider": getattr(provider, "name", "?"), "status": "unknown"})
        return data

    async def refresh_datasets(self, *, timeout: float = 20.0) -> dict[str, bool]:
        if self.local_provider is None:
            return {}
        return await self.local_provider.refresh(timeout=timeout)

    async def start_background_refresh(self, interval_seconds: float, *, timeout: float = 20.0) -> None:
        if self.local_provider is not None:
            await self.local_provider.manager.start_background_refresh(interval_seconds, timeout=timeout)

    async def close(self) -> None:
        for provider in self.providers:
            try:
                await provider.close()
            except Exception:
                pass
        if self.local_provider is not None:
            await self.local_provider.manager.stop_background_refresh()


__all__ = [
    "Assessment",
    "IPInfo",
    "IntelService",
    "assessment_summary",
    "classify_results",
]
