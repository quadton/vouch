"""Optional IP2Proxy Web API adapter.

IP2Proxy publishes proxy/VPN/Tor/datacenter classifications. The official web
API endpoint is fixed at ``https://api.ip2proxy.com/`` and requires an API key
and package (for example PX11). This adapter is optional and disabled unless
both values are configured. It is a separate provider family and never counted
as independent corroboration for IPQS/IPinfo/MaxMind signals.

Response fields used: proxy_type, country_code, region_name, city_name, isp,
asn, as_name. A proxy_type of VPN, TOR, PUB, WEB or DCH is interpreted
explicitly; DCH alone is a hosting classification and never a VPN confirmation.
"""

from __future__ import annotations

from typing import Any

from .base import (
    CLASS_CONFIRMED_PROXY,
    CLASS_CONFIRMED_TOR,
    CLASS_CONFIRMED_VPN,
    CLASS_HOSTING,
    CLASS_RESIDENTIAL_PROXY_SUSPICION,
    EVIDENCE_DIRECT_PROVIDER,
    Evidence,
    ProviderResult,
    STATUS_ERROR,
    STATUS_OK,
    STATUS_UNAVAILABLE,
    utc_now,
)
from .resilience import ResilientProvider, RetrySettings

IP2PROXY_BASE_URL = "https://api.ip2proxy.com/"


def parse_ip2proxy_response(data: Any, *, observed_at: Any = None) -> ProviderResult:
    if not isinstance(data, dict):
        raise ValueError("response is not an object")
    now = observed_at or utc_now()
    status = str(data.get("response") or data.get("status") or "").lower()
    if status in {"invalid", "denied", "error"} or data.get("error"):
        message = str(data.get("error") or data.get("response") or "provider error")[:160]
        return ProviderResult(
            provider="ip2proxy",
            dataset_family="ip2proxy",
            status=STATUS_UNAVAILABLE,
            queried_at=now,
            error=message,
            privacy_available=False,
        )
    has_type = "proxy_type" in data or "proxyType" in data
    raw_type = data.get("proxy_type") if "proxy_type" in data else data.get("proxyType")
    proxy_type = str(raw_type or "").strip().upper()
    explicit_none = has_type and proxy_type in ("", "NO", "NONE", "NOT DETECTED")
    if not has_type:
        # The field is missing: do not read absence as a clean result.
        return ProviderResult(
            provider="ip2proxy",
            dataset_family="ip2proxy",
            status=STATUS_OK,
            queried_at=now,
            privacy_available=False,
            error="proxy_type missing from response",
            asn=str(data.get("asn") or "")[:32],
            asn_org=str(data.get("as_name") or data.get("asName") or "")[:120],
            country=str(data.get("country_code") or data.get("countryCode") or "").upper()[:2],
        )
    vpn = False if explicit_none else proxy_type == "VPN"
    tor = False if explicit_none else proxy_type == "TOR"
    proxy = False if explicit_none else proxy_type in {"PUB", "WEB", "RES", "RESIDENTIAL"}
    residential = False if explicit_none else proxy_type in {"RES", "RESIDENTIAL"}
    hosting = False if explicit_none else proxy_type == "DCH"
    evidence: list[Evidence] = []
    if vpn:
        evidence.append(
            Evidence(
                CLASS_CONFIRMED_VPN,
                "ip2proxy",
                "ip2proxy",
                0.88,
                0.85,
                "fresh",
                EVIDENCE_DIRECT_PROVIDER,
                detail="proxy_type VPN",
                observed_at=now,
            )
        )
    if tor:
        evidence.append(
            Evidence(
                CLASS_CONFIRMED_TOR,
                "ip2proxy",
                "ip2proxy",
                0.92,
                0.9,
                "fresh",
                EVIDENCE_DIRECT_PROVIDER,
                detail="proxy_type TOR",
                observed_at=now,
            )
        )
    if proxy:
        evidence.append(
            Evidence(
                CLASS_CONFIRMED_PROXY,
                "ip2proxy",
                "ip2proxy",
                0.85,
                0.82,
                "fresh",
                EVIDENCE_DIRECT_PROVIDER,
                detail=f"proxy_type {proxy_type}",
                observed_at=now,
            )
        )
    if residential:
        evidence.append(
            Evidence(
                CLASS_RESIDENTIAL_PROXY_SUSPICION,
                "ip2proxy",
                "ip2proxy",
                0.78,
                0.78,
                "fresh",
                EVIDENCE_DIRECT_PROVIDER,
                detail="residential proxy classification",
                observed_at=now,
            )
        )
    if hosting:
        evidence.append(
            Evidence(
                CLASS_HOSTING,
                "ip2proxy",
                "ip2proxy",
                0.72,
                0.7,
                "fresh",
                EVIDENCE_DIRECT_PROVIDER,
                detail="proxy_type DCH",
                observed_at=now,
            )
        )

    asn_raw = str(data.get("asn") or "").strip()
    asn = asn_raw if asn_raw.upper().startswith("AS") else (f"AS{asn_raw}" if asn_raw.isdigit() else asn_raw)
    asn_org = str(data.get("as_name") or data.get("asName") or data.get("isp") or "")[:120]
    privacy_available = True
    return ProviderResult(
        provider="ip2proxy",
        dataset_family="ip2proxy",
        status=STATUS_OK,
        queried_at=now,
        vpn=vpn if privacy_available else None,
        proxy=proxy if privacy_available else None,
        tor=tor if privacy_available else None,
        hosting=hosting if privacy_available else None,
        residential_proxy=residential if privacy_available else None,
        asn=asn[:32],
        asn_org=asn_org,
        isp=str(data.get("isp") or asn_org)[:120],
        country=str(data.get("country_code") or data.get("countryCode") or "").upper()[:2],
        region=str(data.get("region_name") or data.get("regionName") or "")[:80],
        city=str(data.get("city_name") or data.get("cityName") or "")[:80],
        confidence=0.8 if privacy_available else None,
        privacy_available=privacy_available,
        evidence=evidence,
        extra={"proxy_type": proxy_type, "last_seen": str(data.get("last_seen") or "")[:40]},
    )


class IP2ProxyProvider(ResilientProvider):
    name = "ip2proxy"
    dataset_family = "ip2proxy"
    supports_privacy = True

    def __init__(
        self,
        api_key: str = "",
        package: str = "PX11",
        *,
        timeout: float = 4.0,
        retry: RetrySettings | None = None,
        base_url: str = IP2PROXY_BASE_URL,
    ) -> None:
        settings = retry or RetrySettings(timeout=timeout)
        super().__init__(retry=settings)
        self._api_key = api_key
        self.package = package or "PX11"
        self.base_url = base_url

    async def fetch(self, ip: str, context: dict[str, Any]) -> ProviderResult:
        if not self._api_key:
            return ProviderResult(
                provider=self.name,
                dataset_family=self.dataset_family,
                status=STATUS_UNAVAILABLE,
                error="provider not configured",
                privacy_available=True,
            )
        params = {"ip": ip, "key": self._api_key, "package": self.package, "format": "json"}
        status_code, data = await self._get_json(self.base_url, params=params)
        if status_code in (401, 403):
            return ProviderResult(
                provider=self.name,
                dataset_family=self.dataset_family,
                status=STATUS_UNAVAILABLE,
                error="provider rejected credentials or package",
                privacy_available=True,
            )
        if status_code == 429:
            return ProviderResult(
                provider=self.name,
                dataset_family=self.dataset_family,
                status=STATUS_UNAVAILABLE,
                error="provider rate limited",
                privacy_available=True,
            )
        if status_code != 200:
            return ProviderResult(
                provider=self.name,
                dataset_family=self.dataset_family,
                status=STATUS_ERROR,
                error=f"provider returned HTTP {status_code}",
                privacy_available=True,
            )
        if data is None:
            return ProviderResult(
                provider=self.name,
                dataset_family=self.dataset_family,
                status=STATUS_ERROR,
                error="invalid JSON response",
                privacy_available=True,
            )
        return parse_ip2proxy_response(data)
