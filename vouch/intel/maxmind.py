"""Optional MaxMind GeoIP2 Insights / Anonymous Plus provider.

Uses the GeoIP2 web service with Basic Auth (MaxMind account ID + license key):
``https://geoip.maxmind.com/geoip/v2.1/insights/{ip}``

The Insights and Anonymous Plus products include anonymizer traits:
``traits.is_anonymous_vpn``, ``traits.is_hosting_provider``,
``traits.is_public_proxy``, ``traits.is_residential_proxy``,
``traits.is_tor_exit_node`` and ``traits.anonymizer_confidence``.

minFraud Insights was evaluated. It is a transaction-fraud scoring service and
uses a different endpoint and billing model; it is not required for network
classification and is not used here. A hosting flag is never treated as proof
of VPN usage.

Reference: https://www.maxmind.com/en/solutions/proxy-vpn-fraud-detection
"""

from __future__ import annotations

from typing import Any

from .base import (
    CLASS_CONFIRMED_PROXY,
    CLASS_CONFIRMED_TOR,
    CLASS_CONFIRMED_VPN,
    CLASS_HOSTING,
    CLASS_MOBILE,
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

MAXMIND_GEOIP2_BASE = "https://geoip.maxmind.com/geoip/v2.1/insights"


def _bool_or_none(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def parse_maxmind_insights(data: Any, *, observed_at: Any = None) -> ProviderResult:
    if not isinstance(data, dict):
        raise ValueError("response is not an object")
    now = observed_at or utc_now()
    if data.get("error"):
        error = data.get("error")
        message = str((error or {}).get("error") if isinstance(error, dict) else error)[:160]
        return ProviderResult(
            provider="maxmind",
            dataset_family="maxmind",
            status=STATUS_UNAVAILABLE,
            queried_at=now,
            error=message or "provider error",
            privacy_available=False,
        )
    traits = data.get("traits")
    traits = traits if isinstance(traits, dict) else {}
    vpn = _bool_or_none(traits.get("is_anonymous_vpn"))
    proxy = _bool_or_none(traits.get("is_public_proxy"))
    residential = _bool_or_none(traits.get("is_residential_proxy"))
    tor = _bool_or_none(traits.get("is_tor_exit_node"))
    hosting = _bool_or_none(traits.get("is_hosting_provider"))
    anycast = _bool_or_none(traits.get("is_anycast"))
    confidence_raw = traits.get("anonymizer_confidence")
    confidence: float | None = None
    if confidence_raw is not None and not isinstance(confidence_raw, bool):
        try:
            confidence = max(
                0.0, min(1.0, float(confidence_raw) / 100.0 if float(confidence_raw) > 1 else float(confidence_raw))
            )
        except (TypeError, ValueError):
            confidence = None
    privacy_available = any(value is not None for value in (vpn, proxy, residential, tor, hosting))
    evidence: list[Evidence] = []
    if vpn is True:
        evidence.append(
            Evidence(
                CLASS_CONFIRMED_VPN,
                "maxmind",
                "maxmind",
                confidence if confidence is not None else 0.9,
                0.92,
                "fresh",
                EVIDENCE_DIRECT_PROVIDER,
                detail="traits.is_anonymous_vpn",
                observed_at=now,
            )
        )
    if proxy is True:
        evidence.append(
            Evidence(
                CLASS_CONFIRMED_PROXY,
                "maxmind",
                "maxmind",
                confidence if confidence is not None else 0.88,
                0.9,
                "fresh",
                EVIDENCE_DIRECT_PROVIDER,
                detail="traits.is_public_proxy",
                observed_at=now,
            )
        )
    if residential is True:
        evidence.append(
            Evidence(
                CLASS_CONFIRMED_PROXY,
                "maxmind",
                "maxmind",
                confidence if confidence is not None else 0.85,
                0.88,
                "fresh",
                EVIDENCE_DIRECT_PROVIDER,
                detail="traits.is_residential_proxy",
                observed_at=now,
            )
        )
        evidence.append(
            Evidence(
                CLASS_RESIDENTIAL_PROXY_SUSPICION,
                "maxmind",
                "maxmind",
                confidence if confidence is not None else 0.8,
                0.8,
                "fresh",
                EVIDENCE_DIRECT_PROVIDER,
                detail="traits.is_residential_proxy",
                observed_at=now,
            )
        )
    if tor is True:
        evidence.append(
            Evidence(
                CLASS_CONFIRMED_TOR,
                "maxmind",
                "maxmind",
                confidence if confidence is not None else 0.93,
                0.93,
                "fresh",
                EVIDENCE_DIRECT_PROVIDER,
                detail="traits.is_tor_exit_node",
                observed_at=now,
            )
        )
    if hosting is True:
        evidence.append(
            Evidence(
                CLASS_HOSTING,
                "maxmind",
                "maxmind",
                0.78,
                0.78,
                "fresh",
                EVIDENCE_DIRECT_PROVIDER,
                detail="traits.is_hosting_provider",
                observed_at=now,
            )
        )

    country_obj = data.get("country")
    country = ""
    if isinstance(country_obj, dict):
        country = str(country_obj.get("iso_code") or "").upper()[:2]
    city_obj = data.get("city")
    city = ""
    if isinstance(city_obj, dict):
        names = city_obj.get("names")
        if isinstance(names, dict):
            city = str(names.get("en") or next(iter(names.values()), ""))[:80]
    location = data.get("location")
    timezone = ""
    if isinstance(location, dict):
        timezone = str(location.get("time_zone") or "")[:80]
    connection_type = str(traits.get("connection_type") or "")[:40]
    mobile = True if connection_type == "Cellular" else None
    if mobile:
        evidence.append(
            Evidence(
                CLASS_MOBILE,
                "maxmind",
                "maxmind",
                0.6,
                0.6,
                "fresh",
                "asn_inference",
                detail="connection_type Cellular",
                observed_at=now,
            )
        )

    asn_number = traits.get("autonomous_system_number")
    asn_org = str(traits.get("autonomous_system_organization") or traits.get("organization") or "")[:120]
    isp = str(traits.get("isp") or asn_org)[:120]
    asn = ""
    if asn_number is not None:
        try:
            asn = f"AS{int(asn_number)}"
        except (TypeError, ValueError):
            asn = str(asn_number)[:32]

    return ProviderResult(
        provider="maxmind",
        dataset_family="maxmind",
        status=STATUS_OK,
        queried_at=now,
        vpn=vpn,
        proxy=proxy,
        tor=tor,
        hosting=hosting,
        residential_proxy=residential,
        mobile_carrier=mobile,
        anycast=anycast,
        asn=asn,
        asn_org=asn_org,
        isp=isp,
        connection_type=connection_type,
        country=country,
        city=city,
        timezone=timezone,
        confidence=confidence,
        privacy_available=privacy_available,
        evidence=evidence,
        extra={"anonymizer_confidence": confidence_raw},
    )


class MaxMindProvider(ResilientProvider):
    name = "maxmind"
    dataset_family = "maxmind"
    supports_privacy = True

    def __init__(
        self,
        account_id: str = "",
        license_key: str = "",
        *,
        timeout: float = 4.0,
        retry: RetrySettings | None = None,
        base_url: str = MAXMIND_GEOIP2_BASE,
    ) -> None:
        settings = retry or RetrySettings(timeout=timeout)
        super().__init__(retry=settings)
        self._account_id = account_id
        self._license_key = license_key
        self.base_url = base_url.rstrip("/")

    async def fetch(self, ip: str, context: dict[str, Any]) -> ProviderResult:
        if not self._account_id or not self._license_key:
            return ProviderResult(
                provider=self.name,
                dataset_family=self.dataset_family,
                status=STATUS_UNAVAILABLE,
                error="provider not configured",
                privacy_available=True,
            )
        url = f"{self.base_url}/{ip}"
        status_code, data = await self._get_json(url, auth=(self._account_id, self._license_key))
        if status_code in (401, 403):
            return ProviderResult(
                provider=self.name,
                dataset_family=self.dataset_family,
                status=STATUS_UNAVAILABLE,
                error="provider rejected credentials or subscription",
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
        return parse_maxmind_insights(data)
