"""IPQualityScore Proxy Detection API provider.

API reference: https://ipqualityscore.com/documentation/proxy-detection-api/overview

Endpoint: https://ipqualityscore.com/api/json/ip/{API_KEY}/{IP}
Response fields used: vpn, active_vpn, proxy, tor, active_tor, fraud_score,
recent_abuse, bot_status, connection_type, ISP, organization, ASN,
country_code, city, timezone, mobile, residential_proxy (when present).

Every field is type-validated. A missing field stays ``None`` and is never
read as False. A high fraud score alone never becomes a VPN confirmation.
"""

from __future__ import annotations

from typing import Any

from .base import (
    CLASS_CONFIRMED_PROXY,
    CLASS_CONFIRMED_TOR,
    CLASS_CONFIRMED_VPN,
    CLASS_HOSTING,
    CLASS_PROBABLE_PROXY,
    CLASS_RESIDENTIAL_PROXY_SUSPICION,
    EVIDENCE_BEHAVIORAL,
    EVIDENCE_DIRECT_PROVIDER,
    Evidence,
    ProviderResult,
    STATUS_ERROR,
    STATUS_OK,
    STATUS_UNAVAILABLE,
    utc_now,
)
from .resilience import ResilientProvider, RetrySettings

IPQS_BASE_URL = "https://ipqualityscore.com/api/json/ip"
# Conservative strictness. 0 = least strict, 2 = most strict. The default is
# deliberately 1 so CGNAT, mobile and public networks are not over-flagged.
DEFAULT_STRICTNESS = 1
# Public access points (CGNAT, schools, libraries) are allowed by default to
# reduce false positives. Set IPQS_ALLOW_PUBLIC_ACCESS_POINTS=false to disable.
DEFAULT_ALLOW_PUBLIC_ACCESS_POINTS = True


def _as_bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes"}:
            return True
        if lowered in {"false", "0", "no"}:
            return False
    return None


def _as_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number != number:  # NaN
        return None
    return number


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _as_text(value: Any, limit: int = 120) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    return value.strip()[:limit]


def parse_ipqs_response(data: Any, *, observed_at: Any = None) -> ProviderResult:
    """Validate and normalize an IPQS JSON payload.

    Raises ValueError for a malformed payload so the base class records an
    explicit error instead of a clean result.
    """
    if not isinstance(data, dict):
        raise ValueError("response is not an object")
    now = observed_at or utc_now()
    if data.get("success") is False:
        message = _as_text(data.get("message"), 160) or "provider reported failure"
        return ProviderResult(
            provider="ipqs",
            dataset_family="ipqs",
            status=STATUS_UNAVAILABLE,
            queried_at=now,
            error=message,
            privacy_available=False,
        )

    vpn_field = _as_bool(data.get("vpn"))
    active_vpn = _as_bool(data.get("active_vpn"))
    tor_field = _as_bool(data.get("tor"))
    active_tor = _as_bool(data.get("active_tor"))
    proxy_field = _as_bool(data.get("proxy"))
    residential_field = _as_bool(data.get("residential_proxy"))
    if residential_field is None:
        residential_field = _as_bool(data.get("is_residential_proxy"))

    connection_type = _as_text(data.get("connection_type"), 40).lower()
    hosting_field = _as_bool(data.get("hosting"))
    if hosting_field is None and connection_type in {"hosting", "data center", "datacenter"}:
        hosting_field = True
    mobile_field = _as_bool(data.get("mobile"))
    if mobile_field is None and connection_type in {"mobile", "cellular"}:
        mobile_field = True

    vpn = (
        True
        if (vpn_field is True or active_vpn is True)
        else (False if vpn_field is not None or active_vpn is not None else None)
    )
    tor = (
        True
        if (tor_field is True or active_tor is True)
        else (False if tor_field is not None or active_tor is not None else None)
    )
    proxy = True if proxy_field is True else (False if proxy_field is not None else None)
    if residential_field is True:
        proxy = True

    fraud_score = _as_float(data.get("fraud_score"))
    recent_abuse = _as_bool(data.get("recent_abuse"))
    bot_status = _as_bool(data.get("bot_status"))
    asn_number = _as_int(data.get("ASN"))
    asn_text = f"AS{asn_number}" if asn_number else _as_text(data.get("asn"), 32)
    org = _as_text(data.get("organization"), 120)
    isp = _as_text(data.get("ISP") or data.get("isp"), 120)

    evidence: list[Evidence] = []
    if vpn is True:
        evidence.append(
            Evidence(
                category=CLASS_CONFIRMED_VPN,
                source="ipqs",
                provider_family="ipqs",
                confidence=0.93 if active_vpn else 0.88,
                reliability=0.9,
                freshness="fresh",
                evidence_type=EVIDENCE_DIRECT_PROVIDER,
                detail="active_vpn field" if active_vpn else "vpn field",
                observed_at=now,
            )
        )
    if tor is True:
        evidence.append(
            Evidence(
                category=CLASS_CONFIRMED_TOR,
                source="ipqs",
                provider_family="ipqs",
                confidence=0.95 if active_tor else 0.9,
                reliability=0.92,
                freshness="fresh",
                evidence_type=EVIDENCE_DIRECT_PROVIDER,
                detail="active_tor field" if active_tor else "tor field",
                observed_at=now,
            )
        )
    if proxy is True:
        evidence.append(
            Evidence(
                category=CLASS_CONFIRMED_PROXY,
                source="ipqs",
                provider_family="ipqs",
                confidence=0.88,
                reliability=0.88,
                freshness="fresh",
                evidence_type=EVIDENCE_DIRECT_PROVIDER,
                detail="residential proxy field" if residential_field else "proxy field",
                observed_at=now,
            )
        )
    if residential_field is True:
        evidence.append(
            Evidence(
                category=CLASS_RESIDENTIAL_PROXY_SUSPICION,
                source="ipqs",
                provider_family="ipqs",
                confidence=0.8,
                reliability=0.8,
                freshness="fresh",
                evidence_type=EVIDENCE_DIRECT_PROVIDER,
                detail="residential proxy classification",
                observed_at=now,
            )
        )
    if hosting_field is True:
        evidence.append(
            Evidence(
                category=CLASS_HOSTING,
                source="ipqs",
                provider_family="ipqs",
                confidence=0.75,
                reliability=0.75,
                freshness="fresh",
                evidence_type=EVIDENCE_DIRECT_PROVIDER,
                detail="hosting connection type",
                observed_at=now,
            )
        )
    # A risk score alone is never a VPN confirmation. It may be weak evidence
    # for a moderator review when it is extremely high and backed by recent
    # abuse. This is intentionally behavioral / weak.
    if fraud_score is not None and fraud_score >= 90 and (recent_abuse is True or bot_status is True):
        evidence.append(
            Evidence(
                category=CLASS_PROBABLE_PROXY,
                source="ipqs",
                provider_family="ipqs",
                confidence=0.45,
                reliability=0.45,
                freshness="fresh",
                evidence_type=EVIDENCE_BEHAVIORAL,
                detail=f"fraud_score {fraud_score:.0f} with recent_abuse or bot_status",
                observed_at=now,
            )
        )

    privacy_available = any(value is not None for value in (vpn_field, active_vpn, tor_field, active_tor, proxy_field))
    extra = {
        "fraud_score": fraud_score,
        "recent_abuse": recent_abuse,
        "bot_status": bot_status,
        "active_vpn": active_vpn,
        "active_tor": active_tor,
        "mobile": mobile_field,
    }
    return ProviderResult(
        provider="ipqs",
        dataset_family="ipqs",
        status=STATUS_OK,
        queried_at=now,
        vpn=vpn,
        proxy=proxy,
        tor=tor,
        hosting=hosting_field,
        residential_proxy=residential_field,
        mobile_carrier=mobile_field,
        asn=asn_text,
        asn_org=org,
        isp=isp or org,
        connection_type=connection_type,
        country=_as_text(data.get("country_code"), 2).upper(),
        region=_as_text(data.get("region"), 80),
        city=_as_text(data.get("city"), 80),
        timezone=_as_text(data.get("timezone"), 80),
        confidence=0.9 if privacy_available else None,
        risk_score=fraud_score,
        privacy_available=privacy_available,
        evidence=evidence,
        extra=extra,
    )


class IPQSProvider(ResilientProvider):
    name = "ipqs"
    dataset_family = "ipqs"
    supports_privacy = True

    def __init__(
        self,
        api_key: str,
        timeout: float = 4.0,
        *,
        strictness: int = DEFAULT_STRICTNESS,
        allow_public_access_points: bool = DEFAULT_ALLOW_PUBLIC_ACCESS_POINTS,
        retry: RetrySettings | None = None,
        base_url: str = IPQS_BASE_URL,
    ) -> None:
        settings = retry or RetrySettings(timeout=timeout)
        super().__init__(retry=settings)
        self._api_key = api_key
        self.strictness = max(0, min(2, int(strictness)))
        self.allow_public_access_points = bool(allow_public_access_points)
        self.base_url = base_url.rstrip("/")

    async def fetch(self, ip: str, context: dict[str, Any]) -> ProviderResult:
        if not self._api_key:
            return ProviderResult(
                provider=self.name,
                dataset_family=self.dataset_family,
                status=STATUS_UNAVAILABLE,
                error="provider not configured",
                privacy_available=True,
            )
        # The API key is part of the fixed provider endpoint path. It is never
        # logged or returned in errors.
        url = f"{self.base_url}/{self._api_key}/{ip}"
        params = {
            "strictness": str(self.strictness),
            "allow_public_access_points": "true" if self.allow_public_access_points else "false",
            "fast": "true",
        }
        headers: dict[str, str] = {}
        ua = str(context.get("user_agent") or "")[:256]
        al = str(context.get("accept_language") or "")[:128]
        if ua:
            headers["User-Agent"] = ua
        if al:
            headers["Accept-Language"] = al
        status_code, data = await self._get_json(url, params=params, headers=headers or None)
        if status_code in (401, 403):
            return ProviderResult(
                provider=self.name,
                dataset_family=self.dataset_family,
                status=STATUS_UNAVAILABLE,
                error="provider rejected credentials",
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
        return parse_ipqs_response(data)
