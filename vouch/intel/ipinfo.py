"""IPinfo privacy detection provider.

Product requirement: IPinfo Plus or Max (privacy detection fields are not part
of the free/Lite products). The provider calls the fixed IPinfo endpoint
``https://ipinfo.io/{ip}/json?token=...`` and reads the ``privacy`` object,
ASN, company and carrier data when present. If the subscription does not
include privacy fields the result is marked unsupported/unavailable and is
never treated as clean.

References:
- https://ipinfo.io/developers/plus-api
- https://ipinfo.io/developers/max-api
- https://ipinfo.io/developers/ipinfo-api
"""

from __future__ import annotations

from typing import Any

from .base import (
    CLASS_CONFIRMED_PROXY,
    CLASS_CONFIRMED_TOR,
    CLASS_CONFIRMED_VPN,
    CLASS_CORPORATE,
    CLASS_EDUCATION,
    CLASS_HOSTING,
    CLASS_MOBILE,
    CLASS_RESIDENTIAL,
    CLASS_RESIDENTIAL_PROXY_SUSPICION,
    EVIDENCE_DIRECT_PROVIDER,
    Evidence,
    ProviderResult,
    STATUS_ERROR,
    STATUS_OK,
    STATUS_UNAVAILABLE,
    STATUS_UNSUPPORTED,
    utc_now,
)
from .resilience import ResilientProvider, RetrySettings

IPINFO_BASE_URL = "https://ipinfo.io"


def _bool_or_none(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes"}:
            return True
        if lowered in {"false", "0", "no"}:
            return False
    return None


def _text(value: Any, limit: int = 120) -> str:
    if value is None:
        return ""
    return (value if isinstance(value, str) else str(value)).strip()[:limit]


def parse_ipinfo_response(data: Any, *, observed_at: Any = None) -> ProviderResult:
    if not isinstance(data, dict):
        raise ValueError("response is not an object")
    now = observed_at or utc_now()
    if data.get("error"):
        error = data.get("error")
        message = _text(error.get("message") if isinstance(error, dict) else error, 160)
        return ProviderResult(
            provider="ipinfo",
            dataset_family="ipinfo",
            status=STATUS_UNAVAILABLE,
            queried_at=now,
            error=message or "provider error",
            privacy_available=False,
        )
    if data.get("bogon") is True:
        return ProviderResult(
            provider="ipinfo",
            dataset_family="ipinfo",
            status=STATUS_UNAVAILABLE,
            queried_at=now,
            error="provider classified address as bogon",
            privacy_available=False,
        )

    privacy = data.get("privacy")
    privacy_available = isinstance(privacy, dict)
    if privacy_available:
        vpn = _bool_or_none(privacy.get("vpn"))
        proxy = _bool_or_none(privacy.get("proxy"))
        tor = _bool_or_none(privacy.get("tor"))
        relay = _bool_or_none(privacy.get("relay"))
        hosting = _bool_or_none(privacy.get("hosting"))
        residential = _bool_or_none(privacy.get("residential_proxy"))
        if residential is None:
            residential = _bool_or_none(privacy.get("residential"))
        anycast = _bool_or_none(privacy.get("anycast"))
    else:
        vpn = proxy = tor = hosting = residential = anycast = None
        relay = None

    asn_value = data.get("asn")
    asn = ""
    asn_org = ""
    asn_type = ""
    if isinstance(asn_value, dict):
        raw_asn = _text(asn_value.get("asn"), 32)
        asn = raw_asn if raw_asn.upper().startswith("AS") else (f"AS{raw_asn}" if raw_asn.isdigit() else raw_asn)
        asn_org = _text(asn_value.get("name") or asn_value.get("org"), 120)
        asn_type = _text(asn_value.get("type"), 40).lower()
    org_text = _text(data.get("org"), 120)
    if not asn and org_text:
        first, _, rest = org_text.partition(" ")
        if first.upper().startswith("AS"):
            asn = first
            asn_org = rest or asn_org
    company = data.get("company")
    company_type = ""
    if isinstance(company, dict):
        company_type = _text(company.get("type"), 40).lower()
        if not asn_org:
            asn_org = _text(company.get("name"), 120)
    carrier = data.get("carrier")
    mobile = None
    if isinstance(carrier, dict) and carrier.get("name"):
        mobile = True
    if mobile is None and asn_type in {"mobile", "cellular"}:
        mobile = True
    connection_type = mobile and "mobile" or company_type or asn_type

    evidence: list[Evidence] = []
    if vpn is True:
        evidence.append(
            Evidence(
                CLASS_CONFIRMED_VPN,
                "ipinfo",
                "ipinfo",
                0.9,
                0.9,
                "fresh",
                EVIDENCE_DIRECT_PROVIDER,
                detail="privacy.vpn",
                observed_at=now,
            )
        )
    if proxy is True:
        evidence.append(
            Evidence(
                CLASS_CONFIRMED_PROXY,
                "ipinfo",
                "ipinfo",
                0.88,
                0.9,
                "fresh",
                EVIDENCE_DIRECT_PROVIDER,
                detail="privacy.proxy",
                observed_at=now,
            )
        )
    if tor is True:
        evidence.append(
            Evidence(
                CLASS_CONFIRMED_TOR,
                "ipinfo",
                "ipinfo",
                0.93,
                0.92,
                "fresh",
                EVIDENCE_DIRECT_PROVIDER,
                detail="privacy.tor",
                observed_at=now,
            )
        )
    if residential is True:
        evidence.append(
            Evidence(
                CLASS_CONFIRMED_PROXY,
                "ipinfo",
                "ipinfo",
                0.85,
                0.85,
                "fresh",
                EVIDENCE_DIRECT_PROVIDER,
                detail="privacy.residential_proxy",
                observed_at=now,
            )
        )
        evidence.append(
            Evidence(
                CLASS_RESIDENTIAL_PROXY_SUSPICION,
                "ipinfo",
                "ipinfo",
                0.8,
                0.8,
                "fresh",
                EVIDENCE_DIRECT_PROVIDER,
                detail="privacy.residential_proxy",
                observed_at=now,
            )
        )
    if hosting is True:
        evidence.append(
            Evidence(
                CLASS_HOSTING,
                "ipinfo",
                "ipinfo",
                0.78,
                0.75,
                "fresh",
                EVIDENCE_DIRECT_PROVIDER,
                detail="privacy.hosting",
                observed_at=now,
            )
        )
    if relay is True:
        # A relay is not automatically a Tor exit. Keep it as hosting/context.
        evidence.append(
            Evidence(
                CLASS_HOSTING,
                "ipinfo",
                "ipinfo",
                0.5,
                0.55,
                "fresh",
                EVIDENCE_DIRECT_PROVIDER,
                detail="privacy.relay",
                observed_at=now,
            )
        )
    # Company type is contextual ASN evidence, not a prohibited classification.
    if company_type == "hosting":
        evidence.append(
            Evidence(
                CLASS_HOSTING,
                "ipinfo",
                "ipinfo",
                0.6,
                0.6,
                "fresh",
                "asn_inference",
                detail="company.type hosting",
                observed_at=now,
            )
        )
    elif company_type in {"education", "university"}:
        evidence.append(
            Evidence(
                CLASS_EDUCATION,
                "ipinfo",
                "ipinfo",
                0.65,
                0.6,
                "fresh",
                "asn_inference",
                detail="company.type education",
                observed_at=now,
            )
        )
    elif company_type in {"business", "government", "military"}:
        evidence.append(
            Evidence(
                CLASS_CORPORATE,
                "ipinfo",
                "ipinfo",
                0.55,
                0.55,
                "fresh",
                "asn_inference",
                detail="company.type business",
                observed_at=now,
            )
        )
    elif company_type == "isp":
        evidence.append(
            Evidence(
                CLASS_RESIDENTIAL,
                "ipinfo",
                "ipinfo",
                0.55,
                0.55,
                "fresh",
                "asn_inference",
                detail="company.type isp",
                observed_at=now,
            )
        )
    if mobile is True:
        evidence.append(
            Evidence(
                CLASS_MOBILE,
                "ipinfo",
                "ipinfo",
                0.7,
                0.65,
                "fresh",
                "asn_inference",
                detail="carrier data",
                observed_at=now,
            )
        )

    if not privacy_available:
        return ProviderResult(
            provider="ipinfo",
            dataset_family="ipinfo",
            status=STATUS_UNSUPPORTED,
            queried_at=now,
            vpn=None,
            proxy=None,
            tor=None,
            hosting=None,
            asn=asn,
            asn_org=asn_org,
            asn_type=asn_type,
            isp=asn_org,
            connection_type=connection_type,
            country=_text(data.get("country"), 2).upper(),
            city=_text(data.get("city"), 80),
            timezone=_text(data.get("timezone"), 80),
            privacy_available=False,
            evidence=evidence,
            error="privacy fields not included in the configured IPinfo subscription (Plus or Max required)",
        )

    return ProviderResult(
        provider="ipinfo",
        dataset_family="ipinfo",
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
        isp=asn_org,
        connection_type=connection_type,
        country=_text(data.get("country"), 2).upper(),
        region=_text(data.get("region"), 80),
        city=_text(data.get("city"), 80),
        timezone=_text(data.get("timezone"), 80),
        confidence=0.9,
        privacy_available=True,
        evidence=evidence,
        extra={"company_type": company_type, "asn_type": asn_type, "relay": relay},
    )


class IPinfoProvider(ResilientProvider):
    name = "ipinfo"
    dataset_family = "ipinfo"
    supports_privacy = True

    def __init__(
        self,
        token: str = "",
        *,
        timeout: float = 4.0,
        retry: RetrySettings | None = None,
        base_url: str = IPINFO_BASE_URL,
    ) -> None:
        settings = retry or RetrySettings(timeout=timeout)
        super().__init__(retry=settings)
        self._token = token
        self.base_url = base_url.rstrip("/")

    async def fetch(self, ip: str, context: dict[str, Any]) -> ProviderResult:
        if not self._token:
            return ProviderResult(
                provider=self.name,
                dataset_family=self.dataset_family,
                status=STATUS_UNAVAILABLE,
                error="provider not configured",
                privacy_available=True,
            )
        url = f"{self.base_url}/{ip}/json"
        headers: dict[str, str] = {}
        ua = str(context.get("user_agent") or "")[:256]
        if ua:
            headers["User-Agent"] = ua
        status_code, data = await self._get_json(url, params={"token": self._token}, headers=headers or None)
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
        return parse_ipinfo_response(data)
