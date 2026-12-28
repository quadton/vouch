"""Provider interface and normalized intelligence result types.

Every provider returns a ``ProviderResult``. Missing values are ``None``, not
``False``: a missing field must never be read as a clean signal. Provider
failures are explicit states (unavailable, timeout, invalid input, error) and
are never turned into clean results.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any

# Lookup statuses
STATUS_OK = "ok"
STATUS_UNAVAILABLE = "unavailable"
STATUS_TIMEOUT = "timeout"
STATUS_ERROR = "error"
STATUS_INVALID_INPUT = "invalid_input"
STATUS_DISABLED = "disabled"
STATUS_UNSUPPORTED = "unsupported"

USABLE_STATUSES = frozenset({STATUS_OK})

# Final intelligence states
STATE_CONFIRMED_PROHIBITED = "confirmed_prohibited"
STATE_CONFIRMED_CLEAN = "confirmed_clean"
STATE_SUSPICIOUS = "suspicious"
STATE_UNKNOWN = "unknown"
STATE_UNAVAILABLE = "unavailable"
STATE_INVALID_INPUT = "invalid_input"

# Independent classification categories (never collapsed into one boolean)
CLASS_CONFIRMED_VPN = "confirmed_vpn"
CLASS_CONFIRMED_PROXY = "confirmed_proxy"
CLASS_CONFIRMED_TOR = "confirmed_tor"
CLASS_PROBABLE_VPN = "probable_vpn"
CLASS_PROBABLE_PROXY = "probable_proxy"
CLASS_RESIDENTIAL_PROXY_SUSPICION = "residential_proxy_suspicion"
CLASS_HOSTING = "hosting_datacenter"
CLASS_MOBILE = "mobile_carrier"
CLASS_RESIDENTIAL = "residential_isp"
CLASS_CORPORATE = "corporate_network"
CLASS_EDUCATION = "education_network"
CLASS_PUBLIC_WIFI = "public_wifi"
CLASS_UNKNOWN = "unknown"

ALL_CLASSIFICATIONS = (
    CLASS_CONFIRMED_VPN,
    CLASS_CONFIRMED_PROXY,
    CLASS_CONFIRMED_TOR,
    CLASS_PROBABLE_VPN,
    CLASS_PROBABLE_PROXY,
    CLASS_RESIDENTIAL_PROXY_SUSPICION,
    CLASS_HOSTING,
    CLASS_MOBILE,
    CLASS_RESIDENTIAL,
    CLASS_CORPORATE,
    CLASS_EDUCATION,
    CLASS_PUBLIC_WIFI,
    CLASS_UNKNOWN,
)

PROHIBITED_CLASSES = frozenset(
    {CLASS_CONFIRMED_VPN, CLASS_CONFIRMED_PROXY, CLASS_CONFIRMED_TOR}
)
PROBABLE_CLASSES = frozenset(
    {CLASS_PROBABLE_VPN, CLASS_PROBABLE_PROXY, CLASS_RESIDENTIAL_PROXY_SUSPICION}
)

# Evidence types, from strongest to weakest
EVIDENCE_DIRECT_PROVIDER = "direct_provider"
EVIDENCE_FEED = "intelligence_feed"
EVIDENCE_ASN_INFERENCE = "asn_inference"
EVIDENCE_BEHAVIORAL = "behavioral"
EVIDENCE_DEVICE_ACCOUNT = "device_account"
EVIDENCE_WEAK_HEURISTIC = "weak_heuristic"

EVIDENCE_RELIABILITY = {
    EVIDENCE_DIRECT_PROVIDER: 0.95,
    EVIDENCE_FEED: 0.9,
    EVIDENCE_ASN_INFERENCE: 0.65,
    EVIDENCE_BEHAVIORAL: 0.5,
    EVIDENCE_DEVICE_ACCOUNT: 0.75,
    EVIDENCE_WEAK_HEURISTIC: 0.3,
}


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


@dataclass
class Evidence:
    """One structured detection signal."""

    category: str
    source: str
    provider_family: str
    confidence: float
    reliability: float
    freshness: str = "fresh"
    evidence_type: str = EVIDENCE_DIRECT_PROVIDER
    corroborated: bool = False
    detail: str = ""
    observed_at: dt.datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "source": self.source,
            "provider_family": self.provider_family,
            "confidence": round(float(self.confidence), 3),
            "reliability": round(float(self.reliability), 3),
            "freshness": self.freshness,
            "evidence_type": self.evidence_type,
            "corroborated": self.corroborated,
            "detail": self.detail[:200],
        }


@dataclass
class ProviderResult:
    """Normalized provider result. Provider-specific data stays in ``extra``."""

    provider: str
    dataset_family: str = ""
    status: str = STATUS_OK
    queried_at: dt.datetime = field(default_factory=utc_now)
    data_updated_at: dt.datetime | None = None
    vpn: bool | None = None
    proxy: bool | None = None
    tor: bool | None = None
    hosting: bool | None = None
    residential_proxy: bool | None = None
    mobile_carrier: bool | None = None
    anycast: bool | None = None
    asn: str = ""
    asn_org: str = ""
    asn_type: str = ""
    network_prefix: str = ""
    isp: str = ""
    connection_type: str = ""
    country: str = ""
    region: str = ""
    city: str = ""
    timezone: str = ""
    confidence: float | None = None
    risk_score: float | None = None
    privacy_available: bool = False
    evidence: list[Evidence] = field(default_factory=list)
    error: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def usable(self) -> bool:
        return self.status == STATUS_OK

    @property
    def confirmed_prohibited(self) -> bool:
        return self.usable and bool(self.vpn or self.proxy or self.tor or self.residential_proxy)

    def evidence_for(self, category: str) -> list[Evidence]:
        return [item for item in self.evidence if item.category == category]

    def to_ipinfo(self) -> "IPInfo":
        flags: set[str] = set()
        if self.usable:
            if self.tor is True:
                flags.add("tor")
            if self.proxy is True:
                flags.add("proxy")
            if self.vpn is True:
                flags.add("vpn")
            if self.hosting is True:
                flags.add("hosting")
        asn_text = self.asn
        if asn_text and self.asn_org and self.asn_org not in asn_text:
            asn_text = f"{asn_text} {self.asn_org}".strip()
        return IPInfo(
            country=self.country,
            city=self.city,
            asn=asn_text,
            organization=self.isp or self.asn_org,
            timezone=self.timezone,
            flags=flags,
            source=self.provider,
            residential_proxy=self.residential_proxy,
            mobile_carrier=self.mobile_carrier,
            connection_type=self.connection_type,
            status=self.status,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "dataset_family": self.dataset_family or self.provider,
            "status": self.status,
            "queried_at": self.queried_at.isoformat(timespec="seconds"),
            "data_updated_at": self.data_updated_at.isoformat(timespec="seconds") if self.data_updated_at else None,
            "vpn": self.vpn,
            "proxy": self.proxy,
            "tor": self.tor,
            "hosting": self.hosting,
            "residential_proxy": self.residential_proxy,
            "mobile_carrier": self.mobile_carrier,
            "anycast": self.anycast,
            "asn": self.asn,
            "asn_org": self.asn_org,
            "asn_type": self.asn_type,
            "network_prefix": self.network_prefix,
            "isp": self.isp,
            "connection_type": self.connection_type,
            "country": self.country,
            "region": self.region,
            "city": self.city,
            "timezone": self.timezone,
            "confidence": self.confidence,
            "risk_score": self.risk_score,
            "privacy_available": self.privacy_available,
            "evidence": [item.to_dict() for item in self.evidence],
            "error": self.error,
        }


@dataclass
class Assessment:
    """Final normalized result of the intelligence chain."""

    state: str = STATE_UNKNOWN
    classifications: list[str] = field(default_factory=list)
    flags: set[str] = field(default_factory=set)
    info: "IPInfo" = field(default_factory=lambda: IPInfo())
    evidence: list[Evidence] = field(default_factory=list)
    provider_results: list[ProviderResult] = field(default_factory=list)
    providers_ok: list[str] = field(default_factory=list)
    providers_failed: list[str] = field(default_factory=list)
    provider_disagreement: bool = False
    independent_families: list[str] = field(default_factory=list)
    risk_score: float | None = None
    # True when no privacy-capable provider is configured (or every configured
    # one reports an unsupported plan), so only local datasets were used. The
    # check then continues with local flags instead of a permanent retry state.
    local_only: bool = False
    notes: list[str] = field(default_factory=list)

    @property
    def confirmed_prohibited(self) -> bool:
        return self.state == STATE_CONFIRMED_PROHIBITED

    @property
    def confirmed_clean(self) -> bool:
        return self.state == STATE_CONFIRMED_CLEAN

    def classification_set(self) -> set[str]:
        return set(self.classifications)


@dataclass
class IPInfo:
    """Coarse IP data kept for the existing profile card and scoring code.

    Never includes the raw IP in stored records.
    """

    country: str = ""        # ISO 3166-1 alpha-2
    city: str = ""
    asn: str = ""            # e.g. "AS14061 DigitalOcean"
    organization: str = ""
    timezone: str = ""       # IANA zone reported for the IP
    flags: set[str] = field(default_factory=set)  # subset of tor, proxy, vpn, hosting
    source: str = ""         # which provider produced the data
    residential_proxy: bool | None = None
    mobile_carrier: bool | None = None
    connection_type: str = ""
    status: str = STATUS_OK

    def merge(self, other: "IPInfo") -> "IPInfo":
        """Merge another provider's data into this one (flags are OR-ed)."""
        if self.residential_proxy is None:
            residential = other.residential_proxy
        elif other.residential_proxy is None:
            residential = self.residential_proxy
        else:
            residential = self.residential_proxy or other.residential_proxy
        if self.mobile_carrier is None:
            mobile = other.mobile_carrier
        elif other.mobile_carrier is None:
            mobile = self.mobile_carrier
        else:
            mobile = self.mobile_carrier or other.mobile_carrier
        return IPInfo(
            country=self.country or other.country,
            city=self.city or other.city,
            asn=self.asn or other.asn,
            organization=self.organization or other.organization,
            timezone=self.timezone or other.timezone,
            flags=set(self.flags) | set(other.flags),
            source="+".join(x for x in (self.source, other.source) if x),
            residential_proxy=residential,
            mobile_carrier=mobile,
            connection_type=self.connection_type or other.connection_type,
            status=STATUS_OK if (self.status == STATUS_OK or other.status == STATUS_OK) else self.status,
        )

    def to_coarse_dict(self) -> dict[str, Any]:
        return {
            "country": self.country,
            "city": self.city,
            "asn": self.asn,
            "organization": self.organization,
            "flags": sorted(self.flags),
        }


class IPProvider:
    """Base class for IP intelligence providers.

    Legacy providers implement only ``lookup(ip) -> IPInfo``. New providers
    implement ``lookup_result(ip, context) -> ProviderResult``.
    """

    name = "base"
    dataset_family = ""

    async def lookup(self, ip: str, context: dict[str, Any] | None = None) -> IPInfo:  # pragma: no cover - interface
        raise NotImplementedError

    def lookup_result(self, ip: str, context: dict[str, Any] | None = None) -> Any:
        """Return a ProviderResult. Default adapts legacy ``lookup`` results."""
        import asyncio

        async def _run() -> ProviderResult:
            try:
                part = await self.lookup(ip)
            except Exception as exc:
                return ProviderResult(
                    provider=self.name or "provider",
                    dataset_family=self.dataset_family or self.name or "provider",
                    status=STATUS_ERROR,
                    error=type(exc).__name__,
                )
            if isinstance(part, ProviderResult):
                if not part.dataset_family:
                    part.dataset_family = self.dataset_family or part.provider
                return part
            # Legacy IPInfo result: treat explicit flags as direct provider
            # classifications, because the provider contract already validated
            # them. No flags means the provider answered cleanly.
            flags = set(getattr(part, "flags", set()) or set())
            evidence: list[Evidence] = []
            for flag, category in (
                ("vpn", CLASS_CONFIRMED_VPN),
                ("proxy", CLASS_CONFIRMED_PROXY),
                ("tor", CLASS_CONFIRMED_TOR),
                ("hosting", CLASS_HOSTING),
            ):
                if flag in flags:
                    evidence.append(
                        Evidence(
                            category=category,
                            source=getattr(part, "source", "") or self.name,
                            provider_family=self.dataset_family or self.name,
                            confidence=0.9 if flag != "hosting" else 0.75,
                            reliability=0.9,
                            evidence_type=EVIDENCE_DIRECT_PROVIDER,
                            detail=f"{flag} flag from legacy provider",
                        )
                    )
            return ProviderResult(
                provider=getattr(part, "source", "") or self.name or "provider",
                dataset_family=self.dataset_family or self.name or str(getattr(part, "source", "")),
                status=STATUS_OK,
                vpn="vpn" in flags,
                proxy="proxy" in flags,
                tor="tor" in flags,
                hosting="hosting" in flags,
                residential_proxy=getattr(part, "residential_proxy", None),
                mobile_carrier=getattr(part, "mobile_carrier", None),
                asn=getattr(part, "asn", "") or "",
                country=getattr(part, "country", "") or "",
                city=getattr(part, "city", "") or "",
                isp=getattr(part, "organization", "") or "",
                timezone=getattr(part, "timezone", "") or "",
                privacy_available=True,
                evidence=evidence,
            )

        return _run()

    async def close(self) -> None:
        return None

    def health(self) -> dict[str, Any]:
        return {"provider": self.name, "status": "unknown"}
