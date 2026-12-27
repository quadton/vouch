"""Provider interface and coarse result type."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class IPInfo:
    """Coarse IP data. Never includes the raw IP in stored records."""

    country: str = ""        # ISO 3166-1 alpha-2
    city: str = ""
    asn: str = ""            # e.g. "AS14061 DigitalOcean"
    organization: str = ""
    timezone: str = ""       # IANA zone reported for the IP
    flags: set[str] = field(default_factory=set)  # subset of tor, proxy, vpn, hosting
    source: str = ""         # which provider produced the data

    def merge(self, other: "IPInfo") -> "IPInfo":
        """Merge another provider's data into this one (flags are OR-ed)."""
        return IPInfo(
            country=self.country or other.country,
            city=self.city or other.city,
            asn=self.asn or other.asn,
            organization=self.organization or other.organization,
            timezone=self.timezone or other.timezone,
            flags=set(self.flags) | set(other.flags),
            source="+".join(x for x in (self.source, other.source) if x),
        )

    def to_coarse_dict(self) -> dict:
        return {
            "country": self.country,
            "city": self.city,
            "asn": self.asn,
            "organization": self.organization,
            "flags": sorted(self.flags),
        }


class IPProvider:
    """Base class for IP intelligence providers."""

    name = "base"

    async def lookup(self, ip: str) -> IPInfo:  # pragma: no cover - interface
        raise NotImplementedError

    async def close(self) -> None:
        return None
