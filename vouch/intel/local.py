"""Free fallback provider: bundled Tor exit list + bundled hosting CIDRs, plus
optional free geo/ASN lookup through ip-api.com (no API key needed).

If ENABLE_FREE_GEO_LOOKUP is false, or the network is down, the provider still
flags Tor/hosting IPs from the bundled data and returns empty geo fields.
"""
from __future__ import annotations

import ipaddress
import time
from bisect import bisect_right
from pathlib import Path

import httpx

from .base import IPInfo, IPProvider

DATA_DIR = Path(__file__).parent / "data"


class _CIDRSet:
    """Fast longest-prefix membership check for IPv4 and IPv6 ranges."""

    def __init__(self) -> None:
        self._v4_starts: list[int] = []
        self._v4_ends: list[int] = []
        self._v6: list[ipaddress.IPv6Network] = []
        self._loaded = False

    def load(self, path: Path) -> None:
        if self._loaded:
            return
        v4: list[tuple[int, int]] = []
        v6: list[ipaddress.IPv6Network] = []
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    net = ipaddress.ip_network(line, strict=False)
                except ValueError:
                    continue
                if isinstance(net, ipaddress.IPv4Network):
                    v4.append((int(net.network_address), int(net.broadcast_address)))
                else:
                    v6.append(net)
        except FileNotFoundError:
            pass
        v4.sort()
        self._v4_starts = [s for s, _ in v4]
        self._v4_ends = [e for _, e in v4]
        self._v6 = v6
        self._loaded = True

    def __contains__(self, ip_text: str) -> bool:
        try:
            ip = ipaddress.ip_address(ip_text)
        except ValueError:
            return False
        if isinstance(ip, ipaddress.IPv4Address):
            n = int(ip)
            idx = bisect_right(self._v4_starts, n) - 1
            return idx >= 0 and n <= self._v4_ends[idx]
        for net in self._v6:
            if ip in net:
                return True
        return False


_hosting = _CIDRSet()
_tor = _CIDRSet()


def _ensure_loaded() -> None:
    _hosting.load(DATA_DIR / "hosting_cidrs.txt")
    _tor.load(DATA_DIR / "tor_exits.txt")


def is_hosting(ip: str) -> bool:
    _ensure_loaded()
    return ip in _hosting


def is_tor(ip: str) -> bool:
    _ensure_loaded()
    return ip in _tor


class LocalProvider(IPProvider):
    """Bundled ranges + free ip-api.com lookup when enabled."""

    name = "local"

    def __init__(self, enable_free_geo: bool = True, timeout: float = 3.0) -> None:
        self.enable_free_geo = enable_free_geo
        self._client: httpx.AsyncClient | None = None
        self._cache: dict[str, tuple[float, IPInfo]] = {}
        self._cache_ttl = 3600.0

    def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=3.0, follow_redirects=False)
        return self._client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def lookup(self, ip: str) -> IPInfo:
        _ensure_loaded()
        info = IPInfo(source="local-ranges")
        if is_tor(ip):
            info.flags.add("tor")
        if is_hosting(ip):
            info.flags.add("hosting")
        if not self.enable_free_geo:
            return info

        now = time.monotonic()
        cached = self._cache.get(ip)
        if cached and cached[0] > now:
            return info.merge(cached[1])

        geo = await self._free_lookup(ip)
        if geo is not None:
            self._cache[ip] = (now + self._cache_ttl, geo)
            if len(self._cache) > 4096:
                # drop expired entries to keep memory bounded
                self._cache = {k: v for k, v in self._cache.items() if v[0] > now}
            return info.merge(geo)
        return info

    async def _free_lookup(self, ip: str) -> IPInfo | None:
        # ip-api.com free endpoint: no key, 45 requests/minute, HTTP only.
        # We only ask for coarse fields; the raw IP is not logged or stored.
        fields = "status,countryCode,city,as,isp,timezone,proxy,hosting"
        url = f"http://ip-api.com/json/{ip}?fields={fields}"
        try:
            resp = await self._http().get(url)
            if resp.status_code != 200:
                return None
            data = resp.json()
        except Exception:
            return None
        if not isinstance(data, dict) or data.get("status") != "success":
            return None
        as_text = str(data.get("as") or "")
        asn_code, _, as_name = as_text.partition(" ")
        info = IPInfo(
            country=str(data.get("countryCode") or "").upper(),
            city=str(data.get("city") or ""),
            asn=as_text,
            organization=str(data.get("isp") or as_name or ""),
            timezone=str(data.get("timezone") or ""),
            source="ip-api",
        )
        if data.get("proxy"):
            info.flags.add("proxy")
        if data.get("hosting"):
            info.flags.add("hosting")
        return info
