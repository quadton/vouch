"""Optional IPQualityScore provider, used only when IPQS_API_KEY is set."""
from __future__ import annotations

import httpx

from .base import IPInfo, IPProvider
from .local import is_hosting

IPQS_URL = "https://ipqualityscore.com/api/json/ip/{key}/{ip}"


class IPQSProvider(IPProvider):
    name = "ipqs"

    def __init__(self, api_key: str, timeout: float = 4.0) -> None:
        self.api_key = api_key
        self._client: httpx.AsyncClient | None = None
        self._timeout = timeout

    def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self._timeout, follow_redirects=False)
        return self._client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def lookup(self, ip: str) -> IPInfo:
        info = IPInfo(source="ipqs")
        if not self.api_key:
            return info
        params = {
            "strictness": "1",
            "allow_public_access_points": "true",
            "fast": "true",
        }
        try:
            resp = await self._http().get(IPQS_URL.format(key=self.api_key, ip=ip), params=params)
            if resp.status_code != 200:
                return info
            data = resp.json()
        except Exception:
            return info
        if not isinstance(data, dict) or data.get("success") is False:
            return info

        info.country = str(data.get("country_code") or "").upper()
        info.city = str(data.get("city") or "")
        asn = data.get("ASN")
        org = str(data.get("organization") or data.get("ISP") or "")
        info.organization = org
        info.asn = f"AS{asn} {org}".strip() if asn else org
        info.timezone = str(data.get("timezone") or "")

        if data.get("tor") or data.get("active_tor"):
            info.flags.add("tor")
        if data.get("proxy"):
            info.flags.add("proxy")
        if data.get("vpn") or data.get("active_vpn"):
            info.flags.add("vpn")
        connection_type = str(data.get("connection_type") or "").lower()
        if connection_type == "hosting" or data.get("hosting") or is_hosting(ip):
            info.flags.add("hosting")
        return info
