"""Provider chain: local free fallback always runs, optional IPQS adds flags."""
from __future__ import annotations

from .base import IPInfo, IPProvider
from .ipqs import IPQSProvider
from .local import LocalProvider


class IntelService:
    def __init__(self, providers: list[IPProvider] | None = None) -> None:
        self.providers = providers or []

    @classmethod
    def build(cls, ipqs_api_key: str = "", enable_free_geo: bool = True) -> "IntelService":
        providers: list[IPProvider] = [LocalProvider(enable_free_geo=enable_free_geo)]
        if ipqs_api_key:
            providers.append(IPQSProvider(ipqs_api_key))
        return cls(providers)

    async def lookup(self, ip: str) -> IPInfo:
        result = IPInfo()
        for provider in self.providers:
            try:
                part = await provider.lookup(ip)
            except Exception:
                continue
            result = result.merge(part)
        return result

    async def close(self) -> None:
        for provider in self.providers:
            await provider.close()
