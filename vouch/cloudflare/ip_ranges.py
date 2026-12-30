"""Official Cloudflare IP ranges and controlled refresh.

CF-Connecting-IP is trusted only when the direct TCP peer belongs to these
ranges. The bundled ranges are the official lists published by Cloudflare
(https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6).
An operator can supply a validated override file, and an optional background
task refreshes the in-memory list from the official HTTPS endpoints with
strict parsing and bounded responses. Requests never wait on a network lookup.
"""

from __future__ import annotations

import ipaddress
import os
import stat
from typing import Any

from ..monitoring.logging_setup import get_logger
from ..monitoring.metrics import set_cloudflare_ip_ranges

log = get_logger("vouch.cloudflare.ip_ranges")

BUNDLED_IPV4: tuple[str, ...] = (
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
)
BUNDLED_IPV6: tuple[str, ...] = (
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
)
DEFAULT_URL_V4 = "https://www.cloudflare.com/ips-v4"
DEFAULT_URL_V6 = "https://www.cloudflare.com/ips-v6"

MAX_RANGE_TEXT_BYTES = 32768
MAX_RANGE_ENTRIES = 256
_MIN_PREFIX_V4 = 8
_MIN_PREFIX_V6 = 16

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

_FILE_CACHE: dict[str, tuple[int, int, list[Network]]] = {}
_REFRESHED: list[Network] | None = None


def _bundled() -> list[Network]:
    networks: list[Network] = []
    for text in BUNDLED_IPV4 + BUNDLED_IPV6:
        networks.append(ipaddress.ip_network(text, strict=False))
    return networks


def parse_ip_ranges(text: str, *, max_entries: int = MAX_RANGE_ENTRIES) -> list[Network]:
    """Parse newline/comma/space separated CIDRs.

    Raises ValueError on any malformed entry or an unsafe broad prefix so a
    corrupted update can never turn into "trust every address".
    """
    if not isinstance(text, str):
        raise ValueError("range list must be text")
    if len(text.encode("utf-8", "ignore")) > MAX_RANGE_TEXT_BYTES:
        raise ValueError("range list is too large")
    networks: list[Network] = []
    seen: set[str] = set()
    for part in text.replace(",", " ").split():
        try:
            network = ipaddress.ip_network(part, strict=False)
        except ValueError as exc:
            raise ValueError("invalid CIDR in range list") from exc
        if network.version == 4 and network.prefixlen < _MIN_PREFIX_V4:
            raise ValueError("IPv4 range is too broad")
        if network.version == 6 and network.prefixlen < _MIN_PREFIX_V6:
            raise ValueError("IPv6 range is too broad")
        key = str(network)
        if key not in seen:
            seen.add(key)
            networks.append(network)
        if len(networks) > max_entries:
            raise ValueError("too many ranges")
    if not networks:
        raise ValueError("range list is empty")
    return networks


def _range_count(networks: list[Network]) -> int:
    return len(networks)


def _load_file(path: str) -> list[Network] | None:
    """Load and validate an operator supplied range file (cached by stat)."""
    if not path:
        return None
    try:
        info = os.stat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_RANGE_TEXT_BYTES:
            log.warning("cloudflare_ip_ranges_file_rejected", reason="not_regular_or_too_large")
            return None
        cached = _FILE_CACHE.get(path)
        if cached is not None and cached[0] == info.st_mtime_ns and cached[1] == info.st_size:
            return cached[2]
        with open(path, "r", encoding="ascii") as handle:
            text = handle.read(MAX_RANGE_TEXT_BYTES + 1)
        networks = parse_ip_ranges(text)
        _FILE_CACHE[path] = (info.st_mtime_ns, info.st_size, networks)
        return networks
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        log.warning("cloudflare_ip_ranges_file_invalid", error_type=type(exc).__name__)
        return None


def cloudflare_networks(settings: Any | None = None) -> list[Network]:
    """Return the verified Cloudflare networks to trust for this process.

    Precedence: validated operator file, then a successful in-process refresh,
    then the bundled official list. Never performs network I/O.
    """
    path = str(getattr(settings, "cloudflare_ip_ranges_file", "") or "").strip() if settings is not None else ""
    if path:
        loaded = _load_file(path)
        if loaded:
            return loaded
    if _REFRESHED:
        return list(_REFRESHED)
    return _bundled()


def is_cloudflare_ip(ip_text: str, settings: Any | None = None) -> bool:
    """True only when the parsed address belongs to a verified CF range."""
    if not ip_text:
        return False
    try:
        raw = ip_text.strip()
        if raw.startswith("[") and raw.endswith("]"):
            raw = raw[1:-1]
        address = ipaddress.ip_address(raw)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
    except ValueError:
        return False
    for network in cloudflare_networks(settings):
        if address.version == network.version and address in network:
            return True
    return False


def _decode_ranges_response(content: bytes, *, label: str) -> list[Network]:
    if len(content) > MAX_RANGE_TEXT_BYTES:
        raise ValueError(f"{label} response is too large")
    try:
        text = content.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label} response is not ASCII") from exc
    return parse_ip_ranges(text)


async def refresh_cloudflare_ip_ranges(settings: Any | None = None, *, client: Any | None = None) -> bool:
    """Fetch and validate the official range lists; keep the old list on error.

    Bounded: one TLS request per family, 5 second timeout, 32 KiB response cap.
    Returns True only when both lists validate. Call from a background task,
    never from a request path.
    """
    global _REFRESHED
    url_v4 = str(getattr(settings, "cloudflare_ip_ranges_url_v4", DEFAULT_URL_V4) or DEFAULT_URL_V4)
    url_v6 = str(getattr(settings, "cloudflare_ip_ranges_url_v6", DEFAULT_URL_V6) or DEFAULT_URL_V6)
    timeout = float(getattr(settings, "cloudflare_ip_ranges_timeout_seconds", 5.0) or 5.0)
    owned = client is None
    try:
        import httpx

        if owned:
            client = httpx.AsyncClient(
                timeout=httpx.Timeout(timeout, connect=3.0),
                follow_redirects=False,
                limits=httpx.Limits(max_connections=2, max_keepalive_connections=1),
            )
        assert client is not None
        try:
            v4_resp = await client.get(url_v4)
            if v4_resp.status_code != 200:
                raise ValueError("IPv4 list request failed")
            v4 = _decode_ranges_response(v4_resp.content, label="IPv4")
            v6_resp = await client.get(url_v6)
            if v6_resp.status_code != 200:
                raise ValueError("IPv6 list request failed")
            v6 = _decode_ranges_response(v6_resp.content, label="IPv6")
        finally:
            if owned:
                await client.aclose()
        combined = v4 + v6
        _REFRESHED = combined
        set_cloudflare_ip_ranges(_range_count(combined), refreshed=True)
        log.info("cloudflare_ip_ranges_refreshed", networks=len(combined))
        return True
    except Exception as exc:
        log.warning("cloudflare_ip_ranges_refresh_failed", error_type=type(exc).__name__)
        return False


def reset_refreshed_ranges() -> None:
    """Test helper: clear the in-process refreshed range list."""
    global _REFRESHED
    _REFRESHED = None
    _FILE_CACHE.clear()


async def cloudflare_ip_ranges_loop(settings: Any) -> None:
    """Controlled background refresh loop (opt-in through settings)."""
    import asyncio

    interval = max(300, int(getattr(settings, "cloudflare_ip_ranges_refresh_seconds", 86400) or 86400))
    while True:
        try:
            await refresh_cloudflare_ip_ranges(settings)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # pragma: no cover - refresh already guards
            log.warning("cloudflare_ip_ranges_loop_failed", error_type=type(exc).__name__)
        await asyncio.sleep(interval)
