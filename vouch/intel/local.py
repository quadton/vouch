"""Managed local IP intelligence datasets.

Datasets are bundled snapshots in ``vouch/intel/data`` with a documented
source, attribution and license. ``DatasetManager`` validates updates, rejects
empty or malformed updates, deduplicates entries, keeps the last known good
dataset and reports health (last success, age, stale/expired state).

Bundled datasets:
- Tor exit list: https://check.torproject.org/torbulkexitlist (Tor Project, public).
- Hosting / cloud ranges: bundled curated ranges + AWS
  https://ip-ranges.amazonaws.com/ip-ranges.json and Google Cloud
  https://www.gstatic.com/ipranges/cloud.json.

Additional optional provenance is documented in ``DATASET_SPECS``.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import ipaddress
import json
import os
import tempfile
import time
from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import httpx

from .base import (
    CLASS_CONFIRMED_TOR,
    CLASS_HOSTING,
    CLASS_MOBILE,
    CLASS_PROBABLE_PROXY,
    EVIDENCE_BEHAVIORAL,
    EVIDENCE_FEED,
    EVIDENCE_ASN_INFERENCE,
    Evidence,
    IPProvider,
    ProviderResult,
    STATUS_INVALID_INPUT,
    STATUS_OK,
    utc_now,
)
from .iputil import is_public_ip, normalize_ip

DATA_DIR = Path(__file__).parent / "data"
USER_AGENT = "CTA-Verification-Intel-Updater/1.0"


# ---------------------------------------------------------------------------
# Efficient merged-interval CIDR set
# ---------------------------------------------------------------------------


class CIDRSet:
    """Fast membership check for IPv4 and IPv6 CIDR ranges."""

    def __init__(self) -> None:
        self._v4_starts: list[int] = []
        self._v4_ends: list[int] = []
        self._v6_starts: list[int] = []
        self._v6_ends: list[int] = []
        self.count = 0
        self.invalid_lines = 0

    @classmethod
    def from_text(cls, text: str, *, allow_addresses: bool = True) -> "CIDRSet":
        v4: list[tuple[int, int]] = []
        v6: list[tuple[int, int]] = []
        invalid = 0
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            token = line.split()[0]
            try:
                if "/" in token:
                    net = ipaddress.ip_network(token, strict=False)
                    start, end = int(net.network_address), int(net.broadcast_address)
                    target = v4 if net.version == 4 else v6
                    target.append((start, end))
                elif allow_addresses:
                    ip = ipaddress.ip_address(token)
                    value = int(ip)
                    target = v4 if ip.version == 4 else v6
                    target.append((value, value))
                else:
                    invalid += 1
            except ValueError:
                invalid += 1
        obj = cls()
        obj.invalid_lines = invalid
        obj._v4_starts, obj._v4_ends = _merge(v4)
        obj._v6_starts, obj._v6_ends = _merge(v6)
        obj.count = len(obj._v4_starts) + len(obj._v6_starts)
        return obj

    @classmethod
    def from_networks(cls, networks: set[str]) -> "CIDRSet":
        return cls.from_text("\n".join(sorted(networks)), allow_addresses=True)

    def __contains__(self, raw_ip: str) -> bool:
        try:
            ip = ipaddress.ip_address(raw_ip.strip())
        except ValueError:
            return False
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        n = int(ip)
        if ip.version == 4:
            idx = bisect_right(self._v4_starts, n) - 1
            return idx >= 0 and n <= self._v4_ends[idx]
        idx = bisect_right(self._v6_starts, n) - 1
        return idx >= 0 and n <= self._v6_ends[idx]

    def __len__(self) -> int:
        return self.count


def _merge(intervals: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
    if not intervals:
        return [], []
    intervals.sort()
    starts: list[int] = []
    ends: list[int] = []
    cur_s, cur_e = intervals[0]
    for s, e in intervals[1:]:
        if s <= cur_e + 1:
            if e > cur_e:
                cur_e = e
        else:
            starts.append(cur_s)
            ends.append(cur_e)
            cur_s, cur_e = s, e
    starts.append(cur_s)
    ends.append(cur_e)
    return starts, ends


# ---------------------------------------------------------------------------
# Dataset specs and validation
# ---------------------------------------------------------------------------


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", errors="strict")


def parse_tor_exit_list(raw: bytes) -> set[str]:
    """Official Tor bulk exit list: one IPv4 or IPv6 address per line."""
    text = _decode(raw)
    entries: set[str] = set()
    bad = 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            ip = ipaddress.ip_address(line)
        except ValueError:
            bad += 1
            continue
        if not ip.is_global:
            bad += 1
            continue
        entries.add(str(ip))
    if bad:
        raise ValueError(f"tor exit list contains {bad} malformed entries")
    return entries


def parse_cidr_text_list(raw: bytes) -> set[str]:
    text = _decode(raw)
    entries: set[str] = set()
    bad = 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            net = ipaddress.ip_network(line.split()[0], strict=False)
        except ValueError:
            bad += 1
            continue
        entries.add(str(net))
    if bad:
        raise ValueError(f"CIDR list contains {bad} malformed entries")
    return entries


def parse_aws_ranges(raw: bytes) -> set[str]:
    data = json.loads(_decode(raw))
    if not isinstance(data, dict):
        raise ValueError("AWS range file is not an object")
    entries: set[str] = set()
    for key in ("prefixes", "ipv6_prefixes"):
        items = data.get(key)
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            value = item.get("ip_prefix") or item.get("ipv6_prefix")
            if not value:
                continue
            try:
                entries.add(str(ipaddress.ip_network(str(value), strict=False)))
            except ValueError:
                continue
    if not entries:
        raise ValueError("AWS range file has no valid prefixes")
    return entries


def parse_gcp_ranges(raw: bytes) -> set[str]:
    data = json.loads(_decode(raw))
    if not isinstance(data, dict):
        raise ValueError("Google Cloud range file is not an object")
    entries: set[str] = set()
    prefixes = data.get("prefixes")
    if not isinstance(prefixes, list):
        raise ValueError("Google Cloud range file has no prefixes")
    for item in prefixes:
        if not isinstance(item, dict):
            continue
        value = item.get("ipv4Prefix") or item.get("ipv6Prefix")
        if not value:
            continue
        try:
            entries.add(str(ipaddress.ip_network(str(value), strict=False)))
        except ValueError:
            continue
    if not entries:
        raise ValueError("Google Cloud range file has no valid prefixes")
    return entries


@dataclass(frozen=True)
class DatasetSpec:
    name: str
    filename: str
    url: str
    parser: Callable[[bytes], set[str]]
    min_entries: int
    max_age_hours: float
    expire_after_hours: float
    attribution: str
    license: str
    allow_addresses: bool = False
    extra_urls: tuple[tuple[str, Callable[[bytes], set[str]]], ...] = ()
    stored_parser: Callable[[bytes], set[str]] | None = None


DATASET_SPECS: dict[str, DatasetSpec] = {
    "tor": DatasetSpec(
        name="tor",
        filename="tor_exits.txt",
        url="https://check.torproject.org/torbulkexitlist",
        parser=parse_tor_exit_list,
        min_entries=500,
        max_age_hours=48.0,
        expire_after_hours=168.0,
        attribution="Tor Project exit relay list (check.torproject.org)",
        license="Public Tor Project data; see https://www.torproject.org",
        allow_addresses=True,
    ),
    "hosting": DatasetSpec(
        name="hosting",
        filename="hosting_cidrs.txt",
        url="https://ip-ranges.amazonaws.com/ip-ranges.json",
        parser=parse_aws_ranges,
        min_entries=500,
        max_age_hours=168.0,
        expire_after_hours=720.0,
        attribution="Curated hosting ranges + Amazon AWS public IP ranges + Google Cloud public IP ranges + Microsoft Azure published tags",
        license="Provider-published public network ranges; see each provider's terms",
        allow_addresses=False,
        extra_urls=(("https://www.gstatic.com/ipranges/cloud.json", parse_gcp_ranges),),
        stored_parser=parse_cidr_text_list,
    ),
}

# NOTE on additional threat feeds:
# FireHOL and Spamhaus DROP/EDROP were evaluated. They are malicious-host /
# abuse reputation feeds, not VPN/proxy/Tor detection lists. Using them for a
# mandatory prohibited-connection rejection would create false positives and
# Spamhaus DROP has its own usage terms. They are therefore not integrated as
# prohibition signals. The dataset manager accepts additional specs without
# changing the verification engine.


@dataclass
class DatasetHealth:
    name: str
    loaded: bool = False
    entries: int = 0
    invalid_lines: int = 0
    source: str = ""
    attribution: str = ""
    license: str = ""
    loaded_from: str = ""
    last_success: dt.datetime | None = None
    last_attempt: dt.datetime | None = None
    last_error: str = ""
    update_failures: int = 0

    def freshness(self, now: dt.datetime | None = None) -> str:
        if not self.last_success:
            return "unknown"
        spec = DATASET_SPECS.get(self.name)
        if not spec:
            return "unknown"
        now = now or utc_now()
        age_hours = max(0.0, (now - self.last_success).total_seconds() / 3600.0)
        if age_hours > spec.expire_after_hours:
            return "expired"
        if age_hours > spec.max_age_hours:
            return "stale"
        return "fresh"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "loaded": self.loaded,
            "entries": self.entries,
            "invalid_lines": self.invalid_lines,
            "source": self.source,
            "attribution": self.attribution,
            "license": self.license,
            "loaded_from": self.loaded_from,
            "last_success": self.last_success.isoformat(timespec="seconds") if self.last_success else None,
            "last_attempt": self.last_attempt.isoformat(timespec="seconds") if self.last_attempt else None,
            "last_error": self.last_error[:200],
            "update_failures": self.update_failures,
            "freshness": self.freshness(),
            "stale": self.freshness() == "stale",
            "expired": self.freshness() == "expired",
        }


@dataclass
class LoadedDataset:
    name: str
    cidr_set: CIDRSet
    health: DatasetHealth


class DatasetManager:
    """Loads bundled or cached datasets and updates them safely."""

    def __init__(self, data_dir: Path | None = None, cache_dir: str | Path | None = None) -> None:
        self.data_dir = Path(data_dir or DATA_DIR)
        self.cache_dir: Path | None = Path(cache_dir) if cache_dir else None
        self._datasets: dict[str, LoadedDataset] = {}
        self._lock = asyncio.Lock()
        self._refresh_task: asyncio.Task | None = None

    def _meta_path(self, directory: Path, spec: DatasetSpec) -> Path:
        return directory / f"{spec.name}.meta.json"

    def _read_meta(self, directory: Path, spec: DatasetSpec) -> dict[str, Any]:
        try:
            data = json.loads(self._meta_path(directory, spec).read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _write_meta(self, directory: Path, spec: DatasetSpec, count: int, sha256: str) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        meta = {
            "name": spec.name,
            "source": spec.url,
            "attribution": spec.attribution,
            "license": spec.license,
            "entries": count,
            "sha256": sha256,
            "last_success": utc_now().isoformat(timespec="seconds"),
        }
        self._meta_path(directory, spec).write_text(json.dumps(meta, indent=2), encoding="utf-8")

    def _load_candidate(self, spec: DatasetSpec, directory: Path, origin: str) -> LoadedDataset | None:
        path = directory / spec.filename
        if not path.exists():
            return None
        try:
            raw = path.read_bytes()
            parser = spec.stored_parser or spec.parser
            entries = parser(raw)
        except Exception as exc:
            return LoadedDataset(
                name=spec.name,
                cidr_set=CIDRSet(),
                health=DatasetHealth(
                    name=spec.name,
                    loaded=False,
                    source=spec.url,
                    attribution=spec.attribution,
                    license=spec.license,
                    loaded_from=origin,
                    last_error=f"corrupt dataset: {type(exc).__name__}",
                ),
            )
        if len(entries) < spec.min_entries:
            return LoadedDataset(
                name=spec.name,
                cidr_set=CIDRSet(),
                health=DatasetHealth(
                    name=spec.name,
                    loaded=False,
                    source=spec.url,
                    attribution=spec.attribution,
                    license=spec.license,
                    loaded_from=origin,
                    last_error=f"dataset has only {len(entries)} entries (minimum {spec.min_entries})",
                ),
            )
        cidr_set = CIDRSet.from_networks(entries)
        meta = self._read_meta(directory, spec)
        last_success: dt.datetime | None = None
        if meta.get("last_success"):
            try:
                parsed = dt.datetime.fromisoformat(str(meta["last_success"]).replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=dt.timezone.utc)
                last_success = parsed
            except ValueError:
                last_success = None
        if last_success is None:
            last_success = dt.datetime.fromtimestamp(path.stat().st_mtime, dt.timezone.utc)
        health = DatasetHealth(
            name=spec.name,
            loaded=True,
            entries=len(cidr_set),
            invalid_lines=cidr_set.invalid_lines,
            source=str(meta.get("source") or spec.url),
            attribution=str(meta.get("attribution") or spec.attribution),
            license=str(meta.get("license") or spec.license),
            loaded_from=origin,
            last_success=last_success,
        )
        return LoadedDataset(name=spec.name, cidr_set=cidr_set, health=health)

    def _candidate_dirs(self) -> list[tuple[Path, str]]:
        dirs: list[tuple[Path, str]] = []
        if self.cache_dir is not None:
            dirs.append((self.cache_dir, "cache"))
        dirs.append((self.data_dir, "bundle"))
        return dirs

    def load(self, force: bool = False) -> dict[str, LoadedDataset]:
        if self._datasets and not force:
            return self._datasets
        loaded: dict[str, LoadedDataset] = {}
        for name, spec in DATASET_SPECS.items():
            best: LoadedDataset | None = None
            for directory, origin in self._candidate_dirs():
                candidate = self._load_candidate(spec, directory, origin)
                if candidate is None:
                    continue
                if best is None:
                    best = candidate
                    continue
                # Prefer a valid, newer dataset over an older/corrupt one.
                if candidate.health.loaded and best.health.loaded:
                    c_time = candidate.health.last_success or dt.datetime.min.replace(tzinfo=dt.timezone.utc)
                    b_time = best.health.last_success or dt.datetime.min.replace(tzinfo=dt.timezone.utc)
                    if c_time > b_time:
                        best = candidate
                elif candidate.health.loaded and not best.health.loaded:
                    best = candidate
            if best is None:
                best = LoadedDataset(
                    name=name,
                    cidr_set=CIDRSet(),
                    health=DatasetHealth(
                        name=name,
                        loaded=False,
                        source=spec.url,
                        attribution=spec.attribution,
                        license=spec.license,
                        last_error="dataset not found",
                    ),
                )
            # Keep last known good metadata on a failed update.
            loaded[name] = best
        self._datasets = loaded
        return self._datasets

    def get(self, name: str) -> LoadedDataset:
        return self.load()[name]

    def health(self) -> dict[str, Any]:
        return {name: dataset.health.to_dict() for name, dataset in self.load().items()}

    def is_match(self, name: str, raw_ip: str) -> tuple[bool, str]:
        """Return (match, freshness). Expired datasets never produce a match."""
        dataset = self.get(name)
        freshness = dataset.health.freshness()
        if not dataset.health.loaded or freshness == "expired":
            return False, freshness
        try:
            return raw_ip in dataset.cidr_set, freshness
        except Exception:
            return False, freshness

    def _atomic_write(self, directory: Path, spec: DatasetSpec, content: str) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{spec.filename}.", dir=str(directory))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
            os.replace(tmp_name, directory / spec.filename)
        finally:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass

    async def refresh_one(self, name: str, *, timeout: float = 20.0) -> bool:
        spec = DATASET_SPECS[name]
        current = self.load()[name]
        health = current.health
        health.last_attempt = utc_now()
        try:
            async with httpx.AsyncClient(
                timeout=timeout, follow_redirects=False, headers={"User-Agent": USER_AGENT}
            ) as client:
                response = await client.get(spec.url)
                if response.status_code != 200:
                    raise ValueError(f"download returned HTTP {response.status_code}")
                entries = spec.parser(response.content)
                for extra_url, parser in spec.extra_urls:
                    extra_resp = await client.get(extra_url)
                    if extra_resp.status_code != 200:
                        raise ValueError(f"extra download returned HTTP {extra_resp.status_code}")
                    entries |= parser(extra_resp.content)
        except Exception as exc:
            health.last_error = f"update failed: {type(exc).__name__}"
            health.update_failures += 1
            # Keep the last known good dataset untouched.
            return False

        entries = {entry for entry in entries if entry}
        if len(entries) < spec.min_entries:
            health.last_error = f"update rejected: only {len(entries)} entries"
            health.update_failures += 1
            return False
        ordered = sorted(entries, key=lambda value: _cidr_sort_key(value))
        content = "\n".join(ordered) + "\n"
        cidr_set = CIDRSet.from_networks(entries)
        if len(cidr_set) == 0:
            health.last_error = "update rejected: no valid CIDR entries"
            health.update_failures += 1
            return False
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        target_dir = self.cache_dir or self.data_dir
        try:
            async with self._lock:
                self._atomic_write(target_dir, spec, content)
                self._write_meta(target_dir, spec, len(cidr_set), digest)
        except Exception as exc:
            health.last_error = f"update could not be stored: {type(exc).__name__}"
            health.update_failures += 1
            # The validated dataset is still usable in memory.
        now = utc_now()
        self._datasets[name] = LoadedDataset(
            name=name,
            cidr_set=cidr_set,
            health=DatasetHealth(
                name=name,
                loaded=True,
                entries=len(cidr_set),
                source=spec.url,
                attribution=spec.attribution,
                license=spec.license,
                loaded_from="download",
                last_success=now,
                last_attempt=health.last_attempt,
                last_error="",
                update_failures=health.update_failures,
            ),
        )
        return True

    async def refresh_all(self, *, timeout: float = 20.0) -> dict[str, bool]:
        results: dict[str, bool] = {}
        for name in DATASET_SPECS:
            results[name] = await self.refresh_one(name, timeout=timeout)
        return results

    async def start_background_refresh(self, interval_seconds: float, *, timeout: float = 20.0) -> None:
        if self._refresh_task is not None and not self._refresh_task.done():
            return

        async def _loop() -> None:
            while True:
                try:
                    await self.refresh_all(timeout=timeout)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    pass
                await asyncio.sleep(max(60.0, interval_seconds))

        self._refresh_task = asyncio.create_task(_loop())

    async def stop_background_refresh(self) -> None:
        task = self._refresh_task
        self._refresh_task = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass

    def write_bundle(self, name: str, entries: set[str]) -> None:
        """Used by scripts/update_intel.py to refresh bundled files."""
        spec = DATASET_SPECS[name]
        ordered = sorted(entries, key=lambda value: _cidr_sort_key(value))
        content = "\n".join(ordered) + "\n"
        self._atomic_write(self.data_dir, spec, content)
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        self._write_meta(self.data_dir, spec, len(entries), digest)
        self.load(force=True)


def _cidr_sort_key(value: str) -> tuple[int, int, int]:
    try:
        if "/" in value:
            net = ipaddress.ip_network(value, strict=False)
            return (net.version, int(net.network_address), net.prefixlen)
        ip = ipaddress.ip_address(value)
        return (ip.version, int(ip), 128 if ip.version == 6 else 32)
    except ValueError:
        return (99, 0, 0)


_manager: DatasetManager | None = None
_manager_key: tuple[str, str] | None = None


def get_dataset_manager(cache_dir: str | Path | None = None) -> DatasetManager:
    global _manager, _manager_key
    resolved_cache = str(cache_dir or os.getenv("INTEL_CACHE_DIR", "") or "")
    key = (str(DATA_DIR), resolved_cache)
    if _manager is None or _manager_key != key:
        _manager = DatasetManager(DATA_DIR, resolved_cache or None)
        _manager_key = key
    return _manager


def reset_dataset_manager() -> None:
    global _manager, _manager_key
    _manager = None
    _manager_key = None


# Backwards-compatible helpers used by earlier modules/tests.
def is_hosting(ip: str) -> bool:
    match, freshness = get_dataset_manager().is_match("hosting", ip)
    return match and freshness != "expired"


def is_tor(ip: str) -> bool:
    match, freshness = get_dataset_manager().is_match("tor", ip)
    return match and freshness != "expired"


class LocalProvider(IPProvider):
    """Bundled managed datasets plus optional free ip-api.com lookup."""

    name = "local"
    dataset_family = "local"

    def __init__(
        self,
        enable_free_geo: bool = True,
        timeout: float = 3.0,
        *,
        cache_dir: str | None = None,
        api_base: str = "http://ip-api.com",
        cache_ttl: float = 3600.0,
        retries: int = 1,
    ) -> None:
        self.enable_free_geo = enable_free_geo
        self.timeout = timeout
        self.api_base = api_base.rstrip("/")
        self._cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._cache_ttl = cache_ttl
        self._retries = max(0, retries)
        self._client: httpx.AsyncClient | None = None
        self.manager = get_dataset_manager(cache_dir)
        self.manager.load()
        self._geo_health = {"status": "unknown", "last_error": "", "last_success": None}

    def _http(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.timeout, connect=min(2.0, self.timeout)),
                follow_redirects=False,
                headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
                limits=httpx.Limits(max_connections=10, max_keepalive_connections=5),
            )
        return self._client

    async def close(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
        self._client = None

    def health(self) -> dict[str, Any]:
        return {
            "provider": self.name,
            "dataset_family": self.dataset_family,
            "status": "ok" if any(d.health.loaded for d in self.manager.load().values()) else "unavailable",
            "geo_lookup": self._geo_health,
            "datasets": self.manager.health(),
        }

    def lookup_result(self, ip: str, context: dict[str, Any] | None = None) -> Any:
        async def _run() -> ProviderResult:
            try:
                canonical = normalize_ip(ip)
            except ValueError:
                return self.invalid_result(str(ip)[:64], "invalid address")
            if not is_public_ip(canonical):
                return self.invalid_result(canonical, "non-public address")
            return await self._assess_public(canonical, context or {})

        return _run()

    @staticmethod
    def invalid_result(ip: str, reason: str) -> ProviderResult:
        return ProviderResult(
            provider="local",
            dataset_family="local",
            status=STATUS_INVALID_INPUT,
            error=reason,
            privacy_available=False,
        )

    async def _assess_public(self, ip: str, context: dict[str, Any]) -> ProviderResult:
        now = utc_now()
        evidence: list[Evidence] = []
        datasets_health: dict[str, dict[str, Any]] = {}
        tor_match, tor_freshness = self.manager.is_match("tor", ip)
        hosting_match, hosting_freshness = self.manager.is_match("hosting", ip)
        datasets_health["tor"] = self.manager.get("tor").health.to_dict()
        datasets_health["hosting"] = self.manager.get("hosting").health.to_dict()
        if tor_match and tor_freshness in ("fresh", "stale"):
            confidence = 0.99 if tor_freshness == "fresh" else 0.85
            evidence.append(
                Evidence(
                    category=CLASS_CONFIRMED_TOR,
                    source="tor-exit-list",
                    provider_family="local-tor",
                    confidence=confidence,
                    reliability=0.99,
                    freshness=tor_freshness,
                    evidence_type=EVIDENCE_FEED,
                    detail="Address is in the Tor Project exit relay list",
                    observed_at=now,
                )
            )
        if hosting_match and hosting_freshness in ("fresh", "stale"):
            confidence = 0.85 if hosting_freshness == "fresh" else 0.7
            evidence.append(
                Evidence(
                    category=CLASS_HOSTING,
                    source="local-hosting-ranges",
                    provider_family="local-hosting",
                    confidence=confidence,
                    reliability=0.8,
                    freshness=hosting_freshness,
                    evidence_type=EVIDENCE_FEED,
                    detail="Address is in a published hosting/cloud network range",
                    observed_at=now,
                )
            )

        geo: dict[str, Any] | None = None
        geo_status = "disabled"
        if self.enable_free_geo:
            geo = await self._free_lookup(ip)
            if geo is not None:
                geo_status = "ok"
            else:
                geo_status = "unavailable"

        asn_org = ""
        asn = ""
        country = ""
        city = ""
        timezone = ""
        isp = ""
        connection_type = ""
        # ip-api's free endpoint has no authoritative VPN/Tor classification, so
        # vpn, proxy and tor stay unknown. A free proxy hint is only probable
        # evidence and never a mandatory rejection or a clean confirmation.
        vpn: bool | None = None
        proxy: bool | None = None
        tor: bool | None = (
            True
            if tor_match and tor_freshness in ("fresh", "stale")
            else (False if tor_freshness in ("fresh", "stale") else None)
        )
        hosting: bool | None = (
            True
            if hosting_match and hosting_freshness in ("fresh", "stale")
            else (False if hosting_freshness in ("fresh", "stale") else None)
        )
        mobile: bool | None = None
        privacy_available = False
        if geo is not None:
            country = str(geo.get("countryCode") or "").upper()[:2]
            city = str(geo.get("city") or "")[:80]
            as_text = str(geo.get("as") or "")
            asn_token, _, as_name = as_text.partition(" ")
            asn = asn_token if asn_token.upper().startswith("AS") else ""
            asn_org = as_name or as_text
            isp = str(geo.get("isp") or asn_org)[:120]
            timezone = str(geo.get("timezone") or "")[:80]
            proxy_hint = bool(geo.get("proxy")) if "proxy" in geo else None
            hosting_flag = bool(geo.get("hosting")) if "hosting" in geo else None
            mobile = bool(geo.get("mobile")) if "mobile" in geo else None
            if mobile:
                connection_type = "mobile"
            if hosting_flag is not None:
                hosting = bool(hosting or hosting_flag)
            # The local provider is never enough to confirm a connection clean.
            privacy_available = False
            if proxy_hint:
                evidence.append(
                    Evidence(
                        category=CLASS_PROBABLE_PROXY,
                        source="ip-api",
                        provider_family="ip-api:free",
                        confidence=0.5,
                        reliability=0.5,
                        freshness="fresh",
                        evidence_type=EVIDENCE_BEHAVIORAL,
                        detail="ip-api free proxy hint (needs review, not a strict rejection)",
                        observed_at=now,
                    )
                )
            if hosting_flag:
                evidence.append(
                    Evidence(
                        category=CLASS_HOSTING,
                        source="ip-api",
                        provider_family="ip-api",
                        confidence=0.6,
                        reliability=0.6,
                        freshness="fresh",
                        evidence_type=EVIDENCE_ASN_INFERENCE,
                        detail="ip-api hosting flag",
                        observed_at=now,
                    )
                )
            if mobile:
                evidence.append(
                    Evidence(
                        category=CLASS_MOBILE,
                        source="ip-api",
                        provider_family="ip-api",
                        confidence=0.65,
                        reliability=0.6,
                        freshness="fresh",
                        evidence_type=EVIDENCE_ASN_INFERENCE,
                        detail="ip-api mobile flag",
                        observed_at=now,
                    )
                )
        if tor_freshness == "expired":
            tor = None
        if hosting_freshness == "expired":
            hosting = None
        status = STATUS_OK
        extra = {
            "geo_status": geo_status,
            "datasets": datasets_health,
            "local_only": True,
        }
        result = ProviderResult(
            provider="local",
            dataset_family="local",
            status=status,
            queried_at=now,
            vpn=vpn,
            proxy=proxy,
            tor=tor,
            hosting=hosting,
            residential_proxy=None,
            mobile_carrier=mobile,
            asn=asn,
            asn_org=asn_org,
            isp=isp,
            connection_type=connection_type,
            country=country,
            city=city,
            timezone=timezone,
            privacy_available=privacy_available,
            evidence=evidence,
            extra=extra,
        )
        return result

    async def _free_lookup(self, ip: str) -> dict[str, Any] | None:
        now = time.monotonic()
        cached = self._cache.get(ip)
        if cached and cached[0] > now:
            return cached[1]
        fields = "status,countryCode,city,as,isp,timezone,proxy,hosting,mobile"
        url = f"{self.api_base}/json/{ip}"
        last_error = ""
        for attempt in range(self._retries + 1):
            try:
                resp = await self._http().get(url, params={"fields": fields})
                if resp.status_code != 200:
                    last_error = f"HTTP {resp.status_code}"
                    if resp.status_code in (429, 500, 502, 503, 504) and attempt < self._retries:
                        await asyncio.sleep(0.2 * (attempt + 1))
                        continue
                    break
                data = resp.json()
                if not isinstance(data, dict) or data.get("status") != "success":
                    last_error = "lookup status not success"
                    break
                clean = {
                    key: data.get(key)
                    for key in ("countryCode", "city", "as", "isp", "timezone", "proxy", "hosting", "mobile")
                    if key in data
                }
                self._cache[ip] = (now + self._cache_ttl, clean)
                if len(self._cache) > 2048:
                    self._cache = {k: v for k, v in self._cache.items() if v[0] > now}
                self._geo_health = {
                    "status": "ok",
                    "last_error": "",
                    "last_success": utc_now().isoformat(timespec="seconds"),
                }
                return clean
            except Exception as exc:
                last_error = type(exc).__name__
                if attempt < self._retries:
                    await asyncio.sleep(0.2 * (attempt + 1))
                    continue
                break
        self._geo_health = {
            "status": "unavailable",
            "last_error": last_error[:120],
            "last_success": self._geo_health.get("last_success"),
        }
        return None

    async def lookup(self, ip: str, context: dict[str, Any] | None = None) -> Any:
        """Legacy lookup(ip) -> IPInfo interface."""
        result = await self.lookup_result(ip, context)
        return result.to_ipinfo()

    async def refresh(self, *, timeout: float = 20.0) -> dict[str, bool]:
        return await self.manager.refresh_all(timeout=timeout)
