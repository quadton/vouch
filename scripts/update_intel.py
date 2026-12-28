#!/usr/bin/env python3
"""Refresh the bundled intel files in vouch/intel/data/.

Managed datasets (validated, deduplicated, last-known-good fallback):
  tor_exits.txt        Tor Project exit relays (IPv4 and IPv6 when published)
  hosting_cidrs.txt    Curated hosting ranges + Amazon AWS + Google Cloud ranges
  timezone_countries.json  IANA timezone -> ISO country codes (tzdb zone.tab)

Dataset metadata is written to tor.meta.json and hosting.meta.json.
A failed or malformed download never replaces a valid local file.

Run from the project root:  python scripts/update_intel.py
"""
from __future__ import annotations

import asyncio
import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vouch.intel.local import DATA_DIR, DatasetManager  # noqa: E402


def build_timezones() -> None:
    mapping: dict[str, list[str]] = {}
    candidates = [
        "/usr/share/zoneinfo/zone1970.tab",
        "/usr/share/zoneinfo/zone.tab",
    ]
    for path in candidates:
        p = Path(path)
        if p.exists():
            for line in p.read_text(encoding="utf-8").splitlines():
                if not line or line.startswith("#"):
                    continue
                parts = line.split("\t")
                if len(parts) < 3:
                    continue
                countries = parts[0].split(",")
                tz = parts[2].strip()
                bucket = set(mapping.get(tz, [])) | {c.upper() for c in countries}
                mapping[tz] = sorted(bucket)
            break
    if not mapping:
        try:
            req = urllib.request.Request(
                "https://raw.githubusercontent.com/eggert/tz/main/zone1970.tab",
                headers={"User-Agent": "CTA-Verification-Intel-Updater/1.0"},
            )
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw = resp.read()
            for line in raw.decode().splitlines():
                if not line or line.startswith("#"):
                    continue
                parts = line.split("\t")
                if len(parts) >= 3:
                    mapping[parts[2].strip()] = sorted(set(parts[0].split(",")))
        except Exception as exc:
            print(f"  timezone download failed: {exc}", file=sys.stderr)
    mapping.setdefault("UTC", ["*"])
    mapping.setdefault("Etc/UTC", ["*"])
    mapping.setdefault("Etc/GMT", ["*"])
    (DATA_DIR / "timezone_countries.json").write_text(json.dumps(mapping, sort_keys=True), encoding="utf-8")
    print(f"timezone_countries.json: {len(mapping)} zones")


async def refresh_datasets() -> int:
    manager = DatasetManager(DATA_DIR, None)
    manager.load()
    results = await manager.refresh_all(timeout=25.0)
    for name, ok in results.items():
        health = manager.health()[name]
        state = "updated" if ok else "kept last known good"
        print(f"{name}: {state} ({health['entries']} entries, error={health['last_error'] or 'none'})")
    return 0 if all(results.values()) else 1


if __name__ == "__main__":
    build_timezones()
    raise SystemExit(asyncio.run(refresh_datasets()))
