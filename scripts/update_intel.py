#!/usr/bin/env python3
"""Refresh the bundled intel files in vouch/intel/data/.

Outputs:
  timezone_countries.json  IANA timezone -> list of ISO country codes (from tzdb zone.tab)
  hosting_cidrs.txt        datacenter / hosting IPv4+IPv6 ranges (curated + AWS public ranges)
  tor_exits.txt            Tor exit relay IPv4 addresses

Run from the project root:  python scripts/update_intel.py
The files are committed so the app works offline and without paid API keys.
"""
from __future__ import annotations

import ipaddress
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "vouch" / "intel" / "data"
DATA.mkdir(parents=True, exist_ok=True)

# Major hosting / cloud providers. Curated from published provider ranges.
CURATED_HOSTING = """
# Amazon AWS (selected large ranges; full list comes from ip-ranges.json when online)
3.0.0.0/15
13.32.0.0/15
18.160.0.0/15
52.0.0.0/11
54.64.0.0/11
# Google Cloud
34.64.0.0/10
35.184.0.0/13
35.192.0.0/12
35.208.0.0/12
35.224.0.0/12
35.240.0.0/13
# Microsoft Azure
20.0.0.0/8
40.64.0.0/10
# DigitalOcean
64.227.0.0/16
68.183.0.0/16
104.131.0.0/16
104.248.0.0/16
134.122.0.0/16
137.184.0.0/16
138.68.0.0/16
138.197.0.0/16
142.93.0.0/16
143.198.0.0/16
143.244.128.0/17
144.126.192.0/18
146.190.0.0/16
157.245.0.0/16
159.65.0.0/16
159.89.0.0/16
161.35.0.0/16
164.90.0.0/16
165.22.0.0/16
165.227.0.0/16
167.71.0.0/16
167.99.0.0/16
170.64.128.0/18
174.138.0.0/16
178.128.0.0/16
188.166.0.0/16
206.189.0.0/16
# Hetzner
5.9.0.0/16
5.75.128.0/17
49.12.0.0/16
65.108.0.0/16
78.46.0.0/15
88.99.0.0/16
88.198.0.0/16
95.216.0.0/16
116.202.0.0/16
135.181.0.0/16
136.243.0.0/16
138.201.0.0/16
144.76.0.0/16
157.90.0.0/16
167.235.0.0/16
176.9.0.0/16
188.40.0.0/16
195.201.0.0/16
# OVH
5.135.0.0/16
37.59.0.0/16
37.187.0.0/16
46.105.0.0/16
51.38.0.0/16
51.68.0.0/16
51.75.0.0/16
51.77.0.0/16
51.79.0.0/16
51.89.0.0/16
51.91.0.0/16
51.161.0.0/16
51.178.0.0/16
51.210.0.0/16
51.254.0.0/15
54.36.0.0/16
54.37.0.0/16
54.38.0.0/16
54.39.0.0/16
92.222.0.0/16
94.23.0.0/16
137.74.0.0/16
141.94.0.0/16
145.239.0.0/16
147.135.0.0/16
149.56.0.0/16
158.69.0.0/16
167.114.0.0/16
178.32.0.0/15
188.165.0.0/16
193.70.0.0/16
198.27.0.0/16
213.186.33.0/24
213.251.128.0/18
# Linode / Akamai Cloud
23.92.16.0/20
45.33.0.0/16
45.56.0.0/16
45.79.0.0/16
50.116.0.0/18
66.175.208.0/20
69.164.192.0/18
72.14.176.0/20
74.207.224.0/19
96.126.96.0/19
139.144.0.0/16
143.42.0.0/16
170.187.0.0/16
172.104.0.0/15
173.255.192.0/18
192.155.80.0/20
198.58.96.0/19
198.74.48.0/20
2600:3c00::/28
# Vultr (selected)
45.32.0.0/16
45.63.0.0/16
45.76.0.0/16
64.176.0.0/16
66.42.0.0/16
78.141.192.0/18
95.179.128.0/17
108.61.0.0/16
136.244.64.0/18
140.82.0.0/16
141.193.0.0/16
144.202.0.0/16
149.28.0.0/16
155.138.128.0/17
158.247.192.0/18
167.179.0.0/16
199.247.0.0/16
207.148.0.0/16
209.222.0.0/16
# Oracle Cloud
129.146.0.0/16
130.35.0.0/16
132.145.0.0/16
138.2.0.0/16
140.91.0.0/16
141.144.0.0/16
150.136.0.0/16
152.67.0.0/16
158.101.0.0/16
168.138.0.0/16
# Cloudflare WARP / Spectrum (shared egress used by many VPN users)
172.64.0.0/13
104.24.0.0/14
# Other hosting / VPS brands
5.161.0.0/16
5.189.128.0/17
5.230.0.0/16
23.94.0.0/16
23.106.224.0/19
31.24.0.0/16
31.220.0.0/16
37.27.0.0/16
38.54.0.0/16
43.224.0.0/16
45.8.0.0/16
45.83.220.0/22
45.142.128.0/17
62.210.0.0/16
64.62.128.0/17
74.63.192.0/18
82.165.0.0/16
85.10.192.0/18
89.117.0.0/16
91.107.192.0/18
94.130.0.0/16
103.75.188.0/22
104.194.128.0/17
107.172.0.0/16
107.189.0.0/16
116.203.0.0/16
128.140.0.0/17
130.61.0.0/16
138.199.0.0/16
142.132.128.0/17
146.59.0.0/16
148.251.0.0/16
152.53.0.0/16
157.173.96.0/19
162.55.0.0/16
164.132.0.0/16
172.105.0.0/16
173.212.192.0/18
188.34.128.0/17
195.154.0.0/16
212.47.224.0/19
217.160.0.0/16
"""


def fetch(url: str, timeout: int = 20) -> bytes | None:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Vouch-Intel-Updater/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except Exception as exc:  # offline is fine
        print(f"  skip {url}: {exc}", file=sys.stderr)
        return None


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
        raw = fetch("https://raw.githubusercontent.com/eggert/tz/main/zone1970.tab")
        if raw:
            for line in raw.decode().splitlines():
                if not line or line.startswith("#"):
                    continue
                parts = line.split("\t")
                if len(parts) >= 3:
                    mapping[parts[2].strip()] = sorted(set(parts[0].split(",")))
    # Common non-geographic zones
    mapping.setdefault("UTC", ["*"])
    mapping.setdefault("Etc/UTC", ["*"])
    mapping.setdefault("Etc/GMT", ["*"])
    (DATA / "timezone_countries.json").write_text(json.dumps(mapping, sort_keys=True), encoding="utf-8")
    print(f"timezone_countries.json: {len(mapping)} zones")


def _norm_cidr(text: str) -> str | None:
    try:
        net = ipaddress.ip_network(text.strip(), strict=False)
        return str(net)
    except ValueError:
        return None


def build_hosting() -> None:
    cidrs: set[str] = set()
    for line in CURATED_HOSTING.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        net = _norm_cidr(line)
        if net:
            cidrs.add(net)

    raw = fetch("https://ip-ranges.amazonaws.com/ip-ranges.json")
    if raw:
        try:
            data = json.loads(raw)
            for prefix in data.get("prefixes", []):
                net = _norm_cidr(prefix.get("ip_prefix", ""))
                if net:
                    cidrs.add(net)
            for prefix in data.get("ipv6_prefixes", []):
                net = _norm_cidr(prefix.get("ipv6_prefix", ""))
                if net:
                    cidrs.add(net)
        except Exception as exc:
            print(f"  AWS ranges parse failed: {exc}", file=sys.stderr)

    ordered = sorted(cidrs, key=lambda c: (ipaddress.ip_network(c).version, ipaddress.ip_network(c).network_address))
    (DATA / "hosting_cidrs.txt").write_text("\n".join(ordered) + "\n", encoding="utf-8")
    print(f"hosting_cidrs.txt: {len(ordered)} ranges")


def build_tor() -> None:
    exits: set[str] = set()
    raw = fetch("https://check.torproject.org/torbulkexitlist")
    if raw:
        for line in raw.decode(errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                ip = ipaddress.ip_address(line)
            except ValueError:
                continue
            exits.add(str(ip))
    existing = DATA / "tor_exits.txt"
    if not exits and existing.exists():
        print("tor_exits.txt: download failed, keeping existing snapshot")
        return
    existing.write_text("\n".join(sorted(exits)) + "\n", encoding="utf-8")
    print(f"tor_exits.txt: {len(exits)} exits")


if __name__ == "__main__":
    build_timezones()
    build_hosting()
    build_tor()
