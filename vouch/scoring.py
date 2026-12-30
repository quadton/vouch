"""Weighted scoring engine.

Pure functions, no I/O. Every signal adds points. The total decides the verdict:
  0-24  pass
  25-54 mod review
  55+   block
Clean percentage = 100 - points, clamped to 0..100.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

# Signal keys (stable; stored in guild settings JSON and audit logs)
IP_MATCH_BANNED = "ip_match_banned"
FINGERPRINT_MATCH_BANNED = "fingerprint_match_banned"
SUBNET_MATCH_BANNED = "subnet_match_banned"
IP_MATCH_VERIFIED = "ip_match_verified"
FINGERPRINT_MATCH_VERIFIED = "fingerprint_match_verified"
SUBNET_MATCH_VERIFIED = "subnet_match_verified"
IP_MATCH_PENDING = "ip_match_pending"
FINGERPRINT_MATCH_PENDING = "fingerprint_match_pending"
NAME_SIMILARITY_BANNED = "name_similarity_banned"
IP_TOR = "ip_tor"
IP_PROXY = "ip_proxy"
IP_VPN = "ip_vpn"
IP_HOSTING = "ip_hosting"
IP_MULTI_ACCOUNT = "ip_multi_account"
ACCOUNT_AGE_LT_7D = "account_age_lt_7d"
ACCOUNT_AGE_LT_30D = "account_age_lt_30d"
DEFAULT_AVATAR = "default_avatar"
JOIN_BURST_INVITE = "join_burst_invite"
TIMEZONE_MISMATCH = "timezone_mismatch"

DEFAULT_WEIGHTS: dict[str, int] = {
    IP_MATCH_BANNED: 60,
    FINGERPRINT_MATCH_BANNED: 45,
    SUBNET_MATCH_BANNED: 30,
    IP_MATCH_VERIFIED: 25,
    FINGERPRINT_MATCH_VERIFIED: 25,
    SUBNET_MATCH_VERIFIED: 10,
    IP_MATCH_PENDING: 20,
    FINGERPRINT_MATCH_PENDING: 25,
    NAME_SIMILARITY_BANNED: 20,
    IP_TOR: 50,
    IP_PROXY: 30,
    IP_VPN: 25,
    IP_HOSTING: 15,
    IP_MULTI_ACCOUNT: 25,
    ACCOUNT_AGE_LT_7D: 15,
    ACCOUNT_AGE_LT_30D: 8,
    DEFAULT_AVATAR: 10,
    JOIN_BURST_INVITE: 15,
    TIMEZONE_MISMATCH: 10,
}

SIGNAL_LABELS: dict[str, str] = {
    IP_MATCH_BANNED: "Network matches a banned account",
    FINGERPRINT_MATCH_BANNED: "Device matches a banned account",
    SUBNET_MATCH_BANNED: "Network range matches a banned account",
    IP_MATCH_VERIFIED: "Network matches a verified member",
    FINGERPRINT_MATCH_VERIFIED: "Device matches a verified member",
    SUBNET_MATCH_VERIFIED: "Network range matches a verified member",
    IP_MATCH_PENDING: "Network matches an account in review",
    FINGERPRINT_MATCH_PENDING: "Device matches an account in review",
    NAME_SIMILARITY_BANNED: "Name is very similar to a banned account",
    IP_TOR: "Connection uses Tor",
    IP_PROXY: "Connection uses a proxy",
    IP_VPN: "Connection uses a VPN",
    IP_HOSTING: "Connection is from a hosting network",
    IP_MULTI_ACCOUNT: "Many accounts connected from the same network recently",
    ACCOUNT_AGE_LT_7D: "Account is under 7 days old",
    ACCOUNT_AGE_LT_30D: "Account is under 30 days old",
    DEFAULT_AVATAR: "Account has the default avatar",
    JOIN_BURST_INVITE: "Join burst from the same invite",
    TIMEZONE_MISMATCH: "Browser timezone does not match connection location",
}

DEFAULT_REVIEW_AT = 25
DEFAULT_BLOCK_AT = 55

VERDICT_PASS = "pass"
VERDICT_REVIEW = "review"
VERDICT_BLOCK = "block"

# Confirmed VPN/proxy/Tor flags cause immediate rejection, regardless of score.
VPN_RETRY_FLAGS = frozenset({"tor", "proxy", "vpn"})
PROHIBITED_CONNECTION_FLAGS = VPN_RETRY_FLAGS


@dataclass
class SignalHit:
    key: str
    points: int
    label: str
    detail: str = ""


@dataclass
class ScoreResult:
    points: int
    clean_pct: int
    verdict: str
    hits: list[SignalHit] = field(default_factory=list)
    retryable_vpn: bool = False
    prohibited_network: bool = False
    prohibited_flags: list[str] = field(default_factory=list)

    @property
    def fired(self) -> list[str]:
        return [h.key for h in self.hits]


def clean_percentage(points: int) -> int:
    return max(0, min(100, 100 - int(points)))


def decide_verdict(points: int, review_at: int = DEFAULT_REVIEW_AT, block_at: int = DEFAULT_BLOCK_AT) -> str:
    if points >= block_at:
        return VERDICT_BLOCK
    if points >= review_at:
        return VERDICT_REVIEW
    return VERDICT_PASS


def merged_weights(overrides: dict[str, Any] | None) -> dict[str, int]:
    weights = dict(DEFAULT_WEIGHTS)
    if overrides:
        for key, value in overrides.items():
            if key in weights:
                try:
                    weights[key] = max(0, int(value))
                except (TypeError, ValueError):
                    continue
    return weights


# --------------------------------------------------------------------------
# Name similarity
# --------------------------------------------------------------------------

_LEET = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "9": "g",
        "@": "a",
        "$": "s",
        "|": "l",
        "€": "e",
        "£": "l",
    }
)


def normalize_name(name: str) -> str:
    """Lowercase, fold common leetspeak, keep only letters and digits."""
    s = (name or "").lower().translate(_LEET)
    return "".join(ch for ch in s if ch.isalnum())


def levenshtein_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        cur = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost))
        prev = cur
    return prev[-1]


def levenshtein_ratio(a: str, b: str) -> float:
    longest = max(len(a), len(b))
    if longest == 0:
        return 1.0
    return 1.0 - levenshtein_distance(a, b) / longest


def jaro_winkler(a: str, b: str) -> float:
    if a == b:
        return 1.0
    len_a, len_b = len(a), len(b)
    if len_a == 0 or len_b == 0:
        return 0.0
    match_dist = max(len_a, len_b) // 2 - 1
    if match_dist < 0:
        match_dist = 0
    a_match = [False] * len_a
    b_match = [False] * len_b
    matches = 0
    for i in range(len_a):
        start = max(0, i - match_dist)
        end = min(i + match_dist + 1, len_b)
        for j in range(start, end):
            if b_match[j] or a[i] != b[j]:
                continue
            a_match[i] = b_match[j] = True
            matches += 1
            break
    if matches == 0:
        return 0.0
    k = 0
    transpositions = 0
    for i in range(len_a):
        if not a_match[i]:
            continue
        while not b_match[k]:
            k += 1
        if a[i] != b[k]:
            transpositions += 1
        k += 1
    transpositions //= 2
    jaro = (matches / len_a + matches / len_b + (matches - transpositions) / matches) / 3.0
    prefix = 0
    for x, y in zip(a[:4], b[:4]):
        if x != y:
            break
        prefix += 1
    return jaro + prefix * 0.1 * (1.0 - jaro)


def name_similarity(a: str, b: str) -> float:
    """Similarity in 0..1 of two normalized names (max of Jaro-Winkler and Levenshtein ratio)."""
    na, nb = normalize_name(a), normalize_name(b)
    if not na or not nb:
        return 0.0
    return max(jaro_winkler(na, nb), levenshtein_ratio(na, nb))


def best_name_match(name: str, banned_names: Iterable[str], threshold: float = 0.85) -> tuple[float, str]:
    """Return (score, matched_name) for the closest banned name above threshold."""
    best_score, best_name = 0.0, ""
    for candidate in banned_names:
        score = name_similarity(name, candidate)
        if score > best_score:
            best_score, best_name = score, candidate
    if best_score > threshold:
        return best_score, best_name
    return 0.0, ""


# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------


@dataclass
class CheckContext:
    """Everything the scoring engine needs. Contains only hashes, never raw values."""

    ip_hash: str
    subnet_hash: str
    fingerprint_hash: str
    username: str
    account_age_days: float
    default_avatar: bool
    invite_code: str | None
    browser_timezone: str | None
    ip_timezone: str | None
    ip_country: str | None
    flags: set[str] = field(default_factory=set)  # tor, proxy, vpn, hosting
    banned_ip_match: bool = False
    banned_fingerprint_match: bool = False
    banned_subnet_match: bool = False
    verified_ip_match: bool = False
    verified_fingerprint_match: bool = False
    verified_subnet_match: bool = False
    ip_match_pending: bool = False
    fingerprint_match_pending: bool = False
    display_name: str = ""
    banned_names: list[str] = field(default_factory=list)
    recent_ip_accounts: int = 0
    recent_invite_joins: int = 0


def score_context(
    ctx: CheckContext,
    weights: dict[str, int] | None = None,
    review_at: int = DEFAULT_REVIEW_AT,
    block_at: int = DEFAULT_BLOCK_AT,
    *,
    ip_cluster_min: int = 3,
    join_burst_min: int = 5,
    name_threshold: float = 0.85,
) -> ScoreResult:
    w = merged_weights(weights)
    hits: list[SignalHit] = []

    def add(key: str, detail: str = "") -> None:
        pts = w.get(key, 0)
        if pts > 0:
            hits.append(SignalHit(key=key, points=pts, label=SIGNAL_LABELS.get(key, key), detail=detail))

    if ctx.banned_ip_match:
        add(IP_MATCH_BANNED, "exact network hash matches a banned alt")
    if ctx.banned_fingerprint_match:
        add(FINGERPRINT_MATCH_BANNED, "device hash matches a banned alt")
    if ctx.banned_subnet_match:
        add(SUBNET_MATCH_BANNED, "network range hash matches a banned alt")
    if ctx.verified_ip_match:
        add(IP_MATCH_VERIFIED, "exact network hash matches a verified member")
    if ctx.verified_fingerprint_match:
        add(FINGERPRINT_MATCH_VERIFIED, "device hash matches a verified member")
    if ctx.verified_subnet_match:
        add(SUBNET_MATCH_VERIFIED, "network range hash matches a verified member")
    if ctx.ip_match_pending:
        add(IP_MATCH_PENDING, "exact network hash matches an account in review")
    if ctx.fingerprint_match_pending:
        add(FINGERPRINT_MATCH_PENDING, "device hash matches an account in review")

    score = 0.0
    for candidate in (ctx.username, ctx.display_name):
        if not candidate:
            continue
        cand_score, _ = best_name_match(candidate, ctx.banned_names, threshold=name_threshold)
        if cand_score > score:
            score = cand_score
    if score > 0:
        add(NAME_SIMILARITY_BANNED, f"similarity {score:.2f} to banned name")

    if "tor" in ctx.flags:
        add(IP_TOR, "connection is listed as a Tor exit")
    if "proxy" in ctx.flags:
        add(IP_PROXY, "connection is listed as a proxy")
    if "vpn" in ctx.flags:
        add(IP_VPN, "connection is listed as a VPN")
    if "hosting" in ctx.flags:
        add(IP_HOSTING, "connection is from a hosting / datacenter range")

    if ctx.recent_ip_accounts >= ip_cluster_min:
        add(IP_MULTI_ACCOUNT, f"{ctx.recent_ip_accounts} accounts from this network within 15 minutes")

    age = max(0.0, float(ctx.account_age_days))
    if age < 7:
        add(ACCOUNT_AGE_LT_7D, f"account is {age:.1f} days old")
    elif age < 30:
        add(ACCOUNT_AGE_LT_30D, f"account is {age:.1f} days old")

    if ctx.default_avatar:
        add(DEFAULT_AVATAR, "default avatar")

    if ctx.recent_invite_joins >= join_burst_min:
        add(JOIN_BURST_INVITE, f"{ctx.recent_invite_joins} joins from the same invite")

    if timezone_mismatch(ctx.browser_timezone, ctx.ip_country, ctx.ip_timezone):
        add(TIMEZONE_MISMATCH, f"browser timezone {ctx.browser_timezone} vs connection location")

    points = sum(h.points for h in hits)
    prohibited_flags = sorted(set(ctx.flags) & PROHIBITED_CONNECTION_FLAGS)
    verdict = decide_verdict(points, review_at, block_at)
    if prohibited_flags:
        # Confirmed VPN, proxy or Tor connections are always rejected.
        verdict = VERDICT_BLOCK
    return ScoreResult(
        points=points,
        clean_pct=clean_percentage(points),
        verdict=verdict,
        hits=hits,
        retryable_vpn=False,
        prohibited_network=bool(prohibited_flags),
        prohibited_flags=prohibited_flags,
    )


# --------------------------------------------------------------------------
# Timezone vs IP country
# --------------------------------------------------------------------------


def timezone_mismatch(browser_tz: str | None, ip_country: str | None, ip_timezone: str | None) -> bool:
    """True when the browser timezone clearly does not belong to the IP country.

    Uses a bundled IANA timezone -> country map (generated from tzdb zone.tab).
    If the browser timezone is unknown, falls back to comparing the timezone
    name with the IP timezone reported by the geo provider.
    """
    if not browser_tz:
        return False
    browser_tz = browser_tz.strip()
    if ip_timezone and browser_tz == ip_timezone:
        return False
    countries = tz_countries(browser_tz)
    if countries:
        if not ip_country:
            return False
        return ip_country.upper() not in countries
    if ip_timezone:
        return browser_tz != ip_timezone
    return False


_TZ_MAP: dict[str, set[str]] | None = None


def _load_tz_map() -> dict[str, set[str]]:
    global _TZ_MAP
    if _TZ_MAP is not None:
        return _TZ_MAP
    import json
    from pathlib import Path

    path = Path(__file__).parent / "intel" / "data" / "timezone_countries.json"
    mapping: dict[str, set[str]] = {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        for tz, countries in raw.items():
            mapping[tz] = {c.upper() for c in countries}
    except Exception:
        mapping = {}
    _TZ_MAP = mapping
    return mapping


def tz_countries(tz: str) -> set[str]:
    mapping = _load_tz_map()
    if tz in mapping:
        return mapping[tz]
    # Some browsers report legacy aliases (e.g. Asia/Calcutta, US/Eastern).
    # Try a small alias table.
    alias = {
        "Asia/Calcutta": "Asia/Kolkata",
        "Asia/Katmandu": "Asia/Kathmandu",
        "Asia/Saigon": "Asia/Ho_Chi_Minh",
        "Asia/Rangoon": "Asia/Yangon",
        "Europe/Kiev": "Europe/Kyiv",
        "America/Buenos_Aires": "America/Argentina/Buenos_Aires",
        "US/Eastern": "America/New_York",
        "US/Central": "America/Chicago",
        "US/Mountain": "America/Denver",
        "US/Pacific": "America/Los_Angeles",
        "Etc/UTC": "UTC",
        "Etc/GMT": "UTC",
        "UTC": "UTC",
        "GMT": "UTC",
    }
    if tz in alias:
        return mapping.get(alias[tz], set())
    return set()
