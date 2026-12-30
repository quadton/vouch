"""Fingerprint signal taxonomy, validation, normalization and versioning.

The browser cannot read a universal hardware identifier. Signals are grouped
by category and given a reliability level. None of these values proves a
physical device; they are probabilistic inputs for weighted similarity.

Signal weight rationale
-----------------------
Each signal has ``base_weight`` and ``reliability``. The effective contribution
is ``base_weight * reliability`` (0..1 scale), multiplied by the common-value
factor when the value is standardized. The weights are calibrated so that:

* A shared uncommon device combination (screen + pixel ratio + hardware) can
  reach the moderate band, but never the strong band on its own.
* Anything a whole model or platform shares (UA fragments, screen resolution
  of common models, platform, language, common CPU/RAM, common GPU strings) is
  multiplied by ``common_factor`` and contributes almost nothing.
* Canvas and WebGL are low-reliability rendering signals. They are reduced
  again when privacy protections are detected and never identify a device.
* Contradictory stable signals subtract points; mutable signals (browser or
  OS version, language, timezone, orientation) do not contradict on change.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from typing import Any

from ..crypto import hmac_hash
from .models import FingerprintObservation, SignalValue

CURRENT_FINGERPRINT_VERSION = "3"
LEGACY_FINGERPRINT_VERSION = "1"
SUPPORTED_FINGERPRINT_VERSIONS = frozenset({"1", "2", "3"})
WEIGHTED_FINGERPRINT_VERSIONS = frozenset({"2", "3"})

MAX_PAYLOAD_BYTES = 8192
MAX_STRING_LENGTH = 256
MAX_SIGNAL_KEYS = 64

CATEGORY_BROWSER = "browser"
CATEGORY_DEVICE = "device"
CATEGORY_RENDERING = "rendering"
CATEGORY_NETWORK = "network"
CATEGORY_SESSION = "session"
SIGNAL_CATEGORIES = (
    CATEGORY_BROWSER,
    CATEGORY_DEVICE,
    CATEGORY_RENDERING,
    CATEGORY_NETWORK,
    CATEGORY_SESSION,
)

RELIABILITY_HIGH = "high"
RELIABILITY_MEDIUM = "medium"
RELIABILITY_LOW = "low"
RELIABILITY_VERY_LOW = "very_low"


@dataclass(frozen=True)
class SignalSpec:
    key: str
    category: str
    base_weight: float
    reliability: float
    reliability_level: str
    group: str
    mutable: bool = False
    privacy_sensitive: bool = False
    common_default: bool = False
    common_values: frozenset[str] = field(default_factory=frozenset)
    contradiction_penalty: float = 0.0

    def __post_init__(self) -> None:
        if self.category == CATEGORY_NETWORK:
            raise ValueError("Network signals are server-observed, not browser signals")


# Normalized values are lowercase strings. Values are validated and bounded
# before they reach this table.
_COMMON_BROWSER = frozenset({"chrome", "safari", "firefox", "edge", "opera", "other"})
_COMMON_OS = frozenset({"ios", "android", "windows", "macos", "linux", "chromeos", "other"})
_COMMON_PLATFORMS = frozenset(
    {
        "iphone",
        "ipad",
        "ipod",
        "macintel",
        "macppc",
        "win32",
        "win64",
        "windows",
        "linux x86_64",
        "linux aarch64",
        "linux i686",
        "android",
        "other",
    }
)
_COMMON_DEVICE_CLASSES = frozenset({"mobile", "tablet", "desktop", "tv", "console", "other"})
_COMMON_SCREENS = frozenset(
    {
        "1920x1080",
        "1366x768",
        "1536x864",
        "1440x900",
        "1600x900",
        "1280x720",
        "2560x1440",
        "390x844",
        "393x852",
        "375x667",
        "375x812",
        "414x896",
        "360x800",
        "360x780",
        "412x915",
        "430x932",
        "768x1024",
        "820x1180",
        "1024x768",
        "1280x800",
        "2160x3840",
        "3840x2160",
    }
)
_COMMON_PIXEL_RATIOS = frozenset({"1", "1.25", "1.5", "2", "2.75", "3", "3.5"})
_COMMON_COLOR_DEPTHS = frozenset({"24", "30", "32"})
_COMMON_HARDWARE = frozenset({"2", "4", "6", "8", "12", "16"})
_COMMON_MEMORY = frozenset({"0", "2", "4", "8"})
_COMMON_TOUCH = frozenset({"0", "1", "5", "10"})
_COMMON_ORIENTATION = frozenset({"portrait", "landscape"})
_COMMON_LANGUAGES = frozenset(
    {
        "en",
        "en-us",
        "en-gb",
        "en-ca",
        "en-au",
        "de",
        "de-de",
        "fr",
        "fr-fr",
        "es",
        "es-es",
        "pt",
        "pt-br",
        "ru",
        "ru-ru",
        "ja",
        "ja-jp",
        "zh",
        "zh-cn",
        "zh-tw",
        "ko",
        "ko-kr",
        "it",
        "it-it",
        "pl",
        "pl-pl",
        "tr",
        "tr-tr",
        "nl",
        "nl-nl",
    }
)
_COMMON_TIMEZONES = frozenset(
    {
        "utc",
        "gmt",
        "america/new_york",
        "america/chicago",
        "america/denver",
        "america/los_angeles",
        "europe/london",
        "europe/berlin",
        "europe/paris",
        "europe/madrid",
        "europe/rome",
        "asia/tokyo",
        "asia/kolkata",
        "asia/calcutta",
        "asia/shanghai",
        "australia/sydney",
        "america/sao_paulo",
    }
)
_COMMON_RENDERERS = frozenset(
    {
        "apple gpu",
        "apple inc.",
        "intel inc.",
        "google inc. (intel)",
        "google inc. (nvidia)",
        "google inc. (apple)",
        "nvidia corporation",
        "amd",
        "mesa",
        "microsoft basic render driver",
        "webkit webgl",
    }
)

SIGNAL_SPECS: dict[str, SignalSpec] = {
    # Browser characteristics: spoofable, update-prone and shared by model.
    "browser_family": SignalSpec(
        "browser_family",
        CATEGORY_BROWSER,
        10.0,
        0.50,
        RELIABILITY_MEDIUM,
        "browser_identity",
        mutable=True,
        common_default=True,
        common_values=_COMMON_BROWSER,
    ),
    "browser_major": SignalSpec(
        "browser_major",
        CATEGORY_BROWSER,
        6.0,
        0.20,
        RELIABILITY_LOW,
        "browser_identity",
        mutable=True,
        common_default=True,
    ),
    "os_family": SignalSpec(
        "os_family",
        CATEGORY_BROWSER,
        10.0,
        0.50,
        RELIABILITY_MEDIUM,
        "browser_identity",
        mutable=True,
        common_default=True,
        common_values=_COMMON_OS,
    ),
    "os_major": SignalSpec(
        "os_major",
        CATEGORY_BROWSER,
        6.0,
        0.20,
        RELIABILITY_LOW,
        "browser_identity",
        mutable=True,
        common_default=True,
    ),
    "platform": SignalSpec(
        "platform",
        CATEGORY_BROWSER,
        8.0,
        0.35,
        RELIABILITY_MEDIUM,
        "platform",
        mutable=True,
        common_default=True,
        common_values=_COMMON_PLATFORMS,
        contradiction_penalty=10.0,
    ),
    "languages": SignalSpec(
        "languages",
        CATEGORY_BROWSER,
        6.0,
        0.30,
        RELIABILITY_LOW,
        "locale",
        mutable=True,
        common_values=_COMMON_LANGUAGES,
    ),
    "timezone": SignalSpec(
        "timezone",
        CATEGORY_BROWSER,
        6.0,
        0.35,
        RELIABILITY_LOW,
        "locale",
        mutable=True,
        common_values=_COMMON_TIMEZONES,
    ),
    # Device characteristics. Common/screen values are heavily reduced.
    "screen_profile": SignalSpec(
        "screen_profile",
        CATEGORY_DEVICE,
        18.0,
        0.55,
        RELIABILITY_MEDIUM,
        "screen",
        mutable=True,
        common_values=_COMMON_SCREENS,
        contradiction_penalty=5.0,
    ),
    "pixel_ratio": SignalSpec(
        "pixel_ratio",
        CATEGORY_DEVICE,
        8.0,
        0.45,
        RELIABILITY_LOW,
        "screen",
        mutable=True,
        common_values=_COMMON_PIXEL_RATIOS,
        contradiction_penalty=2.0,
    ),
    "color_depth": SignalSpec(
        "color_depth",
        CATEGORY_DEVICE,
        4.0,
        0.20,
        RELIABILITY_VERY_LOW,
        "screen",
        mutable=False,
        common_default=True,
        common_values=_COMMON_COLOR_DEPTHS,
    ),
    "hardware_concurrency": SignalSpec(
        "hardware_concurrency",
        CATEGORY_DEVICE,
        10.0,
        0.35,
        RELIABILITY_LOW,
        "hardware",
        mutable=False,
        common_values=_COMMON_HARDWARE,
        contradiction_penalty=3.0,
    ),
    "device_memory": SignalSpec(
        "device_memory",
        CATEGORY_DEVICE,
        10.0,
        0.35,
        RELIABILITY_LOW,
        "hardware",
        mutable=False,
        common_values=_COMMON_MEMORY,
        contradiction_penalty=3.0,
    ),
    "max_touch_points": SignalSpec(
        "max_touch_points",
        CATEGORY_DEVICE,
        8.0,
        0.35,
        RELIABILITY_LOW,
        "touch",
        mutable=False,
        common_values=_COMMON_TOUCH,
        contradiction_penalty=4.0,
    ),
    "device_class": SignalSpec(
        "device_class",
        CATEGORY_DEVICE,
        16.0,
        0.70,
        RELIABILITY_MEDIUM,
        "device_family",
        mutable=False,
        common_default=True,
        common_values=_COMMON_DEVICE_CLASSES,
        contradiction_penalty=25.0,
    ),
    "orientation": SignalSpec(
        "orientation",
        CATEGORY_DEVICE,
        4.0,
        0.15,
        RELIABILITY_VERY_LOW,
        "orientation",
        mutable=True,
        common_default=True,
        common_values=_COMMON_ORIENTATION,
    ),
    # Rendering characteristics: unstable, spoofable and privacy-sensitive.
    "canvas_digest": SignalSpec(
        "canvas_digest",
        CATEGORY_RENDERING,
        10.0,
        0.25,
        RELIABILITY_LOW,
        "rendering",
        mutable=True,
        privacy_sensitive=True,
    ),
    "webgl_digest": SignalSpec(
        "webgl_digest",
        CATEGORY_RENDERING,
        10.0,
        0.25,
        RELIABILITY_LOW,
        "rendering",
        mutable=True,
        privacy_sensitive=True,
    ),
    "webgl_renderer": SignalSpec(
        "webgl_renderer",
        CATEGORY_RENDERING,
        8.0,
        0.20,
        RELIABILITY_LOW,
        "rendering",
        mutable=True,
        privacy_sensitive=True,
        common_values=_COMMON_RENDERERS,
    ),
    # Session characteristics: kept as a separate identifier, never a device ID.
    "session_viewport": SignalSpec(
        "session_viewport",
        CATEGORY_SESSION,
        4.0,
        0.20,
        RELIABILITY_VERY_LOW,
        "screen",
        mutable=True,
        common_default=True,
    ),
    "session_timezone": SignalSpec(
        "session_timezone",
        CATEGORY_SESSION,
        4.0,
        0.25,
        RELIABILITY_LOW,
        "locale",
        mutable=True,
        common_values=_COMMON_TIMEZONES,
    ),
    "session_languages": SignalSpec(
        "session_languages",
        CATEGORY_SESSION,
        4.0,
        0.25,
        RELIABILITY_LOW,
        "locale",
        mutable=True,
        common_values=_COMMON_LANGUAGES,
    ),
    "session_touch_points": SignalSpec(
        "session_touch_points",
        CATEGORY_SESSION,
        4.0,
        0.25,
        RELIABILITY_LOW,
        "touch",
        mutable=True,
        common_values=_COMMON_TOUCH,
    ),
}


# Purpose-separated HMAC namespaces. Changing a namespace is a version change.
def _signal_purpose(version: str, key: str) -> str:
    return f"anti-alt:signal:{version}:{key}"


def _identifier_purpose(kind: str, version: str) -> str:
    return f"anti-alt:{kind}:{version}"


def _clean_version(raw: Any) -> str:
    text = str(raw or "").strip().lower()
    if text.startswith("v"):
        text = text[1:]
    if text in ("", "none", "null", "legacy"):
        return LEGACY_FINGERPRINT_VERSION
    if len(text) > 8:
        return ""
    clean = "".join(ch for ch in text if ch.isalnum() or ch in (".", "-", "_"))
    return clean


def _clean_str(value: Any, limit: int = MAX_STRING_LENGTH) -> str | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
            return None
        value = str(value)
    if not isinstance(value, str):
        return None
    text = value.strip().lower()
    if not text:
        return None
    return text[:limit]


def _clean_int(value: Any, low: int, high: int) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        number = value
    elif isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return None
        number = int(value)
    elif isinstance(value, str) and re.fullmatch(r"-?\d{1,6}", value.strip()):
        number = int(value.strip())
    else:
        return None
    if number < low or number > high:
        return None
    return number


def _clean_float(value: Any, low: float, high: float) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number != number or number in (float("inf"), float("-inf")):
        return None
    if number < low or number > high:
        return None
    return number


def _format_ratio(value: float) -> str:
    if abs(value - round(value)) < 1e-6:
        return str(int(round(value)))
    return f"{value:.2f}".rstrip("0").rstrip(".")


def _normalize_screen(value: Any, *, viewport: bool = False) -> str | None:
    width = height = None
    if isinstance(value, str):
        match = re.fullmatch(r"\s*(\d{1,5})\s*[xX×]\s*(\d{1,5})\s*", value)
        if match:
            width, height = int(match.group(1)), int(match.group(2))
    elif isinstance(value, (list, tuple)) and len(value) == 2:
        width = _clean_int(value[0], 1, 16384)
        height = _clean_int(value[1], 1, 16384)
    elif isinstance(value, dict):
        width = _clean_int(value.get("width"), 1, 16384)
        height = _clean_int(value.get("height"), 1, 16384)
    if width is None or height is None:
        return None
    if width < 1 or height < 1 or width > 16384 or height > 16384:
        return None
    if viewport:
        return f"{width}x{height}"
    low, high = sorted((width, height))
    return f"{low}x{high}"


def _clean_language(value: Any) -> str | None:
    if isinstance(value, (list, tuple)):
        parts = []
        for item in value[:8]:
            cleaned = _clean_str(item, 32)
            if cleaned:
                parts.append(cleaned)
        if not parts:
            return None
        return ",".join(parts)[:MAX_STRING_LENGTH]
    if isinstance(value, str):
        parts = [_clean_str(part, 32) for part in value.split(",")[:8]]
        parts = [part for part in parts if part]
        return ",".join(parts)[:MAX_STRING_LENGTH] if parts else None
    return _clean_str(value, 64)


def _clean_hex_digest(value: Any, *, min_len: int = 8, max_len: int = 128) -> str | None:
    text = _clean_str(value, max_len + 1)
    if not text:
        return None
    if len(text) < min_len or len(text) > max_len:
        return None
    if not re.fullmatch(r"[a-z0-9+/=_.:-]+", text):
        return None
    return text


_UA_BROWSER_PATTERNS = (
    ("edge", re.compile(r"Edg(?:e|A|iOS)?/(\d+)", re.I)),
    ("opera", re.compile(r"(?:OPR|Opera)/(\d+)", re.I)),
    ("chrome", re.compile(r"(?:Chrome|CriOS|Chromium)/(\d+)", re.I)),
    ("firefox", re.compile(r"(?:Firefox|FxiOS)/(\d+)", re.I)),
    ("safari", re.compile(r"Version/(\d+).*Safari/", re.I)),
)
_UA_OS_PATTERNS = (
    ("ios", re.compile(r"(?:iPhone|iPad|iPod).*?(?:OS|CPU OS)\s+(\d+)", re.I)),
    ("android", re.compile(r"Android\s+(\d+)", re.I)),
    ("windows", re.compile(r"Windows NT\s+(\d+)", re.I)),
    ("macos", re.compile(r"Mac OS X\s+(\d+)", re.I)),
    ("chromeos", re.compile(r"CrOS\s+\S+\s+(\d+)", re.I)),
    ("linux", re.compile(r"Linux", re.I)),
)


def parse_user_agent(user_agent: str) -> dict[str, str]:
    """Server-side UA normalization. Returns coarse family/version fields."""
    ua = (user_agent or "")[:512]
    if not ua.strip():
        return {}
    out: dict[str, str] = {}
    for family, pattern in _UA_BROWSER_PATTERNS:
        match = pattern.search(ua)
        if match:
            out["browser_family"] = family
            if match.groups():
                out["browser_major"] = match.group(1)
            break
    if "browser_family" not in out:
        out["browser_family"] = "other"
    for family, pattern in _UA_OS_PATTERNS:
        match = pattern.search(ua)
        if match:
            out["os_family"] = family
            if match.groups():
                out["os_major"] = match.group(1)
            break
    if "os_family" not in out:
        out["os_family"] = "other"
    if any(token in ua for token in ("iPad", "Tablet")):
        out["device_class"] = "tablet"
    elif any(token in ua for token in ("iPhone", "iPod", "Mobile")):
        out["device_class"] = "mobile"
    elif "Android" in ua:
        out["device_class"] = "tablet" if "Mobile" not in ua else "mobile"
    else:
        out["device_class"] = "desktop"
    return out


_PLATFORM_OS = {
    "iphone": "ios",
    "ipad": "ios",
    "ipod": "ios",
    "macintel": "macos",
    "macppc": "macos",
    "win32": "windows",
    "win64": "windows",
    "windows": "windows",
    "linux x86_64": "linux",
    "linux aarch64": "linux",
    "linux i686": "linux",
    "android": "android",
}


@dataclass
class ParsedFingerprint:
    present: bool = False
    valid: bool = True
    version: str = LEGACY_FINGERPRINT_VERSION
    signals: dict[str, str] = field(default_factory=dict)
    privacy_flags: set[str] = field(default_factory=set)
    automation_flags: set[str] = field(default_factory=set)
    anomalies: set[str] = field(default_factory=set)
    issues: list[str] = field(default_factory=list)

    @property
    def weighted(self) -> bool:
        return bool(self.present and self.valid and self.version in WEIGHTED_FINGERPRINT_VERSIONS)

    @property
    def version_supported(self) -> bool:
        return self.version in SUPPORTED_FINGERPRINT_VERSIONS

    def category_signals(self, category: str) -> dict[str, str]:
        return {
            key: value
            for key, value in self.signals.items()
            if SIGNAL_SPECS.get(key) is not None and SIGNAL_SPECS[key].category == category
        }


class FingerprintPayloadError(ValueError):
    """Raised by strict callers when a fingerprint payload is malformed."""


def _extract_category(raw: dict[str, Any], category: str) -> dict[str, Any]:
    value = raw.get(category)
    if isinstance(value, dict):
        return value
    if category == "browser" and isinstance(raw.get("browser_signals"), dict):
        return raw["browser_signals"]
    if category == "device" and isinstance(raw.get("device_signals"), dict):
        return raw["device_signals"]
    if category == "rendering" and isinstance(raw.get("rendering_signals"), dict):
        return raw["rendering_signals"]
    if category == "session" and isinstance(raw.get("session_signals"), dict):
        return raw["session_signals"]
    return {}


def _normalize_signal(key: str, value: Any) -> str | None:
    spec = SIGNAL_SPECS.get(key)
    if spec is None:
        return None
    if key in ("browser_family",):
        text = _clean_str(value, 32)
        return text if text else None
    if key in ("os_family",):
        text = _clean_str(value, 32)
        return text if text else None
    if key in ("browser_major", "os_major"):
        number = _clean_int(value, 0, 9999)
        return str(number) if number is not None else None
    if key == "platform":
        return _clean_str(value, 64)
    if key in ("languages", "session_languages"):
        return _clean_language(value)
    if key in ("timezone", "session_timezone"):
        text = _clean_str(value, 64)
        if not text or "/" not in text and text not in ("utc", "gmt"):
            return None
        if not re.fullmatch(r"[a-z0-9_+\-/]+", text):
            return None
        return text
    if key == "screen_profile":
        return _normalize_screen(value)
    if key == "session_viewport":
        return _normalize_screen(value, viewport=True)
    if key == "pixel_ratio":
        number = _clean_float(value, 0.5, 10.0)
        return _format_ratio(number) if number is not None else None
    if key in ("color_depth", "hardware_concurrency", "device_memory", "max_touch_points", "session_touch_points"):
        limits = {
            "color_depth": (1, 64),
            "hardware_concurrency": (0, 256),
            "device_memory": (0, 1024),
            "max_touch_points": (0, 20),
            "session_touch_points": (0, 20),
        }
        number = _clean_int(value, *limits[key])
        return str(number) if number is not None else None
    if key in ("device_class", "orientation"):
        return _clean_str(value, 32)
    if key in ("canvas_digest", "webgl_digest"):
        return _clean_hex_digest(value, min_len=8, max_len=128)
    if key == "webgl_renderer":
        text = _clean_str(value, 128)
        if not text:
            return None
        # Normalize common vendor/renderer strings to a coarse common class.
        for common in sorted(_COMMON_RENDERERS, key=len, reverse=True):
            if common in text:
                return common
        return text
    return None


_SIGNAL_ALIASES = {
    "screen": "screen_profile",
    "resolution": "screen_profile",
    "canvas_hash": "canvas_digest",
    "canvas": "canvas_digest",
    "webgl_hash": "webgl_digest",
    "webgl": "webgl_digest",
    "viewport": "session_viewport",
    "touch_points": "session_touch_points",
    "device_pixel_ratio": "pixel_ratio",
    "dpr": "pixel_ratio",
    "hardwareConcurrency": "hardware_concurrency",
    "deviceMemory": "device_memory",
    "maxTouchPoints": "max_touch_points",
}

_PROTECTION_VALUES = frozenset(
    {
        "webkit_fingerprinting_protections",
        "safari_webkit",
        "canvas_blocked",
        "webgl_blocked",
        "reduced_user_agent",
        "global_privacy_control",
        "do_not_track",
        "private_mode",
        "tracking_protection",
    }
)


def parse_fingerprint_payload(
    raw: Any,
    *,
    user_agent: str = "",
    accept_language: str = "",
    timezone: str | None = None,
    fingerprint_version: str = "",
) -> ParsedFingerprint:
    """Validate and normalize client fingerprint data. Never raises.

    Malformed, oversized or unexpected values are treated as missing signals
    and uncertainty flags. They never become proof of malicious behavior.
    """
    parsed = ParsedFingerprint(present=raw is not None)
    provided_version = _clean_version(fingerprint_version)
    if provided_version and provided_version not in SUPPORTED_FINGERPRINT_VERSIONS:
        parsed.issues.append("unsupported_version")
        parsed.anomalies.add("unsupported_fingerprint_version")
    if raw is None:
        parsed.version = (
            provided_version if provided_version in SUPPORTED_FINGERPRINT_VERSIONS else LEGACY_FINGERPRINT_VERSION
        )
        if not provided_version and user_agent:
            parsed.signals.update(_server_browser_signals(user_agent, accept_language, timezone))
            parsed.version = LEGACY_FINGERPRINT_VERSION
        return parsed

    if not isinstance(raw, dict):
        parsed.valid = False
        parsed.version = (
            provided_version if provided_version in SUPPORTED_FINGERPRINT_VERSIONS else LEGACY_FINGERPRINT_VERSION
        )
        parsed.issues.append("invalid_payload_type")
        parsed.anomalies.add("malformed_fingerprint_payload")
        return parsed

    try:
        encoded = json.dumps(raw, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except (TypeError, ValueError):
        parsed.valid = False
        parsed.version = provided_version or LEGACY_FINGERPRINT_VERSION
        parsed.issues.append("unserializable_payload")
        parsed.anomalies.add("malformed_fingerprint_payload")
        return parsed
    if len(encoded) > MAX_PAYLOAD_BYTES:
        parsed.valid = False
        parsed.version = (
            provided_version if provided_version in SUPPORTED_FINGERPRINT_VERSIONS else LEGACY_FINGERPRINT_VERSION
        )
        parsed.issues.append("payload_too_large")
        parsed.anomalies.add("oversized_fingerprint_payload")
        return parsed

    payload_version = _clean_version(raw.get("version"))
    raw_version_value = raw.get("version")
    if "version" in raw and (
        raw_version_value is None or payload_version not in SUPPORTED_FINGERPRINT_VERSIONS or payload_version == ""
    ):
        parsed.valid = False
        parsed.issues.append("invalid_version")
        parsed.anomalies.add("invalid_fingerprint_version")
    if (
        provided_version
        and payload_version
        and provided_version in SUPPORTED_FINGERPRINT_VERSIONS
        and payload_version in SUPPORTED_FINGERPRINT_VERSIONS
        and provided_version != payload_version
    ):
        parsed.anomalies.add("version_mismatch")
    if payload_version in SUPPORTED_FINGERPRINT_VERSIONS and parsed.valid:
        parsed.version = payload_version
    elif provided_version in SUPPORTED_FINGERPRINT_VERSIONS and parsed.valid:
        parsed.version = provided_version
    else:
        parsed.version = (
            LEGACY_FINGERPRINT_VERSION if payload_version not in SUPPORTED_FINGERPRINT_VERSIONS else payload_version
        )

    # Supports nested categories or a flat ``signals`` mapping.
    categories = {
        category: dict(_extract_category(raw, category))
        for category in (CATEGORY_BROWSER, CATEGORY_DEVICE, CATEGORY_RENDERING, CATEGORY_SESSION)
    }
    flat = raw.get("signals")
    if isinstance(flat, dict):
        for key, value in flat.items():
            if not isinstance(key, str):
                continue
            alias = _SIGNAL_ALIASES.get(key, key)
            spec = SIGNAL_SPECS.get(alias)
            if spec is None:
                continue
            buckets = categories.setdefault(spec.category, {})
            if len(buckets) < MAX_SIGNAL_KEYS:
                buckets.setdefault(alias, value)

    # Accept flat spec keys at the top level too.
    for key in list(raw.keys()):
        if not isinstance(key, str):
            continue
        alias = _SIGNAL_ALIASES.get(key, key)
        spec = SIGNAL_SPECS.get(alias)
        if spec is not None and alias not in categories.get(spec.category, {}):
            if len(categories.setdefault(spec.category, {})) < MAX_SIGNAL_KEYS:
                categories[spec.category][alias] = raw[key]

    total_keys = sum(len(bucket) for bucket in categories.values())
    if total_keys > MAX_SIGNAL_KEYS:
        parsed.issues.append("too_many_signal_keys")
        parsed.anomalies.add("oversized_fingerprint_payload")
        return parsed

    for category, bucket in categories.items():
        for key, value in bucket.items():
            if not isinstance(key, str) or len(key) > 64:
                parsed.issues.append("invalid_signal_key")
                continue
            alias = _SIGNAL_ALIASES.get(key, key)
            spec = SIGNAL_SPECS.get(alias)
            if spec is None or spec.category != category:
                continue
            if isinstance(value, (dict, list, tuple)) and alias not in (
                "languages",
                "session_languages",
                "screen_profile",
                "session_viewport",
            ):
                parsed.issues.append(f"invalid_type:{alias}")
                parsed.anomalies.add("unexpected_signal_type")
                continue
            normalized = _normalize_signal(alias, value)
            if normalized is None:
                if value not in (None, ""):
                    parsed.issues.append(f"invalid_value:{alias}")
                continue
            parsed.signals[alias] = normalized

    # Rendering availability and privacy protections.
    rendering = categories.get(CATEGORY_RENDERING, {})
    canvas_available = rendering.get("canvas_available")
    webgl_available = rendering.get("webgl_available")
    canvas_blocked_flag = canvas_available is False or (
        isinstance(canvas_available, str) and canvas_available.lower() == "false"
    )
    webgl_blocked_flag = webgl_available is False or (
        isinstance(webgl_available, str) and webgl_available.lower() == "false"
    )
    if canvas_blocked_flag:
        if "canvas_digest" in parsed.signals or isinstance(rendering.get("canvas_hash"), str):
            if rendering.get("canvas_hash") or rendering.get("canvas_digest"):
                parsed.anomalies.add("inconsistent_canvas")
        parsed.privacy_flags.add("canvas_blocked")
        parsed.signals.pop("canvas_digest", None)
    elif canvas_available is None and "canvas_digest" not in parsed.signals:
        parsed.issues.append("missing_canvas")
    if webgl_blocked_flag:
        if rendering.get("webgl_hash") or rendering.get("webgl_digest") or rendering.get("webgl_renderer"):
            parsed.anomalies.add("inconsistent_webgl")
        parsed.privacy_flags.add("webgl_blocked")
        parsed.signals.pop("webgl_digest", None)
        parsed.signals.pop("webgl_renderer", None)
    elif webgl_available is None and "webgl_digest" not in parsed.signals:
        parsed.issues.append("missing_webgl")

    privacy_raw = raw.get("privacy")
    if isinstance(privacy_raw, dict):
        protections = privacy_raw.get("protections")
        if isinstance(protections, (list, tuple)):
            for item in protections[:16]:
                text = _clean_str(item, 64)
                if not text:
                    continue
                if text in _PROTECTION_VALUES or text in ("safari", "webkit"):
                    parsed.privacy_flags.add(
                        "webkit_fingerprinting_protections" if text in ("safari", "webkit", "safari_webkit") else text
                    )
                else:
                    parsed.privacy_flags.add("browser_privacy_protection")
        if privacy_raw.get("global_privacy_control") is True:
            parsed.privacy_flags.add("global_privacy_control")
        if privacy_raw.get("do_not_track") is True:
            parsed.privacy_flags.add("do_not_track")
        if privacy_raw.get("reduced_user_agent") is True:
            parsed.privacy_flags.add("reduced_user_agent")
    elif privacy_raw is True:
        parsed.privacy_flags.add("browser_privacy_protection")

    automation_raw = raw.get("automation")
    if isinstance(automation_raw, dict):
        if automation_raw.get("webdriver") is True:
            parsed.automation_flags.add("webdriver")
        if automation_raw.get("headless") is True:
            parsed.automation_flags.add("headless")
        anomalies = automation_raw.get("anomalies")
        if isinstance(anomalies, (list, tuple)):
            for item in anomalies[:16]:
                text = _clean_str(item, 64)
                if text and re.fullmatch(r"[a-z0-9_:\-\.]{1,64}", text):
                    parsed.automation_flags.add(text)
        elif isinstance(automation_raw.get("inconsistent"), list):
            for item in automation_raw.get("inconsistent", [])[:16]:
                text = _clean_str(item, 64)
                if text and re.fullmatch(r"[a-z0-9_:\-\.]{1,64}", text):
                    parsed.automation_flags.add(text)
    elif raw.get("webdriver") is True:
        parsed.automation_flags.add("webdriver")
    if raw.get("headless") is True:
        parsed.automation_flags.add("headless")

    # Server-derived browser identity from the User-Agent header overrides
    # client-claimed browser fields. Disagreements are recorded as anomalies.
    server_ua = parse_user_agent(user_agent)
    if server_ua:
        for key in ("browser_family", "browser_major", "os_family", "os_major", "device_class"):
            claimed = parsed.signals.get(key)
            authoritative = server_ua.get(key)
            if authoritative:
                if claimed and claimed != authoritative:
                    parsed.anomalies.add("ua_mismatch")
                parsed.signals[key] = authoritative
            elif claimed is None:
                parsed.signals.pop(key, None)
        if "HeadlessChrome" in (user_agent or "") or "Headless" in (user_agent or ""):
            parsed.automation_flags.add("headless")
        if any(token in (user_agent or "") for token in ("Selenium", "PhantomJS", "Puppeteer", "Playwright")):
            parsed.automation_flags.add("automation_user_agent")
    else:
        # No UA header (for example direct engine use): normalize claimed values.
        for key in list(parsed.signals.keys()):
            if key in ("browser_family", "os_family", "device_class"):
                value = parsed.signals[key]
                if key == "browser_family" and value not in _COMMON_BROWSER:
                    parsed.signals[key] = "other"
                elif key == "os_family" and value not in _COMMON_OS:
                    parsed.signals[key] = "other"
                elif key == "device_class" and value not in _COMMON_DEVICE_CLASSES:
                    parsed.signals[key] = "other"

    if not parsed.signals.get("browser_family") and user_agent:
        parsed.signals.pop("browser_family", None)
    if not parsed.signals.get("languages") and accept_language:
        normalized = _clean_language(accept_language)
        if normalized:
            parsed.signals["languages"] = normalized
    if not parsed.signals.get("timezone") and timezone:
        normalized = _normalize_signal("timezone", timezone)
        if normalized:
            parsed.signals["timezone"] = normalized
    if not parsed.signals.get("session_timezone") and parsed.signals.get("timezone"):
        parsed.signals["session_timezone"] = parsed.signals["timezone"]
    if not parsed.signals.get("session_languages") and parsed.signals.get("languages"):
        parsed.signals["session_languages"] = parsed.signals["languages"]

    # Platform vs OS consistency.
    platform = parsed.signals.get("platform")
    os_family = parsed.signals.get("os_family")
    if platform and os_family and platform in _PLATFORM_OS and _PLATFORM_OS[platform] != os_family:
        parsed.anomalies.add("platform_mismatch")

    # Safari/WebKit fingerprinting protections are treated as privacy context.
    if parsed.signals.get("browser_family") == "safari" or parsed.signals.get("os_family") == "ios":
        parsed.privacy_flags.add("webkit_fingerprinting_protections")

    if parsed.anomalies:
        parsed.issues.extend(sorted(f"anomaly:{item}" for item in parsed.anomalies))
    if parsed.version not in SUPPORTED_FINGERPRINT_VERSIONS:
        parsed.valid = False
    if parsed.version == LEGACY_FINGERPRINT_VERSION and parsed.present and raw:
        # Structured data without a version is old/unknown: keep it out of the
        # weighted engine instead of silently mixing versions.
        parsed.issues.append("unversioned_payload")
    return parsed


def _server_browser_signals(user_agent: str, accept_language: str, timezone: str | None) -> dict[str, str]:
    out: dict[str, str] = {}
    ua = parse_user_agent(user_agent)
    for key, value in ua.items():
        out[key] = value
    language = _clean_language(accept_language)
    if language:
        out["languages"] = language
    tz = _normalize_signal("timezone", timezone) if timezone else None
    if tz:
        out["timezone"] = tz
    return out


def is_common_signal(key: str, normalized_value: str) -> bool:
    spec = SIGNAL_SPECS.get(key)
    if spec is None:
        return True
    if spec.common_default:
        return True
    return normalized_value in spec.common_values


def derive_fingerprint_hashes(pepper: str, parsed: ParsedFingerprint) -> dict[str, Any]:
    """Derive purpose-separated HMAC digests for identifiers and signals.

    Raises ValueError when the server secret is missing. Raw values are not
    returned; only digests are returned.
    """
    if not pepper:
        raise ValueError("HASH_PEPPER is not configured")
    version = parsed.version if parsed.version in SUPPORTED_FINGERPRINT_VERSIONS else LEGACY_FINGERPRINT_VERSION
    signal_digests: dict[str, dict[str, Any]] = {}
    for key, value in sorted(parsed.signals.items()):
        spec = SIGNAL_SPECS.get(key)
        if spec is None:
            continue
        digest = hmac_hash(pepper, value, _signal_purpose(version, key))
        signal_digests[key] = {
            "digest": digest,
            "common": is_common_signal(key, value),
            "category": spec.category,
        }

    def _canonical(keys: list[str]) -> str:
        items = [(key, parsed.signals.get(key, "")) for key in keys if parsed.signals.get(key)]
        return json.dumps(items, separators=(",", ":"), ensure_ascii=False)

    browser_keys = [
        key for key, spec in SIGNAL_SPECS.items() if spec.category in (CATEGORY_BROWSER, CATEGORY_RENDERING)
    ]
    device_keys = [key for key, spec in SIGNAL_SPECS.items() if spec.category == CATEGORY_DEVICE]
    session_keys = [key for key, spec in SIGNAL_SPECS.items() if spec.category == CATEGORY_SESSION]
    browser_hash = hmac_hash(pepper, _canonical(browser_keys), _identifier_purpose("browser-fp", version))
    device_hash = hmac_hash(pepper, _canonical(device_keys), _identifier_purpose("device-fp", version))
    session_hash = hmac_hash(pepper, _canonical(session_keys), _identifier_purpose("session-fp", version))
    return {
        "algorithm_version": version,
        "browser_hash": browser_hash,
        "device_hash": device_hash,
        "session_hash": session_hash,
        "signals": signal_digests,
        "signal_digests": {key: value["digest"] for key, value in signal_digests.items() if value["digest"]},
        "privacy_flags": sorted(parsed.privacy_flags),
        "automation_flags": sorted(parsed.automation_flags),
    }


def build_fingerprint_observation(
    pepper: str,
    parsed: ParsedFingerprint,
    *,
    discord_id: int = 0,
    verification_id: str | None = None,
    observed_at: dt.datetime | None = None,
    expires_at: dt.datetime | None = None,
) -> FingerprintObservation:
    """Create a storage-ready observation containing only digests."""
    derived = derive_fingerprint_hashes(pepper, parsed)
    now = observed_at or dt.datetime.now(dt.timezone.utc)
    signals = {
        key: SignalValue(
            digest=str(value["digest"]),
            common=bool(value.get("common")),
            category=str(value.get("category") or ""),
        )
        for key, value in derived["signals"].items()
        if value.get("digest")
    }
    return FingerprintObservation(
        discord_id=int(discord_id),
        verification_id=verification_id,
        algorithm_version=derived["algorithm_version"],
        browser_hash=derived["browser_hash"],
        device_hash=derived["device_hash"],
        session_hash=derived["session_hash"],
        signals=signals,
        privacy_flags=list(derived["privacy_flags"]),
        automation_flags=list(derived["automation_flags"]),
        observed_at=now,
        expires_at=expires_at,
    )


def digest_equals(a: str, b: str) -> bool:
    """Constant-time comparison for secret-derived digests."""
    if not a or not b:
        return False
    return hmac.compare_digest(a.encode("ascii", "ignore"), b.encode("ascii", "ignore"))


def sha256_not_used_for_security(value: str) -> str:  # pragma: no cover - documentation helper
    """Present only to make clear that plain SHA-256 is not used as a secret."""
    return hashlib.sha256(value.encode()).hexdigest()
