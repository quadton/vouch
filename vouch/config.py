"""Environment-based configuration.

All secrets come from environment variables. Nothing is ever written to disk.
New optional settings have safe defaults so existing deployments keep working.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

try:  # local development only; production uses real environment variables
    from dotenv import load_dotenv

    load_dotenv()
except Exception:  # pragma: no cover
    pass


def _bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _csv_set(name: str) -> frozenset[str]:
    return frozenset(part.strip().lower() for part in os.getenv(name, "").split(",") if part.strip())


def _csv_ids(name: str) -> frozenset[int]:
    values: set[int] = set()
    for part in os.getenv(name, "").split(","):
        part = part.strip()
        if part.isdigit():
            values.add(int(part))
    return frozenset(values)


@dataclass(frozen=True)
class Settings:
    discord_client_id: str
    discord_client_secret: str
    discord_bot_token: str
    oauth_redirect_url: str
    public_base_url: str
    database_url: str
    session_secret: str
    hash_pepper: str
    trust_proxy_headers: bool
    cookie_secure: bool
    ipqs_api_key: str
    enable_free_geo_lookup: bool
    superadmin_ids: frozenset[int]
    hash_retention_days: int
    review_retention_days: int
    token_ttl_minutes: int
    # ---- hardened / multi-provider additions (all optional) ----
    trusted_proxy_cidrs: str = ""
    hash_pepper_previous: str = ""
    # Optional intelligence providers
    ipqs_strictness: int = 1
    ipqs_allow_public_access_points: bool = True
    ipinfo_token: str = ""
    maxmind_account_id: str = ""
    maxmind_license_key: str = ""
    ip2proxy_api_key: str = ""
    ip2proxy_package: str = "PX11"
    disabled_providers: frozenset[str] = frozenset()
    # Provider resilience and policy
    provider_timeout: float = 4.0
    provider_retries: int = 2
    provider_cache_ttl: float = 300.0
    provider_concurrency: int = 8
    circuit_failure_threshold: int = 5
    circuit_reset_seconds: float = 60.0
    intel_cache_dir: str = ""
    intel_refresh_enabled: bool = False
    intel_refresh_interval_seconds: int = 21600
    intel_failure_policy: str = "retry"
    intel_confirmed_min_confidence: float = 0.7
    intel_probable_min_confidence: float = 0.45
    subnet_rules: str = ""
    # Abuse protection and web hardening
    redis_url: str = ""
    hsts_seconds: int = 0
    max_request_bytes: int = 131072
    verify_check_rate_limit: int = 8
    verify_check_window_seconds: int = 60
    oauth_rate_limit: int = 20
    oauth_window_seconds: int = 60
    appeal_rate_limit: int = 5
    appeal_window_seconds: int = 300
    # Provider-independent anti-alt engine calibration (all optional)
    anti_alt_similarity_target_points: float = 60.0
    anti_alt_similarity_common_factor: float = 0.15
    anti_alt_similarity_privacy_factor: float = 0.25
    anti_alt_similarity_strong_threshold: float = 0.70
    anti_alt_similarity_moderate_threshold: float = 0.45
    anti_alt_similarity_weak_threshold: float = 0.25
    anti_alt_suspicious_threshold: float = 0.22
    anti_alt_high_risk_threshold: float = 0.45
    anti_alt_strong_threshold: float = 0.68
    anti_alt_meaningful_category: float = 0.25
    anti_alt_strong_device_min: float = 0.45
    anti_alt_account_support_min: float = 0.25
    anti_alt_history_half_life_days: float = 45.0
    anti_alt_history_max_age_days: float = 90.0
    anti_alt_legacy_device_cap: float = 0.40
    anti_alt_conflict_device_multiplier: float = 0.70
    anti_alt_manipulation_cap: float = 0.50
    anti_alt_fingerprint_history_days: int = 90
    anti_alt_network_history_days: int = 90
    anti_alt_relationship_days: int = 90
    anti_alt_max_candidates: int = 250

    @classmethod
    def from_env(cls) -> "Settings":
        admins = _csv_ids("SUPERADMIN_IDS")
        failure_policy = os.getenv("INTEL_FAILURE_POLICY", "retry").strip().lower()
        if failure_policy not in {"retry", "review", "block"}:
            failure_policy = "retry"
        return cls(
            discord_client_id=os.getenv("DISCORD_CLIENT_ID", "").strip(),
            discord_client_secret=os.getenv("DISCORD_CLIENT_SECRET", "").strip(),
            discord_bot_token=os.getenv("DISCORD_BOT_TOKEN", "").strip(),
            oauth_redirect_url=os.getenv(
                "OAUTH_REDIRECT_URL", "http://localhost:8000/auth/callback"
            ).strip(),
            public_base_url=os.getenv(
                "PUBLIC_BASE_URL", "http://localhost:8000"
            ).strip().rstrip("/"),
            database_url=os.getenv("DATABASE_URL", "").strip(),
            session_secret=os.getenv("SESSION_SECRET", "").strip(),
            hash_pepper=os.getenv("HASH_PEPPER", "").strip(),
            trust_proxy_headers=_bool("TRUST_PROXY_HEADERS", False),
            cookie_secure=_bool("COOKIE_SECURE", False),
            ipqs_api_key=os.getenv("IPQS_API_KEY", "").strip(),
            enable_free_geo_lookup=_bool("ENABLE_FREE_GEO_LOOKUP", False),
            superadmin_ids=admins,
            hash_retention_days=_int("HASH_RETENTION_DAYS", 90),
            review_retention_days=_int("REVIEW_RETENTION_DAYS", 30),
            token_ttl_minutes=_int("TOKEN_TTL_MINUTES", 1440),
            trusted_proxy_cidrs=os.getenv("TRUSTED_PROXY_CIDRS", "").strip(),
            hash_pepper_previous=os.getenv("HASH_PEPPER_PREVIOUS", "").strip(),
            ipqs_strictness=max(0, min(2, _int("IPQS_STRICTNESS", 1))),
            ipqs_allow_public_access_points=_bool("IPQS_ALLOW_PUBLIC_ACCESS_POINTS", True),
            ipinfo_token=os.getenv("IPINFO_TOKEN", "").strip(),
            maxmind_account_id=os.getenv("MAXMIND_ACCOUNT_ID", "").strip(),
            maxmind_license_key=os.getenv("MAXMIND_LICENSE_KEY", "").strip(),
            ip2proxy_api_key=os.getenv("IP2PROXY_API_KEY", "").strip(),
            ip2proxy_package=os.getenv("IP2PROXY_PACKAGE", "PX11").strip() or "PX11",
            disabled_providers=_csv_set("INTEL_DISABLED_PROVIDERS"),
            provider_timeout=_float("INTEL_PROVIDER_TIMEOUT", 4.0),
            provider_retries=_int("INTEL_PROVIDER_RETRIES", 2),
            provider_cache_ttl=_float("INTEL_PROVIDER_CACHE_TTL", 300.0),
            provider_concurrency=_int("INTEL_PROVIDER_CONCURRENCY", 8),
            circuit_failure_threshold=_int("INTEL_CIRCUIT_FAILURE_THRESHOLD", 5),
            circuit_reset_seconds=_float("INTEL_CIRCUIT_RESET_SECONDS", 60.0),
            intel_cache_dir=os.getenv("INTEL_CACHE_DIR", "").strip(),
            intel_refresh_enabled=_bool("INTEL_REFRESH_ENABLED", False),
            intel_refresh_interval_seconds=_int("INTEL_REFRESH_INTERVAL_SECONDS", 21600),
            intel_failure_policy=failure_policy,
            intel_confirmed_min_confidence=min(1.0, max(0.0, _float("INTEL_CONFIRMED_MIN_CONFIDENCE", 0.7))),
            intel_probable_min_confidence=min(1.0, max(0.0, _float("INTEL_PROBABLE_MIN_CONFIDENCE", 0.45))),
            subnet_rules=os.getenv("SUBNET_MATCH_RULES_JSON", "").strip(),
            redis_url=os.getenv("REDIS_URL", "").strip(),
            hsts_seconds=_int("HSTS_SECONDS", 0),
            max_request_bytes=_int("MAX_REQUEST_BYTES", 131072),
            verify_check_rate_limit=_int("VERIFY_CHECK_RATE_LIMIT", 8),
            verify_check_window_seconds=_int("VERIFY_CHECK_WINDOW_SECONDS", 60),
            oauth_rate_limit=_int("OAUTH_RATE_LIMIT", 20),
            oauth_window_seconds=_int("OAUTH_WINDOW_SECONDS", 60),
            appeal_rate_limit=_int("APPEAL_RATE_LIMIT", 5),
            appeal_window_seconds=_int("APPEAL_WINDOW_SECONDS", 300),
            anti_alt_similarity_target_points=_float("ANTI_ALT_SIMILARITY_TARGET_POINTS", 60.0),
            anti_alt_similarity_common_factor=_float("ANTI_ALT_SIMILARITY_COMMON_FACTOR", 0.15),
            anti_alt_similarity_privacy_factor=_float("ANTI_ALT_SIMILARITY_PRIVACY_FACTOR", 0.25),
            anti_alt_similarity_strong_threshold=_float("ANTI_ALT_SIMILARITY_STRONG_THRESHOLD", 0.70),
            anti_alt_similarity_moderate_threshold=_float("ANTI_ALT_SIMILARITY_MODERATE_THRESHOLD", 0.45),
            anti_alt_similarity_weak_threshold=_float("ANTI_ALT_SIMILARITY_WEAK_THRESHOLD", 0.25),
            anti_alt_suspicious_threshold=_float("ANTI_ALT_SUSPICIOUS_THRESHOLD", 0.22),
            anti_alt_high_risk_threshold=_float("ANTI_ALT_HIGH_RISK_THRESHOLD", 0.45),
            anti_alt_strong_threshold=_float("ANTI_ALT_STRONG_THRESHOLD", 0.68),
            anti_alt_meaningful_category=_float("ANTI_ALT_MEANINGFUL_CATEGORY", 0.25),
            anti_alt_strong_device_min=_float("ANTI_ALT_STRONG_DEVICE_MIN", 0.45),
            anti_alt_account_support_min=_float("ANTI_ALT_ACCOUNT_SUPPORT_MIN", 0.25),
            anti_alt_history_half_life_days=_float("ANTI_ALT_HISTORY_HALF_LIFE_DAYS", 45.0),
            anti_alt_history_max_age_days=_float("ANTI_ALT_HISTORY_MAX_AGE_DAYS", 90.0),
            anti_alt_legacy_device_cap=_float("ANTI_ALT_LEGACY_DEVICE_CAP", 0.40),
            anti_alt_conflict_device_multiplier=_float("ANTI_ALT_CONFLICT_DEVICE_MULTIPLIER", 0.70),
            anti_alt_manipulation_cap=_float("ANTI_ALT_MANIPULATION_CAP", 0.50),
            anti_alt_fingerprint_history_days=_int("ANTI_ALT_FINGERPRINT_HISTORY_DAYS", 90),
            anti_alt_network_history_days=_int("ANTI_ALT_NETWORK_HISTORY_DAYS", 90),
            anti_alt_relationship_days=_int("ANTI_ALT_RELATIONSHIP_DAYS", 90),
            anti_alt_max_candidates=_int("ANTI_ALT_MAX_CANDIDATES", 250),
        )

    def require(self, *names: str) -> None:
        """Raise if a required value is missing, without echoing values."""
        missing = [n for n in names if not getattr(self, n.lower())]
        if missing:
            raise RuntimeError(
                "Missing required environment variables: " + ", ".join(missing)
            )


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings.from_env()
    return _settings


def reset_settings_cache() -> None:
    """Used by tests after changing environment variables."""
    global _settings
    _settings = None
