"""Environment-based configuration.

All secrets come from environment variables. Nothing is ever written to disk.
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

    @classmethod
    def from_env(cls) -> "Settings":
        admins: set[int] = set()
        for part in os.getenv("SUPERADMIN_IDS", "").split(","):
            part = part.strip()
            if part.isdigit():
                admins.add(int(part))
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
            enable_free_geo_lookup=_bool("ENABLE_FREE_GEO_LOOKUP", True),
            superadmin_ids=frozenset(admins),
            hash_retention_days=_int("HASH_RETENTION_DAYS", 90),
            review_retention_days=_int("REVIEW_RETENTION_DAYS", 30),
            token_ttl_minutes=_int("TOKEN_TTL_MINUTES", 1440),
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
