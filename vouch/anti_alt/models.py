"""Data models for the anti-alt engine.

Only HMAC digests and coarse metadata are stored here. Raw fingerprint
inputs, raw IP addresses and secret material never appear in these models.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any

UTC = dt.timezone.utc


def _iso(value: dt.datetime | str | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


@dataclass
class SignalValue:
    """A single normalized signal digest and its metadata."""

    digest: str
    common: bool = False
    category: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"digest": self.digest, "common": bool(self.common), "category": self.category}

    @classmethod
    def from_dict(cls, data: Any, fallback_category: str = "") -> "SignalValue":
        if isinstance(data, cls):
            return data
        if isinstance(data, str):
            return cls(digest=data, category=fallback_category)
        if isinstance(data, dict):
            return cls(
                digest=str(data.get("digest") or ""),
                common=bool(data.get("common", False)),
                category=str(data.get("category") or fallback_category),
            )
        return cls(digest="", category=fallback_category)


@dataclass
class FingerprintObservation:
    """One stored fingerprint observation (current or historical)."""

    discord_id: int = 0
    verification_id: str | None = None
    algorithm_version: str = "1"
    browser_hash: str = ""
    device_hash: str = ""
    session_hash: str = ""
    signals: dict[str, SignalValue] = field(default_factory=dict)
    privacy_flags: list[str] = field(default_factory=list)
    automation_flags: list[str] = field(default_factory=list)
    observed_at: dt.datetime | None = None
    expires_at: dt.datetime | None = None
    observation_id: int | None = None

    @property
    def privacy_protected(self) -> bool:
        return bool(self.privacy_flags)

    @property
    def manipulated(self) -> bool:
        return bool(self.automation_flags)

    def signal_map(self) -> dict[str, str]:
        return {key: value.digest for key, value in self.signals.items() if value.digest}

    def to_row(self) -> dict[str, Any]:
        return {
            "discord_id": int(self.discord_id),
            "verification_id": self.verification_id,
            "algorithm_version": self.algorithm_version,
            "browser_hash": self.browser_hash,
            "device_hash": self.device_hash,
            "session_hash": self.session_hash,
            "signals": {key: value.to_dict() for key, value in self.signals.items()},
            "privacy_flags": list(self.privacy_flags),
            "automation_flags": list(self.automation_flags),
            "observed_at": _iso(self.observed_at),
            "expires_at": _iso(self.expires_at),
            "observation_id": self.observation_id,
        }

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "FingerprintObservation":
        raw_signals = row.get("signals") or {}
        signals: dict[str, SignalValue] = {}
        if isinstance(raw_signals, dict):
            for key, value in raw_signals.items():
                if not isinstance(key, str) or len(key) > 64:
                    continue
                sv = SignalValue.from_dict(value)
                if sv.digest:
                    signals[key] = sv
        observed_at = row.get("observed_at")
        expires_at = row.get("expires_at")
        return cls(
            discord_id=int(row.get("discord_id") or row.get("related_discord_id") or 0),
            verification_id=(
                str(row["verification_id"]) if row.get("verification_id") is not None else None
            ),
            algorithm_version=str(row.get("algorithm_version") or row.get("fingerprint_version") or "1"),
            browser_hash=str(row.get("browser_hash") or ""),
            device_hash=str(row.get("device_hash") or ""),
            session_hash=str(row.get("session_hash") or ""),
            signals=signals,
            privacy_flags=[str(x) for x in (row.get("privacy_flags") or [])][:32],
            automation_flags=[str(x) for x in (row.get("automation_flags") or [])][:32],
            observed_at=observed_at if isinstance(observed_at, dt.datetime) else _parse_dt(observed_at),
            expires_at=expires_at if isinstance(expires_at, dt.datetime) else _parse_dt(expires_at),
            observation_id=int(row["observation_id"]) if row.get("observation_id") is not None else (
                int(row["id"]) if row.get("id") is not None else None
            ),
        )


def _parse_dt(value: Any) -> dt.datetime | None:
    if not value:
        return None
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    try:
        parsed = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    except Exception:
        return None


@dataclass
class NetworkObservation:
    """One stored internal network observation."""

    discord_id: int = 0
    verification_id: str | None = None
    ip_hash: str = ""
    subnet_hash: str = ""
    network_type: str = ""
    observed_at: dt.datetime | None = None
    expires_at: dt.datetime | None = None

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "NetworkObservation":
        return cls(
            discord_id=int(row.get("discord_id") or 0),
            verification_id=(
                str(row["verification_id"]) if row.get("verification_id") is not None else None
            ),
            ip_hash=str(row.get("ip_hash") or ""),
            subnet_hash=str(row.get("subnet_hash") or ""),
            network_type=str(row.get("network_type") or ""),
            observed_at=_parse_dt(row.get("observed_at") or row.get("created_at")),
            expires_at=_parse_dt(row.get("expires_at")),
        )


@dataclass
class RelationshipRecord:
    """Historical relationship between two accounts."""

    discord_id: int = 0
    related_discord_id: int = 0
    relationship_type: str = ""
    category: str = ""
    strength: str = "weak"
    confidence: float = 0.0
    reliability: float = 0.0
    occurrences: int = 1
    reason: str = ""
    fingerprint_version: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    first_seen_at: dt.datetime | None = None
    last_seen_at: dt.datetime | None = None
    expires_at: dt.datetime | None = None
    is_current: bool = True

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "RelationshipRecord":
        return cls(
            discord_id=int(row.get("discord_id") or 0),
            related_discord_id=int(row.get("related_discord_id") or 0),
            relationship_type=str(row.get("relationship_type") or ""),
            category=str(row.get("category") or ""),
            strength=str(row.get("strength") or "weak"),
            confidence=float(row.get("confidence") or 0.0),
            reliability=float(row.get("reliability") or 0.0),
            occurrences=int(row.get("occurrences") or 1),
            reason=str(row.get("reason") or ""),
            fingerprint_version=str(row.get("fingerprint_version") or ""),
            evidence=dict(row.get("evidence") or {}) if isinstance(row.get("evidence"), dict) else {},
            first_seen_at=_parse_dt(row.get("first_seen_at")),
            last_seen_at=_parse_dt(row.get("last_seen_at")),
            expires_at=_parse_dt(row.get("expires_at")),
            is_current=bool(row.get("is_current", True)),
        )


@dataclass
class Evidence:
    """Structured, explainable detection evidence.

    ``strength``, ``confidence``, ``reliability``, overall account risk and the
    final decision severity are separate concepts and are kept separate.
    """

    evidence_type: str
    source: str
    category: str
    confidence: float
    reliability: float
    observed_at: dt.datetime | None = None
    strength: str = "weak"
    related_account_id: int | None = None
    fingerprint_version: str = ""
    historical: bool = False
    conflicts: bool = False
    expires_at: dt.datetime | None = None
    reason: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_type": self.evidence_type,
            "source": self.source,
            "category": self.category,
            "strength": self.strength,
            "confidence": round(max(0.0, min(1.0, float(self.confidence))), 4),
            "reliability": round(max(0.0, min(1.0, float(self.reliability))), 4),
            "observed_at": _iso(self.observed_at),
            "related_account_id": self.related_account_id,
            "fingerprint_version": self.fingerprint_version,
            "historical": bool(self.historical),
            "conflicts": bool(self.conflicts),
            "expires_at": _iso(self.expires_at),
            "reason": self.reason,
            "details": dict(self.details),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Evidence":
        return cls(
            evidence_type=str(data.get("evidence_type") or ""),
            source=str(data.get("source") or ""),
            category=str(data.get("category") or ""),
            strength=str(data.get("strength") or "weak"),
            confidence=float(data.get("confidence") or 0.0),
            reliability=float(data.get("reliability") or 0.0),
            observed_at=_parse_dt(data.get("observed_at")),
            related_account_id=(
                int(data["related_account_id"])
                if data.get("related_account_id") is not None
                else None
            ),
            fingerprint_version=str(data.get("fingerprint_version") or ""),
            historical=bool(data.get("historical", False)),
            conflicts=bool(data.get("conflicts", False)),
            expires_at=_parse_dt(data.get("expires_at")),
            reason=str(data.get("reason") or ""),
            details=dict(data.get("details") or {}) if isinstance(data.get("details"), dict) else {},
        )
