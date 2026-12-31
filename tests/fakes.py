"""In-memory doubles for the repository, IP intel and Discord OAuth."""

from __future__ import annotations

import copy
import datetime as dt
import uuid
from typing import Any

from vouch.intel.base import IPInfo, IPProvider
from vouch.models import (
    HASH_STATUS_BANNED,
    HASH_STATUS_VERIFIED,
    STATUS_APPROVED,
    STATUS_BANNED,
    STATUS_EXPIRED,
    STATUS_REVIEW,
)
from vouch.web.oauth import DiscordUser

UTC = dt.timezone.utc


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


def _primary_category(evidence: list[dict[str, Any]] | None) -> str:
    best = ""
    best_confidence = -1.0
    for item in evidence or []:
        if not isinstance(item, dict):
            continue
        try:
            confidence = float(item.get("confidence") or 0.0)
        except (TypeError, ValueError):
            confidence = 0.0
        if confidence > best_confidence:
            best_confidence = confidence
            best = str(item.get("category") or "")[:32]
    return best


class FakeRepo:
    def __init__(self) -> None:
        self.guilds: dict[int, dict[str, Any]] = {}
        self.tokens: dict[str, dict[str, Any]] = {}
        self.verifications: dict[str, dict[str, Any]] = {}
        self.hashes: list[dict[str, Any]] = []
        self.banned: list[dict[str, Any]] = []
        self.flags: list[dict[str, Any]] = []
        self.appeals: dict[str, dict[str, Any]] = {}
        self.audit: list[dict[str, Any]] = []
        self.exemptions: dict[tuple[int, int], dict[str, Any]] = {}
        self.log_events: list[dict[str, Any]] = []
        self.oauth_states: dict[str, dict[str, Any]] = {}
        self.fingerprint_observations: list[dict[str, Any]] = []
        self.fingerprint_signal_index: list[dict[str, Any]] = []
        self.network_observations: list[dict[str, Any]] = []
        self.account_relationships: list[dict[str, Any]] = []
        self.verification_evidence: list[dict[str, Any]] = []
        self.fail_next_anti_alt_record = False
        self.fail_anti_alt_sources: set[str] = set()
        self.monitoring_incidents: list[dict[str, Any]] = []
        self.bot_heartbeat: dict[str, Any] | None = None
        self._appeal_seq = 0

    def _maybe_fail_source(self, source: str) -> None:
        if source in self.fail_anti_alt_sources:
            raise RuntimeError(f"simulated {source} retrieval failure")

    async def ping(self) -> bool:
        return True

    async def add_monitoring_incident(self, kind: str, severity: str, summary: str, value: float = 0.0) -> None:
        self.monitoring_incidents.append(
            {
                "id": len(self.monitoring_incidents) + 1,
                "kind": kind,
                "severity": severity,
                "summary": summary,
                "value": float(value),
                "created_at": _now(),
            }
        )

    async def list_monitoring_incidents(self, limit: int = 50) -> list[dict[str, Any]]:
        return copy.deepcopy(self.monitoring_incidents[-limit:][::-1])

    async def record_bot_heartbeat(
        self, instance_id: str, guild_count: int = 0, latency_ms: float | None = None
    ) -> None:
        self.bot_heartbeat = {
            "instance_id": instance_id,
            "guild_count": int(guild_count),
            "latency_ms": latency_ms,
            "last_seen_at": _now(),
        }

    async def get_bot_heartbeat(self) -> dict[str, Any] | None:
        return copy.deepcopy(self.bot_heartbeat)

    # ---- guilds
    async def ensure_guild(
        self, guild_id: int, name: str = "", defaults: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        defaults = defaults or {}
        if guild_id not in self.guilds:
            self.guilds[guild_id] = {
                "id": guild_id,
                "name": name,
                "verified_role_id": None,
                "verification_channel_id": None,
                "log_channel_id": None,
                "review_threshold": 25,
                "block_threshold": 55,
                "weights": {},
                "hash_retention_days": int(defaults.get("hash_retention_days", 90)),
                "review_retention_days": int(defaults.get("review_retention_days", 30)),
                "log_categories": {"verification": True, "security": True, "admin": True},
                "log_retention_days": 30,
                "min_account_age_days": 0,
                "alt_policy": "standard",
                "security_settings": {},
                "created_at": _now(),
                "updated_at": _now(),
            }
        elif name:
            self.guilds[guild_id]["name"] = name
        return copy.deepcopy(self.guilds[guild_id])

    async def get_guild(self, guild_id: int) -> dict[str, Any] | None:
        g = self.guilds.get(guild_id)
        return copy.deepcopy(g) if g else None

    async def list_guilds(self) -> list[dict[str, Any]]:
        return [copy.deepcopy(g) for g in self.guilds.values()]

    async def update_guild(self, guild_id: int, fields: dict[str, Any]) -> dict[str, Any] | None:
        g = self.guilds.get(guild_id)
        if not g:
            return None
        for k, v in fields.items():
            if k in g:
                g[k] = copy.deepcopy(v)
        g["updated_at"] = _now()
        return copy.deepcopy(g)

    # ---- tokens
    async def create_token(
        self,
        token_hash: str,
        guild_id: int,
        discord_id: int,
        invite_code: str | None,
        join_method: str,
        expires_at: dt.datetime,
    ) -> None:
        self.tokens[token_hash] = {
            "token_hash": token_hash,
            "guild_id": guild_id,
            "discord_id": discord_id,
            "invite_code": invite_code,
            "join_method": join_method,
            "created_at": _now(),
            "expires_at": expires_at,
            "used_at": None,
        }

    async def get_token(self, token_hash: str) -> dict[str, Any] | None:
        t = self.tokens.get(token_hash)
        return copy.deepcopy(t) if t else None

    async def consume_token(self, token_hash: str, now: dt.datetime) -> bool:
        t = self.tokens.get(token_hash)
        if not t or t["used_at"] is not None or t["expires_at"] <= now:
            return False
        t["used_at"] = now
        return True

    async def invalidate_tokens_for_user(self, guild_id: int, discord_id: int, now: dt.datetime | None = None) -> None:
        now = now or _now()
        for t in self.tokens.values():
            if t["guild_id"] == guild_id and t["discord_id"] == discord_id and t["used_at"] is None:
                t["used_at"] = now

    async def count_tokens_for_user(self, guild_id: int, discord_id: int, since: dt.datetime) -> int:
        return sum(
            1
            for t in self.tokens.values()
            if t["guild_id"] == guild_id and t["discord_id"] == discord_id and t["created_at"] >= since
        )

    async def create_oauth_state(self, state_hash: str, expires_at: dt.datetime) -> None:
        existing = self.oauth_states.get(state_hash)
        if existing:
            existing["expires_at"] = max(existing["expires_at"], expires_at)
            existing["used_at"] = None
            return
        self.oauth_states[state_hash] = {
            "state_hash": state_hash,
            "created_at": _now(),
            "expires_at": expires_at,
            "used_at": None,
        }

    async def consume_oauth_state(self, state_hash: str, now: dt.datetime) -> bool:
        row = self.oauth_states.get(state_hash)
        if not row or row["used_at"] is not None or row["expires_at"] <= now:
            return False
        row["used_at"] = now
        return True

    async def start_verification_from_token(
        self,
        *,
        token_hash: str,
        guild_id: int,
        discord_id: int,
        username: str,
        display_name: str,
        now: dt.datetime,
        review_retention_days: int,
    ) -> dict[str, Any] | None:
        token_row = self.tokens.get(token_hash)
        if not token_row:
            return None
        if token_row["guild_id"] != guild_id or token_row["discord_id"] != discord_id:
            return None
        if token_row["used_at"] is not None or token_row["expires_at"] <= now:
            return None
        token_row["used_at"] = now
        for v in self.verifications.values():
            if (
                v["guild_id"] == guild_id
                and v["discord_id"] == discord_id
                and v["status"] in ("pending", "verifying", "retry")
            ):
                v["status"] = "expired"
                v["updated_at"] = now
        return await self.create_verification(
            guild_id=guild_id,
            discord_id=discord_id,
            username=username,
            display_name=display_name,
            invite_code=token_row.get("invite_code"),
            join_method=token_row.get("join_method") or "unknown",
            token_hash=token_hash,
            review_retention_days=review_retention_days,
        )

    async def claim_verification_attempt(self, verification_id: Any, expected_attempts: int) -> int | None:
        v = self.verifications.get(str(verification_id))
        if not v:
            return None
        if v["status"] not in ("pending", "verifying", "retry"):
            return None
        if int(v["attempts"]) != int(expected_attempts):
            return None
        v["attempts"] = int(v["attempts"]) + 1
        v["updated_at"] = _now()
        return int(v["attempts"])

    # ---- verifications
    async def create_verification(
        self,
        guild_id: int,
        discord_id: int,
        username: str,
        display_name: str,
        invite_code: str | None,
        join_method: str,
        token_hash: str | None,
        review_retention_days: int,
    ) -> dict[str, Any]:
        vid = str(uuid.uuid4())
        now = _now()
        row = {
            "id": vid,
            "guild_id": guild_id,
            "discord_id": discord_id,
            "username": username,
            "display_name": display_name,
            "status": "verifying",
            "verdict": None,
            "points": 0,
            "clean_pct": 100,
            "card": None,
            "invite_code": invite_code,
            "join_method": join_method,
            "ip_hash": None,
            "subnet_hash": None,
            "fingerprint_hash": None,
            "review_reason": "",
            "attempts": 0,
            "token_hash": token_hash,
            "created_at": now,
            "updated_at": now,
            "decided_at": None,
            "decided_by": None,
            "decision_note": "",
            "role_applied_at": None,
            "ban_applied_at": None,
            "log_posted_at": None,
            "coarse_expires_at": now + dt.timedelta(days=review_retention_days),
            "expires_at": now + dt.timedelta(days=review_retention_days),
            "rejection_code": "",
            "enforced": False,
            "alt_decision": "",
            "alt_confidence": 0.0,
            "alt_risk": 0,
            "alt_evidence": [],
        }
        self.verifications[vid] = row
        return copy.deepcopy(row)

    async def get_verification(self, verification_id: Any) -> dict[str, Any] | None:
        v = self.verifications.get(str(verification_id))
        return copy.deepcopy(v) if v else None

    async def update_verification(self, verification_id: Any, fields: dict[str, Any]) -> dict[str, Any] | None:
        v = self.verifications.get(str(verification_id))
        if not v:
            return None
        for k, val in fields.items():
            if k in v:
                v[k] = copy.deepcopy(val)
        v["updated_at"] = _now()
        return copy.deepcopy(v)

    async def list_verifications(self, guild_id: int, statuses, limit: int = 50) -> list[dict[str, Any]]:
        statuses = list(statuses)
        rows = [v for v in self.verifications.values() if v["guild_id"] == guild_id and v["status"] in statuses]
        rows.sort(key=lambda r: r["created_at"], reverse=True)
        return [copy.deepcopy(r) for r in rows[:limit]]

    async def list_verifications_by_discord(self, discord_id: int, limit: int = 20) -> list[dict[str, Any]]:
        self._maybe_fail_source("account_history")
        rows = [v for v in self.verifications.values() if v["discord_id"] == discord_id]
        rows.sort(key=lambda r: r["created_at"], reverse=True)
        return [copy.deepcopy(r) for r in rows[:limit]]

    async def count_by_status(self, guild_id: int) -> dict[str, int]:
        out: dict[str, int] = {}
        for v in self.verifications.values():
            if v["guild_id"] == guild_id:
                out[v["status"]] = out.get(v["status"], 0) + 1
        return out

    # ---- hashes
    async def find_hash_matches(self, guild_id: int, kind: str, hash_value: str) -> list[dict[str, Any]]:
        if "hash_matches" in self.fail_anti_alt_sources:
            raise RuntimeError("simulated hash match retrieval failure")
        now = _now()
        return [
            copy.deepcopy(h)
            for h in self.hashes
            if h["guild_id"] == guild_id and h["kind"] == kind and h["hash"] == hash_value and h["expires_at"] > now
        ]

    async def upsert_hashes(
        self,
        guild_id: int,
        discord_id: int,
        discord_name: str,
        verification_id: Any,
        hashes: dict[str, Any],
        status: str,
        expires_at: dt.datetime,
    ) -> None:
        for kind, raw_value in hashes.items():
            values = raw_value if isinstance(raw_value, (list, tuple, set)) else [raw_value]
            for value in values:
                if not value:
                    continue
                existing = next(
                    (
                        h
                        for h in self.hashes
                        if h["guild_id"] == guild_id
                        and h["discord_id"] == discord_id
                        and h["kind"] == kind
                        and h["hash"] == value
                    ),
                    None,
                )
                if existing:
                    existing["status"] = status
                    existing["discord_name"] = discord_name
                    existing["verification_id"] = str(verification_id)
                    if expires_at > existing["expires_at"]:
                        existing["expires_at"] = expires_at
                else:
                    self.hashes.append(
                        {
                            "guild_id": guild_id,
                            "discord_id": discord_id,
                            "discord_name": discord_name,
                            "kind": kind,
                            "hash": value,
                            "status": status,
                            "verification_id": str(verification_id),
                            "created_at": _now(),
                            "expires_at": expires_at,
                        }
                    )

    async def set_discord_hashes_status(
        self, guild_id: int, discord_id: int, status: str, expires_at: dt.datetime | None = None
    ) -> None:
        for h in self.hashes:
            if h["guild_id"] == guild_id and h["discord_id"] == discord_id:
                h["status"] = status
                if expires_at:
                    h["expires_at"] = max(h["expires_at"], expires_at)

    # ---- anti-alt engine storage
    async def get_subject_fingerprint_observation(
        self, guild_id: int, discord_id: int, verification_id: Any
    ) -> dict[str, Any] | None:
        matches = [
            o
            for o in self.fingerprint_observations
            if o["guild_id"] == guild_id
            and o["discord_id"] == discord_id
            and str(o.get("verification_id")) == str(verification_id)
        ]
        if not matches:
            return None
        matches.sort(key=lambda o: o["observed_at"], reverse=True)
        return copy.deepcopy(matches[0])

    async def get_subject_network_observation(
        self, guild_id: int, discord_id: int, verification_id: Any
    ) -> dict[str, Any] | None:
        matches = [
            o
            for o in self.network_observations
            if o["guild_id"] == guild_id
            and o["discord_id"] == discord_id
            and str(o.get("verification_id")) == str(verification_id)
        ]
        if not matches:
            return None
        matches.sort(key=lambda o: o["observed_at"], reverse=True)
        return copy.deepcopy(matches[0])

    async def find_candidate_fingerprint_observations(
        self,
        guild_id: int,
        exclude_discord_id: int,
        signal_digests: dict[str, str],
        device_hashes: list[str],
        browser_hashes: list[str],
        now: dt.datetime,
        limit: int = 250,
    ) -> list[dict[str, Any]]:
        self._maybe_fail_source("fingerprint_candidates")
        wanted = set(signal_digests.values())
        device_set = set(device_hashes or [])
        browser_set = set(browser_hashes or [])
        rows: list[dict[str, Any]] = []
        for obs in sorted(self.fingerprint_observations, key=lambda o: o["observed_at"], reverse=True):
            if obs["guild_id"] != guild_id or obs["discord_id"] == exclude_discord_id:
                continue
            if obs["expires_at"] <= now:
                continue
            signals = obs.get("signals") or {}
            digests = {(v.get("digest") if isinstance(v, dict) else str(v)) for v in signals.values()}
            if obs.get("device_hash") in device_set or obs.get("browser_hash") in browser_set or bool(digests & wanted):
                rows.append(copy.deepcopy(obs))
            if len(rows) >= limit:
                break
        return rows

    async def find_network_overlap_observations(
        self,
        guild_id: int,
        exclude_discord_id: int,
        ip_hash: str,
        subnet_hash: str,
        now: dt.datetime,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        self._maybe_fail_source("network_history")
        rows = [
            copy.deepcopy(o)
            for o in self.network_observations
            if o["guild_id"] == guild_id
            and o["discord_id"] != exclude_discord_id
            and o["expires_at"] > now
            and ((ip_hash and o["ip_hash"] == ip_hash) or (subnet_hash and o["subnet_hash"] == subnet_hash))
        ]
        rows.sort(key=lambda o: o["observed_at"], reverse=True)
        return rows[:limit]

    async def get_account_statuses(self, guild_id: int, discord_ids) -> dict[int, str]:
        self._maybe_fail_source("account_statuses")
        ids = {int(i) for i in discord_ids if int(i) > 0}
        if not ids:
            return {}
        rank = {"banned": 4, "verified": 3, "review": 2, "blocked": 1}
        out: dict[int, str] = {}

        def merge(account_id: int, status: str) -> None:
            existing = out.get(account_id, "unknown")
            if rank.get(status, 0) > rank.get(existing, 0):
                out[account_id] = status

        for b in self.banned:
            if b["guild_id"] == guild_id and b["discord_id"] in ids:
                merge(int(b["discord_id"]), "banned")
        for h in self.hashes:
            if h["guild_id"] == guild_id and h["discord_id"] in ids:
                status = h.get("status") or ""
                if status in ("banned", "verified", "review"):
                    merge(int(h["discord_id"]), status)
        latest: dict[int, dict[str, Any]] = {}
        for v in self.verifications.values():
            if v["guild_id"] != guild_id or v["discord_id"] not in ids:
                continue
            prev = latest.get(int(v["discord_id"]))
            if prev is None or v["created_at"] >= prev["created_at"]:
                latest[int(v["discord_id"])] = v
        for account_id, v in latest.items():
            status = v.get("status")
            if status == "approved":
                merge(account_id, "verified")
            elif status in ("banned", "review", "blocked"):
                merge(account_id, status)
        return out

    async def list_account_relationships(
        self,
        guild_id: int,
        discord_id: int,
        now: dt.datetime | None = None,
        include_expired: bool = False,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        self._maybe_fail_source("relationships")
        now = now or _now()
        rows = [
            copy.deepcopy(r)
            for r in self.account_relationships
            if r["guild_id"] == guild_id
            and r["discord_id"] == discord_id
            and r.get("is_current", True)
            and (include_expired or r["expires_at"] > now)
        ]
        rows.sort(key=lambda r: r["last_seen_at"], reverse=True)
        return rows[:limit]

    async def save_verification_evidence(
        self,
        guild_id: int,
        verification_id: Any,
        discord_id: int,
        decision: str,
        correlation_confidence: float,
        account_risk: int,
        evidence: list[dict[str, Any]],
    ) -> None:
        self.verification_evidence.append(
            {
                "id": len(self.verification_evidence) + 1,
                "guild_id": guild_id,
                "verification_id": str(verification_id) if verification_id else None,
                "discord_id": discord_id,
                "decision": decision,
                "primary_category": _primary_category(evidence),
                "correlation_confidence": float(correlation_confidence),
                "account_risk": int(account_risk),
                "evidence": copy.deepcopy(evidence),
                "created_at": _now(),
            }
        )

    async def record_anti_alt_result(
        self,
        *,
        guild_id: int,
        discord_id: int,
        verification_id: Any,
        fingerprint_observation,
        network_observation,
        relationships: list[dict[str, Any]],
        decision: str,
        correlation_confidence: float,
        account_risk: int,
        evidence: list[dict[str, Any]],
        now: dt.datetime | None = None,
    ) -> None:
        """In-memory transaction-like write: all changes or none."""
        if self.fail_next_anti_alt_record:
            self.fail_next_anti_alt_record = False
            raise RuntimeError("simulated anti-alt storage failure")
        now = now or _now()
        obs_before = copy.deepcopy(self.fingerprint_observations)
        idx_before = copy.deepcopy(self.fingerprint_signal_index)
        net_before = copy.deepcopy(self.network_observations)
        rel_before = copy.deepcopy(self.account_relationships)
        ev_before = copy.deepcopy(self.verification_evidence)
        try:
            if fingerprint_observation is not None:
                obs = fingerprint_observation
                vid = str(verification_id) if verification_id else None
                key = (
                    guild_id,
                    discord_id,
                    vid,
                    obs.algorithm_version,
                    obs.device_hash,
                )
                exists = vid is not None and any(
                    (o["guild_id"], o["discord_id"], o.get("verification_id"), o["algorithm_version"], o["device_hash"])
                    == key
                    for o in self.fingerprint_observations
                )
                if not exists:
                    obs_id = len(self.fingerprint_observations) + 1
                    row = {
                        "id": obs_id,
                        "guild_id": guild_id,
                        "discord_id": discord_id,
                        "verification_id": vid,
                        "algorithm_version": obs.algorithm_version,
                        "browser_hash": obs.browser_hash,
                        "device_hash": obs.device_hash,
                        "session_hash": obs.session_hash,
                        "signals": {k: v.to_dict() for k, v in obs.signals.items()},
                        "privacy_flags": list(obs.privacy_flags),
                        "automation_flags": list(obs.automation_flags),
                        "observed_at": obs.observed_at or now,
                        "expires_at": obs.expires_at or (now + dt.timedelta(days=90)),
                    }
                    self.fingerprint_observations.append(row)
                    for sig_key, sig_val in obs.signals.items():
                        if not sig_val.digest:
                            continue
                        self.fingerprint_signal_index.append(
                            {
                                "observation_id": obs_id,
                                "guild_id": guild_id,
                                "signal_key": sig_key[:64],
                                "digest": sig_val.digest,
                            }
                        )
            if network_observation is not None:
                net = network_observation
                vid = str(verification_id) if verification_id else None
                exists = vid is not None and any(
                    o["guild_id"] == guild_id
                    and o["discord_id"] == discord_id
                    and o.get("verification_id") == vid
                    and o["ip_hash"] == net.ip_hash
                    for o in self.network_observations
                )
                if not exists:
                    self.network_observations.append(
                        {
                            "id": len(self.network_observations) + 1,
                            "guild_id": guild_id,
                            "discord_id": discord_id,
                            "verification_id": vid,
                            "ip_hash": net.ip_hash,
                            "subnet_hash": net.subnet_hash,
                            "network_type": net.network_type[:64],
                            "observed_at": net.observed_at or now,
                            "expires_at": net.expires_at or (now + dt.timedelta(days=90)),
                        }
                    )
            for row in relationships or []:
                related = int(row.get("related_discord_id") or 0)
                if not related or related == int(discord_id):
                    continue
                rel_type = str(row.get("relationship_type") or "unknown")[:64]
                existing = next(
                    (
                        r
                        for r in self.account_relationships
                        if r["guild_id"] == guild_id
                        and r["discord_id"] == discord_id
                        and r["related_discord_id"] == related
                        and r["relationship_type"] == rel_type
                    ),
                    None,
                )
                last_vid = str(row.get("verification_id") or "")[:64]
                if existing:
                    if existing.get("last_verification_id") != last_vid:
                        existing["occurrences"] = int(existing.get("occurrences", 1)) + 1
                    existing["confidence"] = max(
                        float(existing.get("confidence", 0.0)), float(row.get("confidence") or 0.0)
                    )
                    existing["reliability"] = max(
                        float(existing.get("reliability", 0.0)), float(row.get("reliability") or 0.0)
                    )
                    existing["strength"] = row.get("strength") or existing.get("strength")
                    existing["reason"] = row.get("reason") or existing.get("reason")
                    existing["category"] = row.get("category") or existing.get("category")
                    existing["fingerprint_version"] = row.get("fingerprint_version") or existing.get(
                        "fingerprint_version", ""
                    )
                    existing["evidence"] = copy.deepcopy(row.get("evidence") or {})
                    existing["last_verification_id"] = last_vid
                    existing["first_seen_at"] = min(existing["first_seen_at"], row.get("first_seen_at") or now)
                    existing["last_seen_at"] = max(existing["last_seen_at"], row.get("last_seen_at") or now)
                    existing["expires_at"] = max(existing["expires_at"], row.get("expires_at") or now)
                    existing["is_current"] = True
                else:
                    self.account_relationships.append(
                        {
                            "id": len(self.account_relationships) + 1,
                            "guild_id": guild_id,
                            "discord_id": discord_id,
                            "related_discord_id": related,
                            "relationship_type": rel_type,
                            "category": str(row.get("category") or "")[:32],
                            "strength": str(row.get("strength") or "weak")[:16],
                            "confidence": max(0.0, min(1.0, float(row.get("confidence") or 0.0))),
                            "reliability": max(0.0, min(1.0, float(row.get("reliability") or 0.0))),
                            "occurrences": 1,
                            "reason": str(row.get("reason") or "")[:500],
                            "fingerprint_version": str(row.get("fingerprint_version") or "")[:32],
                            "evidence": copy.deepcopy(row.get("evidence") or {}),
                            "verification_id": str(verification_id) if verification_id else None,
                            "last_verification_id": last_vid,
                            "first_seen_at": row.get("first_seen_at") or now,
                            "last_seen_at": row.get("last_seen_at") or now,
                            "expires_at": row.get("expires_at") or (now + dt.timedelta(days=90)),
                            "is_current": True,
                        }
                    )
            self.verification_evidence.append(
                {
                    "id": len(self.verification_evidence) + 1,
                    "guild_id": guild_id,
                    "verification_id": str(verification_id) if verification_id else None,
                    "discord_id": discord_id,
                    "decision": decision,
                    "primary_category": _primary_category(evidence),
                    "correlation_confidence": float(correlation_confidence),
                    "account_risk": int(account_risk),
                    "evidence": copy.deepcopy(evidence),
                    "created_at": now,
                }
            )
        except Exception:
            self.fingerprint_observations = obs_before
            self.fingerprint_signal_index = idx_before
            self.network_observations = net_before
            self.account_relationships = rel_before
            self.verification_evidence = ev_before
            raise

    async def recent_ip_accounts(self, guild_id: int, ip_hash: str, since: dt.datetime) -> int:
        self._maybe_fail_source("recent_ip_accounts")
        return len(
            {
                h["discord_id"]
                for h in self.hashes
                if h["guild_id"] == guild_id
                and h["kind"] == "ip"
                and h["hash"] == ip_hash
                and h["created_at"] >= since
                and h["expires_at"] > _now()
            }
        )

    async def recent_join_count(self, guild_id: int, invite_code: str, since: dt.datetime) -> int:
        self._maybe_fail_source("invite_activity")
        return len(
            {
                t["discord_id"]
                for t in self.tokens.values()
                if t["guild_id"] == guild_id and t["invite_code"] == invite_code and t["created_at"] >= since
            }
        )

    # ---- banned
    async def banned_names(self, guild_id: int, exclude_discord_id: int | None = None) -> list[str]:
        self._maybe_fail_source("banned_names")
        names: list[str] = []
        for b in self.banned:
            if b["guild_id"] == guild_id and b["discord_id"] != (exclude_discord_id or 0):
                if b["username"]:
                    names.append(b["username"])
                if b.get("display_name") and b["display_name"] != b["username"]:
                    names.append(b["display_name"])
        return names

    async def add_banned_account(
        self, guild_id: int, discord_id: int, username: str, display_name: str, reason: str, banned_by: int | None
    ) -> None:
        for b in self.banned:
            if b["guild_id"] == guild_id and b["discord_id"] == discord_id:
                b.update({"username": username, "display_name": display_name, "reason": reason, "banned_by": banned_by})
                return
        self.banned.append(
            {
                "guild_id": guild_id,
                "discord_id": discord_id,
                "username": username,
                "display_name": display_name,
                "reason": reason,
                "banned_by": banned_by,
                "banned_at": _now(),
            }
        )

    async def list_banned(self, guild_id: int, limit: int = 200) -> list[dict[str, Any]]:
        self._maybe_fail_source("banned_accounts")
        return [copy.deepcopy(b) for b in self.banned if b["guild_id"] == guild_id][:limit]

    async def remove_banned(self, guild_id: int, discord_id: int) -> None:
        self.banned = [b for b in self.banned if not (b["guild_id"] == guild_id and b["discord_id"] == discord_id)]
        self.hashes = [
            h
            for h in self.hashes
            if not (h["guild_id"] == guild_id and h["discord_id"] == discord_id and h["status"] == HASH_STATUS_BANNED)
        ]

    # ---- mod decisions
    async def approve_verification(
        self,
        verification_id: Any,
        actor_id: int | None,
        actor_name: str,
        note: str = "",
        expires_at: dt.datetime | None = None,
    ) -> dict[str, Any] | None:
        v = self.verifications.get(str(verification_id))
        if not v:
            return None
        if v.get("status") != STATUS_REVIEW or v.get("rejection_code") == "prohibited_connection":
            return None
        score_clean = max(0, min(100, 100 - int(v.get("points") or 0)))
        v.update(
            {
                "status": STATUS_APPROVED,
                "verdict": "pass",
                "rejection_code": "",
                "enforced": False,
                "clean_pct": score_clean,
                "decided_at": _now(),
                "decided_by": actor_id,
                "decision_note": note or "approved by moderator",
                "review_reason": "",
            }
        )
        if isinstance(v.get("card"), dict):
            v["card"].update(
                {
                    "verdict": "pass",
                    "review_reason": "",
                    "rejection_code": "",
                    "enforced": False,
                    "clean_pct": score_clean,
                    "security_status": "verified",
                }
            )
        expiry = expires_at or (_now() + dt.timedelta(days=90))
        for h in self.hashes:
            if h["guild_id"] == v["guild_id"] and h["discord_id"] == v["discord_id"]:
                h["status"] = HASH_STATUS_VERIFIED
                h["expires_at"] = max(h["expires_at"], expiry)
        self.audit.append(
            {
                "id": len(self.audit) + 1,
                "guild_id": v["guild_id"],
                "actor_id": actor_id,
                "actor_name": actor_name,
                "action": "verification.approved",
                "target_type": "discord_user",
                "target_id": str(v["discord_id"]),
                "details": {"verification_id": str(verification_id), "note": note, "card": copy.deepcopy(v["card"])},
                "created_at": _now(),
            }
        )
        return copy.deepcopy(v)

    async def confirm_alt(
        self, verification_id: Any, actor_id: int | None, actor_name: str, note: str = ""
    ) -> dict[str, Any] | None:
        v = self.verifications.get(str(verification_id))
        if not v:
            return None
        v.update(
            {
                "status": STATUS_BANNED,
                "verdict": "block",
                "clean_pct": 0,
                "decided_at": _now(),
                "decided_by": actor_id,
                "decision_note": note or "confirmed alt by moderator",
                "review_reason": "",
            }
        )
        if isinstance(v.get("card"), dict):
            v["card"].update(
                {
                    "verdict": "block",
                    "review_reason": "",
                    "clean_pct": 0,
                    "rejection_code": "blocked",
                    "enforced": True,
                    "security_status": "blocked",
                }
            )
        await self.add_banned_account(
            v["guild_id"],
            v["discord_id"],
            v["username"],
            v["display_name"],
            note or "confirmed alt by moderator",
            actor_id,
        )
        expiry = _now() + dt.timedelta(days=90)
        for h in self.hashes:
            if h["guild_id"] == v["guild_id"] and h["discord_id"] == v["discord_id"]:
                h["status"] = HASH_STATUS_BANNED
                h["expires_at"] = max(h["expires_at"], expiry)
        current = {"ip": v.get("ip_hash"), "subnet": v.get("subnet_hash"), "fingerprint": v.get("fingerprint_hash")}
        await self.upsert_hashes(
            v["guild_id"],
            v["discord_id"],
            v["username"],
            verification_id,
            {k: x for k, x in current.items() if x},
            HASH_STATUS_BANNED,
            expiry,
        )
        # linked accounts share any stored hash with the confirmed alt
        target_hashes = {
            h["hash"] for h in self.hashes if h["guild_id"] == v["guild_id"] and h["discord_id"] == v["discord_id"]
        }
        linked_ids: set[int] = set()
        for h in list(self.hashes):
            if h["guild_id"] == v["guild_id"] and h["discord_id"] != v["discord_id"] and h["hash"] in target_hashes:
                linked_ids.add(h["discord_id"])
        flagged: list[int] = []
        for other in sorted(linked_ids):
            if not any(
                f["guild_id"] == v["guild_id"] and f["discord_id"] == other and f["cleared_at"] is None
                for f in self.flags
            ):
                self.flags.append(
                    {
                        "id": len(self.flags) + 1,
                        "guild_id": v["guild_id"],
                        "discord_id": other,
                        "discord_name": "",
                        "reason": f"shares IP or device with banned account {v['discord_id']}",
                        "source_discord_id": v["discord_id"],
                        "created_at": _now(),
                        "role_removed_at": None,
                        "cleared_at": None,
                        "cleared_by": None,
                    }
                )
            flagged.append(other)
        self.audit.append(
            {
                "id": len(self.audit) + 1,
                "guild_id": v["guild_id"],
                "actor_id": actor_id,
                "actor_name": actor_name,
                "action": "verification.alt_confirmed",
                "target_type": "discord_user",
                "target_id": str(v["discord_id"]),
                "details": {
                    "verification_id": str(verification_id),
                    "note": note,
                    "flagged_linked_accounts": flagged,
                    "card": copy.deepcopy(v["card"]),
                },
                "created_at": _now(),
            }
        )
        out = copy.deepcopy(v)
        out["flagged_linked_accounts"] = flagged
        return out

    # ---- flags
    async def list_flags(self, guild_id: int, include_cleared: bool = False) -> list[dict[str, Any]]:
        return [
            copy.deepcopy(f)
            for f in self.flags
            if f["guild_id"] == guild_id and (include_cleared or f["cleared_at"] is None)
        ]

    async def clear_flag(self, guild_id: int, flag_id: int, actor_id: int | None, actor_name: str) -> None:
        for f in self.flags:
            if f["guild_id"] == guild_id and f["id"] == flag_id:
                f["cleared_at"] = _now()
                f["cleared_by"] = actor_id
                self.audit.append(
                    {
                        "id": len(self.audit) + 1,
                        "guild_id": guild_id,
                        "actor_id": actor_id,
                        "actor_name": actor_name,
                        "action": "flag.cleared",
                        "target_type": "discord_user",
                        "target_id": str(f["discord_id"]),
                        "details": {"flag_id": flag_id},
                        "created_at": _now(),
                    }
                )

    # ---- appeals
    async def create_appeal(
        self, guild_id: int, discord_id: int, username: str, verification_id: Any | None, message: str
    ) -> dict[str, Any] | None:
        if any(
            a["guild_id"] == guild_id and a["discord_id"] == discord_id and a["status"] == "open"
            for a in self.appeals.values()
        ):
            return None
        self._appeal_seq += 1
        aid = str(uuid.uuid4())
        row = {
            "id": aid,
            "guild_id": guild_id,
            "discord_id": discord_id,
            "username": username,
            "verification_id": str(verification_id) if verification_id else None,
            "message": message,
            "status": "open",
            "created_at": _now(),
            "resolved_at": None,
            "resolved_by": None,
            "resolution_note": "",
        }
        self.appeals[aid] = row
        return copy.deepcopy(row)

    async def list_appeals(self, guild_id: int, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        rows = [
            copy.deepcopy(a)
            for a in self.appeals.values()
            if a["guild_id"] == guild_id and (not status or a["status"] == status)
        ]
        rows.sort(key=lambda r: r["created_at"], reverse=True)
        return rows[:limit]

    async def get_appeal(self, appeal_id: Any) -> dict[str, Any] | None:
        a = self.appeals.get(str(appeal_id))
        return copy.deepcopy(a) if a else None

    async def open_appeal_for(self, guild_id: int, discord_id: int) -> dict[str, Any] | None:
        for a in self.appeals.values():
            if a["guild_id"] == guild_id and a["discord_id"] == discord_id and a["status"] == "open":
                return copy.deepcopy(a)
        return None

    async def resolve_appeal(
        self, appeal_id: Any, approve: bool, actor_id: int | None, actor_name: str, note: str = ""
    ) -> dict[str, Any] | None:
        a = self.appeals.get(str(appeal_id))
        if not a or a["status"] != "open":
            return None
        if approve:
            latest = None
            for v in self.verifications.values():
                if v["guild_id"] == a["guild_id"] and v["discord_id"] == a["discord_id"]:
                    if latest is None or v["created_at"] > latest["created_at"]:
                        latest = v
            if latest is not None and latest.get("rejection_code") == "prohibited_connection":
                return None
        a["status"] = "approved" if approve else "denied"
        a["resolved_at"] = _now()
        a["resolved_by"] = actor_id
        a["resolution_note"] = note
        if approve:
            await self.set_discord_hashes_status(a["guild_id"], a["discord_id"], HASH_STATUS_VERIFIED)
            self.banned = [
                b for b in self.banned if not (b["guild_id"] == a["guild_id"] and b["discord_id"] == a["discord_id"])
            ]
            for f in self.flags:
                if f["guild_id"] == a["guild_id"] and f["discord_id"] == a["discord_id"] and f["cleared_at"] is None:
                    f["cleared_at"] = _now()
            candidates = [
                v
                for v in self.verifications.values()
                if v["guild_id"] == a["guild_id"] and v["discord_id"] == a["discord_id"]
            ]
            target = max(candidates, key=lambda v: v["created_at"]) if candidates else None
            if target is not None:
                score_clean = max(0, min(100, 100 - int(target.get("points") or 0)))
                target.update(
                    {
                        "status": STATUS_APPROVED,
                        "verdict": "pass",
                        "rejection_code": "",
                        "enforced": False,
                        "clean_pct": score_clean,
                        "decided_at": _now(),
                        "decided_by": actor_id,
                        "decision_note": note or "appeal approved",
                        "review_reason": "",
                    }
                )
                if isinstance(target.get("card"), dict):
                    target["card"].update(
                        {
                            "verdict": "pass",
                            "review_reason": "",
                            "rejection_code": "",
                            "enforced": False,
                            "clean_pct": score_clean,
                            "security_status": "verified",
                        }
                    )
                for v in self.verifications.values():
                    if (
                        v is not target
                        and v["guild_id"] == a["guild_id"]
                        and v["discord_id"] == a["discord_id"]
                        and v["status"] in ("review", "blocked", "banned", "retry")
                    ):
                        v["status"] = STATUS_EXPIRED
        self.audit.append(
            {
                "id": len(self.audit) + 1,
                "guild_id": a["guild_id"],
                "actor_id": actor_id,
                "actor_name": actor_name,
                "action": "appeal.approved" if approve else "appeal.denied",
                "target_type": "appeal",
                "target_id": str(appeal_id),
                "details": {"discord_id": a["discord_id"], "note": note},
                "created_at": _now(),
            }
        )
        return copy.deepcopy(a)

    # ---- audit
    async def add_audit(
        self,
        guild_id: int | None,
        actor_id: int | None,
        actor_name: str,
        action: str,
        target_type: str = "",
        target_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        self.audit.append(
            {
                "id": len(self.audit) + 1,
                "guild_id": guild_id,
                "actor_id": actor_id,
                "actor_name": actor_name,
                "action": action,
                "target_type": target_type,
                "target_id": target_id,
                "details": copy.deepcopy(details or {}),
                "created_at": _now(),
            }
        )

    async def list_audit(self, guild_id: int | None, limit: int = 100) -> list[dict[str, Any]]:
        rows = [copy.deepcopy(a) for a in self.audit if guild_id is None or a["guild_id"] == guild_id]
        rows.sort(key=lambda r: r["id"], reverse=True)
        return rows[:limit]

    # ---- bot queues (not exercised by web tests)
    async def pending_role_grants(self, limit: int = 50) -> list[dict[str, Any]]:
        out = []
        for v in self.verifications.values():
            g = self.guilds.get(v["guild_id"])
            if v["status"] == STATUS_APPROVED and v["role_applied_at"] is None and g and g.get("verified_role_id"):
                out.append(
                    {
                        "id": v["id"],
                        "guild_id": v["guild_id"],
                        "discord_id": v["discord_id"],
                        "verified_role_id": g["verified_role_id"],
                    }
                )
        return out[:limit]

    async def mark_role_applied(self, verification_id: Any) -> None:
        v = self.verifications.get(str(verification_id))
        if v and v.get("role_applied_at") is None:
            v["role_applied_at"] = _now()

    async def pending_ban_applications(self, limit: int = 50) -> list[dict[str, Any]]:
        out = []
        for v in self.verifications.values():
            if v["status"] == STATUS_BANNED and v.get("ban_applied_at") is None:
                out.append(
                    {
                        "id": v["id"],
                        "guild_id": v["guild_id"],
                        "discord_id": v["discord_id"],
                        "decision_note": v.get("decision_note") or "",
                    }
                )
        return out[:limit]

    async def mark_ban_applied(self, verification_id: Any) -> None:
        v = self.verifications.get(str(verification_id))
        if v and v.get("ban_applied_at") is None:
            v["ban_applied_at"] = _now()

    async def flags_pending_role_removal(self, limit: int = 50) -> list[dict[str, Any]]:
        out = []
        for flag in self.flags:
            guild = self.guilds.get(flag["guild_id"])
            if not guild or not guild.get("verified_role_id"):
                continue
            if flag.get("cleared_at") is None and flag.get("role_removed_at") is None:
                row = copy.deepcopy(flag)
                row["verified_role_id"] = guild["verified_role_id"]
                out.append(row)
        return out[:limit]

    async def mark_flag_role_removed(self, flag_id: int) -> None:
        for flag in self.flags:
            if flag["id"] == flag_id:
                flag["role_removed_at"] = _now()

    async def pending_log_posts(self, limit: int = 50) -> list[dict[str, Any]]:
        out = []
        for v in self.verifications.values():
            if v.get("log_posted_at") is not None or not v.get("card"):
                continue
            if v["status"] not in ("approved", "review", "blocked", "banned"):
                continue
            g = self.guilds.get(v["guild_id"], {})
            if not g.get("log_channel_id"):
                continue
            row = copy.deepcopy(v)
            row["log_channel_id"] = g.get("log_channel_id")
            row["security_settings"] = copy.deepcopy(g.get("security_settings") or {})
            out.append(row)
        return out[:limit]

    async def mark_log_posted(self, verification_id: Any) -> None:
        v = self.verifications.get(str(verification_id))
        if v:
            v["log_posted_at"] = _now()

    async def add_exemption(
        self,
        guild_id: int,
        discord_id: int,
        username: str,
        reason: str,
        created_by: int | None,
        expires_at: dt.datetime | None = None,
    ) -> dict[str, Any]:
        row = {
            "guild_id": guild_id,
            "discord_id": discord_id,
            "username": username,
            "reason": reason,
            "created_by": created_by,
            "created_at": _now(),
            "expires_at": expires_at,
        }
        self.exemptions[(guild_id, discord_id)] = row
        return copy.deepcopy(row)

    async def remove_exemption(self, guild_id: int, discord_id: int) -> bool:
        return self.exemptions.pop((guild_id, discord_id), None) is not None

    async def list_exemptions(self, guild_id: int, limit: int = 200) -> list[dict[str, Any]]:
        rows = [copy.deepcopy(e) for e in self.exemptions.values() if e["guild_id"] == guild_id]
        return rows[:limit]

    async def is_exempt(self, guild_id: int, discord_id: int) -> bool:
        e = self.exemptions.get((guild_id, discord_id))
        if not e:
            return False
        return e["expires_at"] is None or e["expires_at"] > _now()

    async def enqueue_log_event(
        self,
        guild_id: int,
        category: str,
        event_type: str,
        dedupe_key: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> int | None:
        if dedupe_key and any(e["guild_id"] == guild_id and e.get("dedupe_key") == dedupe_key for e in self.log_events):
            return None
        row = {
            "id": len(self.log_events) + 1,
            "guild_id": guild_id,
            "category": category,
            "event_type": event_type,
            "dedupe_key": dedupe_key,
            "payload": copy.deepcopy(payload or {}),
            "channel_id": None,
            "attempts": 0,
            "max_attempts": 5,
            "next_attempt_at": _now(),
            "delivered_at": None,
            "last_error": "",
            "created_at": _now(),
        }
        self.log_events.append(row)
        return row["id"]

    async def pending_log_events(self, limit: int = 50) -> list[dict[str, Any]]:
        out = []
        for e in self.log_events:
            if e["delivered_at"] is None and e["attempts"] < e["max_attempts"]:
                g = self.guilds.get(e["guild_id"], {})
                row = copy.deepcopy(e)
                row["log_channel_id"] = g.get("log_channel_id")
                row["log_categories"] = copy.deepcopy(g.get("log_categories") or {})
                row["security_settings"] = copy.deepcopy(g.get("security_settings") or {})
                row["guild_name"] = g.get("name", "")
                out.append(row)
        return out[:limit]

    async def mark_log_event_delivered(self, event_id: int, channel_id: int | None) -> None:
        for e in self.log_events:
            if e["id"] == event_id:
                e["delivered_at"] = _now()
                e["channel_id"] = channel_id or e.get("channel_id")

    async def mark_log_event_retry(self, event_id: int, error: str, delay_seconds: int) -> None:
        for e in self.log_events:
            if e["id"] == event_id:
                e["attempts"] += 1
                e["last_error"] = error[:300]

    async def list_log_events(
        self, guild_id: int, category: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        rows = [
            copy.deepcopy(e)
            for e in self.log_events
            if e["guild_id"] == guild_id and (not category or e["category"] == category)
        ]
        rows.sort(key=lambda r: r["id"], reverse=True)
        return rows[:limit]

    async def count_log_events_by_type(self, guild_id: int, since: dt.datetime | None = None) -> dict[str, int]:
        out: dict[str, int] = {}
        for e in self.log_events:
            if e["guild_id"] == guild_id and (since is None or e["created_at"] >= since):
                out[e["event_type"]] = out.get(e["event_type"], 0) + 1
        return out

    async def cleanup(self, now: dt.datetime | None = None) -> dict[str, int]:
        now = now or _now()
        before = len(self.hashes)
        self.hashes = [h for h in self.hashes if h["expires_at"] > now]
        fp_before = len(self.fingerprint_observations)
        self.fingerprint_observations = [o for o in self.fingerprint_observations if o["expires_at"] > now]
        valid_ids = {o["id"] for o in self.fingerprint_observations}
        self.fingerprint_signal_index = [i for i in self.fingerprint_signal_index if i["observation_id"] in valid_ids]
        net_before = len(self.network_observations)
        self.network_observations = [o for o in self.network_observations if o["expires_at"] > now]
        rel_before = len(self.account_relationships)
        self.account_relationships = [r for r in self.account_relationships if r["expires_at"] > now]
        return {
            "hashes_deleted": before - len(self.hashes),
            "fingerprint_observations_deleted": fp_before - len(self.fingerprint_observations),
            "network_observations_deleted": net_before - len(self.network_observations),
            "relationships_deleted": rel_before - len(self.account_relationships),
        }


class FakeIntel(IPProvider):
    name = "fake"

    def __init__(self) -> None:
        self.flags_by_ip: dict[str, set[str]] = {}
        self.info_by_ip: dict[str, IPInfo] = {}
        self.default = IPInfo(
            country="US",
            city="Ashburn",
            asn="AS64500 Example Hosting",
            organization="Example ISP",
            timezone="America/New_York",
            flags=set(),
            source="fake",
        )
        self.seen_ips: list[str] = []

    async def lookup(self, ip: str) -> IPInfo:
        self.seen_ips.append(ip)
        base = self.info_by_ip.get(ip, self.default)
        return IPInfo(
            country=base.country,
            city=base.city,
            asn=base.asn,
            organization=base.organization,
            timezone=base.timezone,
            flags=set(base.flags) | set(self.flags_by_ip.get(ip, set())),
            source="fake",
        )


class FakeOAuth:
    def __init__(self) -> None:
        self.users: dict[str, DiscordUser] = {}
        self.guilds: dict[str, list[dict]] = {}
        self.last_code_challenge: str | None = None
        self.last_code_verifier: str | None = None

    def authorize_url(
        self,
        state: str,
        scopes: str = "identify",
        *,
        code_challenge: str | None = None,
        code_challenge_method: str = "S256",
    ) -> str:
        self.last_code_challenge = code_challenge
        base = f"https://discord.com/oauth2/authorize?client_id=test&state={state}&scope={scopes.replace(' ', '%20')}"
        if code_challenge:
            base += f"&code_challenge={code_challenge}&code_challenge_method=S256"
        return base

    async def exchange_code(self, code: str, code_verifier: str | None = None) -> str:
        self.last_code_verifier = code_verifier
        if code not in self.users:
            raise Exception("bad code")
        return code

    async def get_user(self, access_token: str) -> DiscordUser:
        return self.users[access_token]

    async def get_user_guilds(self, access_token: str) -> list[dict]:
        return self.guilds.get(access_token, [])
