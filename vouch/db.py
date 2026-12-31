"""PostgreSQL repository (asyncpg, plain SQL).

All timestamps are timezone-aware UTC datetimes. Only hashes and coarse data
are ever passed to this layer by the verification code.
"""

from __future__ import annotations

import datetime as dt
import json
import time
import uuid
from typing import Any, Iterable

import asyncpg

from .monitoring.metrics import record_db_connection_failure, record_db_query

from .anti_alt.models import FingerprintObservation, NetworkObservation
from .models import (
    HASH_KIND_FINGERPRINT,
    HASH_KIND_IP,
    HASH_KIND_SUBNET,
    HASH_STATUS_BANNED,
    HASH_STATUS_VERIFIED,
    STATUS_APPROVED,
    STATUS_BANNED,
    strip_location_fields,
)

UTC = dt.timezone.utc


def _primary_evidence_category(evidence: list[dict[str, Any]]) -> str:
    """Strongest evidence category for the evidence-category index."""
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


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


def _as_uuid(value: Any) -> uuid.UUID:
    return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))


async def _init_connection(conn: asyncpg.Connection) -> None:
    await conn.set_type_codec("jsonb", encoder=json.dumps, decoder=json.loads, schema="pg_catalog")
    await conn.set_type_codec("json", encoder=json.dumps, decoder=json.loads, schema="pg_catalog")


async def _timed_query(operation: str, awaitable: Any) -> Any:
    started = time.perf_counter()
    try:
        return await awaitable
    except Exception:
        record_db_query(operation, time.perf_counter() - started, failed=True)
        raise
    else:
        record_db_query(operation, time.perf_counter() - started)


class _TimedConnection:
    """Wraps an asyncpg connection to record query latency metrics."""

    def __init__(self, conn: Any) -> None:
        self._conn = conn

    def __getattr__(self, name: str) -> Any:
        return getattr(self._conn, name)

    async def fetch(self, *args: Any, **kwargs: Any) -> Any:
        return await _timed_query("fetch", self._conn.fetch(*args, **kwargs))

    async def fetchrow(self, *args: Any, **kwargs: Any) -> Any:
        return await _timed_query("fetchrow", self._conn.fetchrow(*args, **kwargs))

    async def fetchval(self, *args: Any, **kwargs: Any) -> Any:
        return await _timed_query("fetchval", self._conn.fetchval(*args, **kwargs))

    async def execute(self, *args: Any, **kwargs: Any) -> Any:
        return await _timed_query("execute", self._conn.execute(*args, **kwargs))

    async def executemany(self, *args: Any, **kwargs: Any) -> Any:
        return await _timed_query("executemany", self._conn.executemany(*args, **kwargs))


class _TimedAcquire:
    def __init__(self, pool: Any) -> None:
        self._pool = pool
        self._cm: Any = None

    async def __aenter__(self) -> _TimedConnection:
        self._cm = self._pool.acquire()
        conn = await self._cm.__aenter__()
        return _TimedConnection(conn)

    async def __aexit__(self, *exc: Any) -> Any:
        return await self._cm.__aexit__(*exc)


class _TimedPool:
    """Wraps an asyncpg pool with query timing and connection failure metrics."""

    def __init__(self, pool: Any) -> None:
        self._pool = pool

    def __getattr__(self, name: str) -> Any:
        return getattr(self._pool, name)

    def acquire(self) -> _TimedAcquire:
        return _TimedAcquire(self._pool)

    async def fetch(self, *args: Any, **kwargs: Any) -> Any:
        return await _timed_query("fetch", self._pool.fetch(*args, **kwargs))

    async def fetchrow(self, *args: Any, **kwargs: Any) -> Any:
        return await _timed_query("fetchrow", self._pool.fetchrow(*args, **kwargs))

    async def fetchval(self, *args: Any, **kwargs: Any) -> Any:
        return await _timed_query("fetchval", self._pool.fetchval(*args, **kwargs))

    async def execute(self, *args: Any, **kwargs: Any) -> Any:
        return await _timed_query("execute", self._pool.execute(*args, **kwargs))

    async def close(self) -> None:
        await self._pool.close()


class Repository:
    """Database access. Methods are intentionally small and explicit."""

    def __init__(self, pool: asyncpg.Pool) -> None:
        self.pool = pool

    # ------------------------------------------------------------------ setup
    @classmethod
    async def connect(cls, database_url: str, *, min_size: int = 1, max_size: int = 10) -> "Repository":
        if not database_url:
            raise RuntimeError("DATABASE_URL is not configured")
        try:
            pool = await asyncpg.create_pool(
                dsn=database_url,
                min_size=max(1, int(min_size)),
                max_size=max(1, int(max_size)),
                init=_init_connection,
                command_timeout=20,
            )
        except Exception:
            record_db_connection_failure()
            raise
        return cls(_TimedPool(pool))

    async def ping(self) -> bool:
        """Lightweight database connectivity check for readiness."""
        value = await self.pool.fetchval("select 1")
        return value == 1

    async def close(self) -> None:
        await self.pool.close()

    async def run_migrations(self) -> list[str]:
        """Apply plain SQL files from ./migrations in name order (idempotent)."""
        from pathlib import Path

        applied: list[str] = []
        migrations_dir = Path(__file__).resolve().parent.parent / "migrations"
        async with self.pool.acquire() as conn:
            await conn.execute(
                """
                create table if not exists schema_migrations (
                    name text primary key,
                    applied_at timestamptz not null default now()
                )
                """
            )
            for path in sorted(migrations_dir.glob("*.sql")):
                exists = await conn.fetchval("select 1 from schema_migrations where name = $1", path.name)
                if exists:
                    continue
                sql = path.read_text(encoding="utf-8")
                async with conn.transaction():
                    await conn.execute(sql)
                    await conn.execute("insert into schema_migrations (name) values ($1)", path.name)
                applied.append(path.name)
        return applied

    # ------------------------------------------------------------------ guilds
    async def ensure_guild(
        self, guild_id: int, name: str = "", defaults: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        defaults = defaults or {}
        row = await self.pool.fetchrow(
            """
            insert into guilds (id, name, hash_retention_days, review_retention_days)
            values ($1, $2, $3, $4)
            on conflict (id) do update set name = case when excluded.name <> '' then excluded.name else guilds.name end
            returning *
            """,
            guild_id,
            name,
            int(defaults.get("hash_retention_days", 90)),
            int(defaults.get("review_retention_days", 30)),
        )
        return dict(row)

    async def get_guild(self, guild_id: int) -> dict[str, Any] | None:
        row = await self.pool.fetchrow("select * from guilds where id = $1", guild_id)
        return dict(row) if row else None

    async def list_guilds(self) -> list[dict[str, Any]]:
        rows = await self.pool.fetch("select * from guilds order by name, id")
        return [dict(r) for r in rows]

    async def update_guild(self, guild_id: int, fields: dict[str, Any]) -> dict[str, Any] | None:
        allowed = {
            "name",
            "verified_role_id",
            "verification_channel_id",
            "log_channel_id",
            "review_threshold",
            "block_threshold",
            "weights",
            "hash_retention_days",
            "review_retention_days",
            "log_categories",
            "log_retention_days",
            "min_account_age_days",
            "security_settings",
            "alt_policy",
        }
        sets: list[str] = []
        args: list[Any] = []
        for i, (key, value) in enumerate(fields.items(), start=1):
            if key not in allowed:
                continue
            if key in ("weights", "log_categories", "security_settings"):
                value = dict(value or {})
            args.append(value)
            sets.append(f"{key} = ${i}")
        if not sets:
            return await self.get_guild(guild_id)
        args.append(guild_id)
        # Key names come from the allowlist above; values are bound parameters.
        sql = f"update guilds set {', '.join(sets)}, updated_at = now() where id = ${len(args)} returning *"  # nosec B608
        row = await self.pool.fetchrow(sql, *args)
        return dict(row) if row else None

    # ------------------------------------------------------------------ tokens
    async def create_token(
        self,
        token_hash: str,
        guild_id: int,
        discord_id: int,
        invite_code: str | None,
        join_method: str,
        expires_at: dt.datetime,
    ) -> None:
        await self.pool.execute(
            """
            insert into verification_tokens (token_hash, guild_id, discord_id, invite_code, join_method, expires_at)
            values ($1, $2, $3, $4, $5, $6)
            """,
            token_hash,
            guild_id,
            discord_id,
            invite_code,
            join_method,
            expires_at,
        )

    async def get_token(self, token_hash: str) -> dict[str, Any] | None:
        row = await self.pool.fetchrow("select * from verification_tokens where token_hash = $1", token_hash)
        return dict(row) if row else None

    async def consume_token(self, token_hash: str, now: dt.datetime) -> bool:
        """Atomically mark a token used. Returns True only for the first caller."""
        result = await self.pool.execute(
            """
            update verification_tokens set used_at = $2
            where token_hash = $1 and used_at is null and expires_at > $2
            """,
            token_hash,
            now,
        )
        return result.endswith(" 1")

    async def invalidate_tokens_for_user(self, guild_id: int, discord_id: int, now: dt.datetime | None = None) -> None:
        """Expire every unused link for a member in a guild (immediate rejection)."""
        now = now or _now()
        await self.pool.execute(
            """
            update verification_tokens set used_at = $3
            where guild_id = $1 and discord_id = $2 and used_at is null
            """,
            guild_id,
            discord_id,
            now,
        )

    async def count_tokens_for_user(self, guild_id: int, discord_id: int, since: dt.datetime) -> int:
        val = await self.pool.fetchval(
            "select count(*) from verification_tokens where guild_id = $1 and discord_id = $2 and created_at >= $3",
            guild_id,
            discord_id,
            since,
        )
        return int(val or 0)

    # ------------------------------------------------------------- oauth state
    async def create_oauth_state(self, state_hash: str, expires_at: dt.datetime) -> None:
        await self.pool.execute(
            """
            insert into oauth_states (state_hash, expires_at)
            values ($1, $2)
            on conflict (state_hash) do update set expires_at = greatest(oauth_states.expires_at, excluded.expires_at), used_at = null
            """,
            state_hash,
            expires_at,
        )

    async def consume_oauth_state(self, state_hash: str, now: dt.datetime) -> bool:
        result = await self.pool.execute(
            """
            update oauth_states set used_at = $2
            where state_hash = $1 and used_at is null and expires_at > $2
            """,
            state_hash,
            now,
        )
        return result.endswith(" 1")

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
        """Atomically consume a one-time token and create one active verification.

        A per-(guild, user) advisory lock serializes concurrent starts. Earlier
        active attempts for the same member are expired so two conflicting
        checks cannot stay open at once.
        """
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                token_row = await conn.fetchrow(
                    "select * from verification_tokens where token_hash = $1 for update",
                    token_hash,
                )
                if token_row is None:
                    return None
                if int(token_row["guild_id"]) != int(guild_id) or int(token_row["discord_id"]) != int(discord_id):
                    return None
                if token_row.get("used_at") is not None or token_row["expires_at"] <= now:
                    return None
                await conn.fetchval("select pg_advisory_xact_lock(hashtext($1)::bigint)", f"{guild_id}:{discord_id}")
                await conn.execute(
                    "update verification_tokens set used_at = $2 where token_hash = $1 and used_at is null",
                    token_hash,
                    now,
                )
                await conn.execute(
                    """
                    update verifications set status = 'expired', updated_at = $3
                    where guild_id = $1 and discord_id = $2 and status in ('pending','verifying','retry')
                    """,
                    guild_id,
                    discord_id,
                    now,
                )
                row = await conn.fetchrow(
                    """
                    insert into verifications
                        (guild_id, discord_id, username, display_name, invite_code, join_method,
                         token_hash, coarse_expires_at, expires_at, created_at, updated_at)
                    values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)
                    returning *
                    """,
                    guild_id,
                    discord_id,
                    username,
                    display_name,
                    token_row.get("invite_code"),
                    token_row.get("join_method") or "unknown",
                    token_hash,
                    now + dt.timedelta(days=review_retention_days),
                    now + dt.timedelta(days=review_retention_days),
                    now,
                )
                return dict(row) if row else None

    async def claim_verification_attempt(self, verification_id: Any, expected_attempts: int) -> int | None:
        """Atomically claim one check attempt (optimistic concurrency)."""
        val = await self.pool.fetchval(
            """
            update verifications set attempts = attempts + 1, updated_at = now()
            where id = $1 and attempts = $2 and status in ('pending','verifying','retry')
            returning attempts
            """,
            _as_uuid(verification_id),
            int(expected_attempts),
        )
        return int(val) if val is not None else None

    # ------------------------------------------------------------ verifications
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
        now = _now()
        row = await self.pool.fetchrow(
            """
            insert into verifications
                (guild_id, discord_id, username, display_name, invite_code, join_method,
                 token_hash, coarse_expires_at, expires_at, created_at, updated_at)
            values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)
            returning *
            """,
            guild_id,
            discord_id,
            username,
            display_name,
            invite_code,
            join_method,
            token_hash,
            now + dt.timedelta(days=review_retention_days),
            now + dt.timedelta(days=review_retention_days),
            now,
        )
        return dict(row)

    async def get_verification(self, verification_id: Any) -> dict[str, Any] | None:
        row = await self.pool.fetchrow("select * from verifications where id = $1", _as_uuid(verification_id))
        return dict(row) if row else None

    async def update_verification(self, verification_id: Any, fields: dict[str, Any]) -> dict[str, Any] | None:
        allowed = {
            "username",
            "display_name",
            "status",
            "verdict",
            "points",
            "clean_pct",
            "card",
            "invite_code",
            "join_method",
            "ip_hash",
            "subnet_hash",
            "fingerprint_hash",
            "review_reason",
            "attempts",
            "decided_at",
            "decided_by",
            "decision_note",
            "role_applied_at",
            "ban_applied_at",
            "log_posted_at",
            "coarse_expires_at",
            "expires_at",
            "rejection_code",
            "enforced",
            "alt_decision",
            "alt_confidence",
            "alt_risk",
            "alt_evidence",
        }
        sets: list[str] = []
        args: list[Any] = []
        for key, value in fields.items():
            if key not in allowed:
                continue
            if key == "card":
                value = strip_location_fields(dict(value)) if value is not None else None
            elif key == "alt_evidence":
                value = list(value) if value is not None else []
            args.append(value)
            sets.append(f"{key} = ${len(args)}")
        if not sets:
            return await self.get_verification(verification_id)
        args.append(_as_uuid(verification_id))
        # Key names come from the allowlist above; values are bound parameters.
        sql = f"update verifications set {', '.join(sets)}, updated_at = now() where id = ${len(args)} returning *"  # nosec B608
        row = await self.pool.fetchrow(sql, *args)
        return dict(row) if row else None

    async def list_verifications(self, guild_id: int, statuses: Iterable[str], limit: int = 50) -> list[dict[str, Any]]:
        statuses = list(statuses)
        rows = await self.pool.fetch(
            """
            select * from verifications
            where guild_id = $1 and status = any($2::text[])
            order by created_at desc
            limit $3
            """,
            guild_id,
            statuses,
            limit,
        )
        return [dict(r) for r in rows]

    async def list_verifications_by_discord(self, discord_id: int, limit: int = 20) -> list[dict[str, Any]]:
        rows = await self.pool.fetch(
            "select * from verifications where discord_id = $1 order by created_at desc limit $2",
            discord_id,
            limit,
        )
        return [dict(r) for r in rows]

    async def count_by_status(self, guild_id: int) -> dict[str, int]:
        rows = await self.pool.fetch(
            "select status, count(*) as n from verifications where guild_id = $1 group by status",
            guild_id,
        )
        return {r["status"]: int(r["n"]) for r in rows}

    async def status_counts(self, guild_id: int) -> dict[str, int]:
        return await self.count_by_status(guild_id)

    # ------------------------------------------------------------------ hashes
    async def find_hash_matches(self, guild_id: int, kind: str, hash_value: str) -> list[dict[str, Any]]:
        rows = await self.pool.fetch(
            """
            select discord_id, discord_name, status, verification_id, created_at
            from identity_hashes
            where guild_id = $1 and kind = $2 and hash = $3 and expires_at > now()
            order by created_at desc
            """,
            guild_id,
            kind,
            hash_value,
        )
        return [dict(r) for r in rows]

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
        """Store hashes. A kind may map to one hash or a list (for example the
        legacy and the stable device fingerprints)."""
        vid = _as_uuid(verification_id)
        async with self.pool.acquire() as conn:
            for kind in (HASH_KIND_IP, HASH_KIND_SUBNET, HASH_KIND_FINGERPRINT):
                value = hashes.get(kind)
                if not value:
                    continue
                values = value if isinstance(value, (list, tuple, set)) else [value]
                for item in values:
                    if not item:
                        continue
                    await conn.execute(
                        """
                        insert into identity_hashes
                            (guild_id, discord_id, discord_name, kind, hash, status, verification_id, expires_at)
                        values ($1, $2, $3, $4, $5, $6, $7, $8)
                        on conflict (guild_id, kind, hash, discord_id) do update
                        set status = excluded.status,
                            discord_name = excluded.discord_name,
                            verification_id = excluded.verification_id,
                            expires_at = greatest(identity_hashes.expires_at, excluded.expires_at)
                        """,
                        guild_id,
                        discord_id,
                        discord_name,
                        kind,
                        item,
                        status,
                        vid,
                        expires_at,
                    )

    async def set_discord_hashes_status(
        self, guild_id: int, discord_id: int, status: str, expires_at: dt.datetime | None = None
    ) -> None:
        if expires_at is not None:
            await self.pool.execute(
                "update identity_hashes set status = $3, expires_at = $4 where guild_id = $1 and discord_id = $2",
                guild_id,
                discord_id,
                status,
                expires_at,
            )
        else:
            await self.pool.execute(
                "update identity_hashes set status = $3 where guild_id = $1 and discord_id = $2",
                guild_id,
                discord_id,
                status,
            )

    async def recent_ip_accounts(self, guild_id: int, ip_hash: str, since: dt.datetime) -> int:
        val = await self.pool.fetchval(
            """
            select count(distinct discord_id) from identity_hashes
            where guild_id = $1 and kind = 'ip' and hash = $2 and created_at >= $3 and expires_at > now()
            """,
            guild_id,
            ip_hash,
            since,
        )
        return int(val or 0)

    async def recent_join_count(self, guild_id: int, invite_code: str, since: dt.datetime) -> int:
        val = await self.pool.fetchval(
            """
            select count(distinct discord_id) from verification_tokens
            where guild_id = $1 and invite_code = $2 and created_at >= $3
            """,
            guild_id,
            invite_code,
            since,
        )
        return int(val or 0)

    async def linked_accounts_for_hashes(
        self, guild_id: int, discord_id: int, hashes: dict[str, str]
    ) -> list[dict[str, Any]]:
        """Other guild members who share an IP, subnet or fingerprint hash."""
        ip_h = hashes.get(HASH_KIND_IP)
        fp_h = hashes.get(HASH_KIND_FINGERPRINT)
        sub_h = hashes.get(HASH_KIND_SUBNET)
        rows = await self.pool.fetch(
            """
            select discord_id,
                   max(discord_name) as discord_name,
                   array_agg(distinct kind) as kinds,
                   max(status) as status
            from identity_hashes
            where guild_id = $1 and discord_id <> $2 and expires_at > now()
              and (
                    (kind = 'ip' and hash = $3)
                 or (kind = 'fingerprint' and hash = $4)
                 or (kind = 'subnet' and hash = $5)
              )
            group by discord_id
            """,
            guild_id,
            discord_id,
            ip_h or "",
            fp_h or "",
            sub_h or "",
        )
        return [dict(r) for r in rows]

    # ---------------------------------------------------------------- banned list
    async def banned_names(self, guild_id: int, exclude_discord_id: int | None = None) -> list[str]:
        rows = await self.pool.fetch(
            "select username, display_name from banned_accounts where guild_id = $1 and discord_id <> $2",
            guild_id,
            exclude_discord_id or 0,
        )
        names: list[str] = []
        for r in rows:
            if r["username"]:
                names.append(r["username"])
            if r["display_name"] and r["display_name"] != r["username"]:
                names.append(r["display_name"])
        return names

    async def add_banned_account(
        self,
        guild_id: int,
        discord_id: int,
        username: str,
        display_name: str,
        reason: str,
        banned_by: int | None,
    ) -> None:
        await self.pool.execute(
            """
            insert into banned_accounts (guild_id, discord_id, username, display_name, reason, banned_by)
            values ($1, $2, $3, $4, $5, $6)
            on conflict (guild_id, discord_id) do update
            set username = excluded.username, display_name = excluded.display_name,
                reason = excluded.reason, banned_by = excluded.banned_by, banned_at = now()
            """,
            guild_id,
            discord_id,
            username,
            display_name,
            reason,
            banned_by,
        )

    async def list_banned(self, guild_id: int, limit: int = 200) -> list[dict[str, Any]]:
        rows = await self.pool.fetch(
            "select * from banned_accounts where guild_id = $1 order by banned_at desc limit $2",
            guild_id,
            limit,
        )
        return [dict(r) for r in rows]

    async def remove_banned(self, guild_id: int, discord_id: int) -> None:
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                await conn.execute(
                    "delete from banned_accounts where guild_id = $1 and discord_id = $2",
                    guild_id,
                    discord_id,
                )
                await conn.execute(
                    "delete from identity_hashes where guild_id = $1 and discord_id = $2 and status = 'banned'",
                    guild_id,
                    discord_id,
                )

    # --------------------------------------------------------------- mod decisions
    async def approve_verification(
        self,
        verification_id: Any,
        actor_id: int | None,
        actor_name: str,
        note: str = "",
        expires_at: dt.datetime | None = None,
    ) -> dict[str, Any] | None:
        vid = _as_uuid(verification_id)
        now = _now()
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    """
                    update verifications
                    set status = $2, verdict = 'pass', rejection_code = '', enforced = false,
                        decided_at = $3, decided_by = $4, decision_note = $5,
                        updated_at = $3, review_reason = '',
                        clean_pct = least(100, greatest(0, 100 - coalesce(points, 0))),
                        card = case when card is null then null
                                    else card || jsonb_build_object(
                                        'verdict', 'pass', 'review_reason', '',
                                        'rejection_code', '', 'enforced', false,
                                        'clean_pct', least(100, greatest(0, 100 - coalesce(points, 0))),
                                        'security_status', 'verified'
                                    ) end
                    where id = $1 and status = 'review'
                      and coalesce(rejection_code, '') <> 'prohibited_connection'
                    returning *
                    """,
                    vid,
                    STATUS_APPROVED,
                    now,
                    actor_id,
                    note or "approved by moderator",
                )
                if row is None:
                    return None
                if expires_at is None:
                    guild = await conn.fetchrow("select hash_retention_days from guilds where id = $1", row["guild_id"])
                    days = int(guild["hash_retention_days"]) if guild else 90
                    expires_at = now + dt.timedelta(days=days)
                await conn.execute(
                    "update identity_hashes set status = $3, expires_at = greatest(expires_at, $4) where guild_id = $1 and discord_id = $2",
                    row["guild_id"],
                    row["discord_id"],
                    HASH_STATUS_VERIFIED,
                    expires_at,
                )
                await conn.execute(
                    """
                    insert into audit_log (guild_id, actor_id, actor_name, action, target_type, target_id, details)
                    values ($1, $2, $3, 'verification.approved', 'discord_user', $4, $5)
                    """,
                    row["guild_id"],
                    actor_id,
                    actor_name,
                    str(row["discord_id"]),
                    {"verification_id": str(vid), "note": note, "card": strip_location_fields(row["card"])},
                )
                return dict(row)

    async def confirm_alt(
        self, verification_id: Any, actor_id: int | None, actor_name: str, note: str = ""
    ) -> dict[str, Any] | None:
        """Confirm an alt: ban the account, move its hashes to the banned list,
        inherit hashes onto this account, and flag linked accounts."""
        vid = _as_uuid(verification_id)
        now = _now()
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                v = await conn.fetchrow("select * from verifications where id = $1 for update", vid)
                if v is None:
                    return None
                guild = await conn.fetchrow("select hash_retention_days from guilds where id = $1", v["guild_id"])
                days = int(guild["hash_retention_days"]) if guild else 90
                expiry = now + dt.timedelta(days=days)
                row = await conn.fetchrow(
                    """
                    update verifications
                    set status = $2, verdict = 'block', clean_pct = 0,
                        decided_at = $3, decided_by = $4,
                        decision_note = $5, updated_at = $3, review_reason = '',
                        card = case when card is null then null
                                    else card || jsonb_build_object(
                                        'verdict', 'block', 'review_reason', '',
                                        'clean_pct', 0,
                                        'rejection_code', 'blocked', 'enforced', true,
                                        'security_status', 'blocked'
                                    ) end
                    where id = $1 returning *
                    """,
                    vid,
                    STATUS_BANNED,
                    now,
                    actor_id,
                    note or "confirmed alt by moderator",
                )
                await conn.execute(
                    """
                    insert into banned_accounts (guild_id, discord_id, username, display_name, reason, banned_by)
                    values ($1, $2, $3, $4, $5, $6)
                    on conflict (guild_id, discord_id) do update
                    set username = excluded.username, display_name = excluded.display_name,
                        reason = excluded.reason, banned_by = excluded.banned_by, banned_at = now()
                    """,
                    v["guild_id"],
                    v["discord_id"],
                    v["username"],
                    v["display_name"],
                    note or "confirmed alt by moderator",
                    actor_id,
                )
                # All hashes this account ever used in this guild become banned.
                await conn.execute(
                    """
                    update identity_hashes set status = $3, expires_at = greatest(expires_at, $4)
                    where guild_id = $1 and discord_id = $2
                    """,
                    v["guild_id"],
                    v["discord_id"],
                    HASH_STATUS_BANNED,
                    expiry,
                )
                # Inherit the hashes of the current verification too.
                for kind, value in (
                    (HASH_KIND_IP, v["ip_hash"]),
                    (HASH_KIND_SUBNET, v["subnet_hash"]),
                    (HASH_KIND_FINGERPRINT, v["fingerprint_hash"]),
                ):
                    if not value:
                        continue
                    await conn.execute(
                        """
                        insert into identity_hashes
                            (guild_id, discord_id, discord_name, kind, hash, status, verification_id, expires_at)
                        values ($1, $2, $3, $4, $5, $6, $7, $8)
                        on conflict (guild_id, kind, hash, discord_id) do update
                        set status = 'banned', expires_at = greatest(identity_hashes.expires_at, excluded.expires_at)
                        """,
                        v["guild_id"],
                        v["discord_id"],
                        v["username"],
                        kind,
                        value,
                        HASH_STATUS_BANNED,
                        vid,
                        expiry,
                    )

                # Flag linked accounts that share any stored hash with this account
                # (including every device fingerprint variant).
                linked_rows = await conn.fetch(
                    """
                    select distinct other.discord_id, other.discord_name
                    from identity_hashes mine
                    join identity_hashes other
                      on other.guild_id = mine.guild_id
                     and other.kind = mine.kind
                     and other.hash = mine.hash
                     and other.discord_id <> mine.discord_id
                    where mine.guild_id = $1 and mine.discord_id = $2
                      and other.expires_at > now()
                    """,
                    v["guild_id"],
                    v["discord_id"],
                )
                flagged: list[int] = []
                for link in linked_rows:
                    await conn.execute(
                        """
                        insert into account_flags (guild_id, discord_id, discord_name, reason, source_discord_id)
                        values ($1, $2, $3, $4, $5)
                        on conflict (guild_id, discord_id) where cleared_at is null do nothing
                        """,
                        v["guild_id"],
                        link["discord_id"],
                        link["discord_name"],
                        f"shares IP or device with banned account {v['discord_id']}",
                        v["discord_id"],
                    )
                    flagged.append(int(link["discord_id"]))

                await conn.execute(
                    """
                    insert into audit_log (guild_id, actor_id, actor_name, action, target_type, target_id, details)
                    values ($1, $2, $3, 'verification.alt_confirmed', 'discord_user', $4, $5)
                    """,
                    v["guild_id"],
                    actor_id,
                    actor_name,
                    str(v["discord_id"]),
                    {
                        "verification_id": str(vid),
                        "note": note,
                        "flagged_linked_accounts": flagged,
                        "card": strip_location_fields(v["card"]),
                    },
                )
                result = dict(row)
                result["flagged_linked_accounts"] = flagged
                return result

    # ------------------------------------------------------------------ flags
    async def list_flags(self, guild_id: int, include_cleared: bool = False) -> list[dict[str, Any]]:
        sql = "select * from account_flags where guild_id = $1"
        if not include_cleared:
            sql += " and cleared_at is null"
        sql += " order by created_at desc limit 200"
        rows = await self.pool.fetch(sql, guild_id)
        return [dict(r) for r in rows]

    async def clear_flag(self, guild_id: int, flag_id: int, actor_id: int | None, actor_name: str) -> None:
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    "update account_flags set cleared_at = now(), cleared_by = $3 where guild_id = $1 and id = $2 returning *",
                    guild_id,
                    flag_id,
                    actor_id,
                )
                if row:
                    await conn.execute(
                        """
                        insert into audit_log (guild_id, actor_id, actor_name, action, target_type, target_id, details)
                        values ($1, $2, $3, 'flag.cleared', 'discord_user', $4, $5)
                        """,
                        guild_id,
                        actor_id,
                        actor_name,
                        str(row["discord_id"]),
                        {"flag_id": flag_id},
                    )

    async def flags_pending_role_removal(self) -> list[dict[str, Any]]:
        rows = await self.pool.fetch(
            """
            select f.*, g.verified_role_id from account_flags f
            join guilds g on g.id = f.guild_id
            where f.cleared_at is null and f.role_removed_at is null and g.verified_role_id is not null
            order by f.created_at
            limit 50
            """
        )
        return [dict(r) for r in rows]

    async def mark_flag_role_removed(self, flag_id: int) -> None:
        await self.pool.execute("update account_flags set role_removed_at = now() where id = $1", flag_id)

    # ------------------------------------------------------------------ appeals
    async def create_appeal(
        self,
        guild_id: int,
        discord_id: int,
        username: str,
        verification_id: Any | None,
        message: str,
    ) -> dict[str, Any] | None:
        try:
            row = await self.pool.fetchrow(
                """
                insert into appeals (guild_id, discord_id, username, verification_id, message)
                values ($1, $2, $3, $4, $5) returning *
                """,
                guild_id,
                discord_id,
                username,
                _as_uuid(verification_id) if verification_id else None,
                message,
            )
            return dict(row) if row else None
        except asyncpg.UniqueViolationError:
            return None

    async def list_appeals(self, guild_id: int, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if status:
            rows = await self.pool.fetch(
                "select * from appeals where guild_id = $1 and status = $2 order by created_at desc limit $3",
                guild_id,
                status,
                limit,
            )
        else:
            rows = await self.pool.fetch(
                "select * from appeals where guild_id = $1 order by created_at desc limit $2",
                guild_id,
                limit,
            )
        return [dict(r) for r in rows]

    async def get_appeal(self, appeal_id: Any) -> dict[str, Any] | None:
        row = await self.pool.fetchrow("select * from appeals where id = $1", _as_uuid(appeal_id))
        return dict(row) if row else None

    async def open_appeal_for(self, guild_id: int, discord_id: int) -> dict[str, Any] | None:
        row = await self.pool.fetchrow(
            "select * from appeals where guild_id = $1 and discord_id = $2 and status = 'open'",
            guild_id,
            discord_id,
        )
        return dict(row) if row else None

    async def resolve_appeal(
        self,
        appeal_id: Any,
        approve: bool,
        actor_id: int | None,
        actor_name: str,
        note: str = "",
    ) -> dict[str, Any] | None:
        """Approve or deny an appeal. Approving whitelists the member's hashes
        and sets their latest blocked/review/banned verification to approved."""
        aid = _as_uuid(appeal_id)
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                appeal = await conn.fetchrow("select * from appeals where id = $1 for update", aid)
                if appeal is None or appeal["status"] != "open":
                    return None
                if approve:
                    latest = await conn.fetchrow(
                        """
                        select rejection_code from verifications
                        where guild_id = $1 and discord_id = $2
                        order by created_at desc limit 1
                        """,
                        appeal["guild_id"],
                        appeal["discord_id"],
                    )
                    if latest is not None and latest.get("rejection_code") == "prohibited_connection":
                        return None
                status = "approved" if approve else "denied"
                row = await conn.fetchrow(
                    """
                    update appeals set status = $2, resolved_at = now(), resolved_by = $3, resolution_note = $4
                    where id = $1 returning *
                    """,
                    aid,
                    status,
                    actor_id,
                    note,
                )
                guild = await conn.fetchrow("select hash_retention_days from guilds where id = $1", appeal["guild_id"])
                days = int(guild["hash_retention_days"]) if guild else 90
                expiry = _now() + dt.timedelta(days=days)
                if approve:
                    await conn.execute(
                        """
                        update identity_hashes set status = 'verified', expires_at = greatest(expires_at, $3)
                        where guild_id = $1 and discord_id = $2
                        """,
                        appeal["guild_id"],
                        appeal["discord_id"],
                        expiry,
                    )
                    await conn.execute(
                        "delete from banned_accounts where guild_id = $1 and discord_id = $2",
                        appeal["guild_id"],
                        appeal["discord_id"],
                    )
                    await conn.execute(
                        """
                        update account_flags set cleared_at = now(), cleared_by = $3
                        where guild_id = $1 and discord_id = $2 and cleared_at is null
                        """,
                        appeal["guild_id"],
                        appeal["discord_id"],
                        actor_id,
                    )
                    await conn.execute(
                        """
                        update appeals set status = 'denied', resolved_at = now(), resolved_by = $3,
                               resolution_note = 'Auto-denied: member already approved'
                        where guild_id = $1 and discord_id = $2 and status = 'open' and id <> $4
                        """,
                        appeal["guild_id"],
                        appeal["discord_id"],
                        actor_id,
                        aid,
                    )
                    target_verification = await conn.fetchrow(
                        """
                        select id from verifications
                        where guild_id = $1 and discord_id = $2
                        order by created_at desc limit 1
                        """,
                        appeal["guild_id"],
                        appeal["discord_id"],
                    )
                    if target_verification:
                        await conn.execute(
                            """
                            update verifications
                            set status = 'approved', verdict = 'pass', rejection_code = '',
                                enforced = false, decided_at = now(), decided_by = $2,
                                decision_note = $3, updated_at = now(), review_reason = '',
                                clean_pct = least(100, greatest(0, 100 - coalesce(points, 0))),
                                card = case when card is null then null
                                            else card || jsonb_build_object(
                                                'verdict', 'pass', 'review_reason', '',
                                                'rejection_code', '', 'enforced', false,
                                                'clean_pct', least(100, greatest(0, 100 - coalesce(points, 0))),
                                                'security_status', 'verified'
                                            ) end
                            where id = $1
                            """,
                            target_verification["id"],
                            actor_id,
                            note or "appeal approved",
                        )
                        await conn.execute(
                            "update verifications set status = 'expired' where guild_id = $1 and discord_id = $2 and id <> $3 and status in ('review','blocked','banned','retry')",
                            appeal["guild_id"],
                            appeal["discord_id"],
                            target_verification["id"],
                        )
                await conn.execute(
                    """
                    insert into audit_log (guild_id, actor_id, actor_name, action, target_type, target_id, details)
                    values ($1, $2, $3, $4, 'appeal', $5, $6)
                    """,
                    appeal["guild_id"],
                    actor_id,
                    actor_name,
                    "appeal.approved" if approve else "appeal.denied",
                    str(aid),
                    {"discord_id": appeal["discord_id"], "note": note},
                )
                return dict(row)

    # --------------------------------------------------------------- audit log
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
        await self.pool.execute(
            """
            insert into audit_log (guild_id, actor_id, actor_name, action, target_type, target_id, details)
            values ($1, $2, $3, $4, $5, $6, $7)
            """,
            guild_id,
            actor_id,
            actor_name,
            action,
            target_type,
            target_id,
            details or {},
        )

    async def list_audit(self, guild_id: int | None, limit: int = 100) -> list[dict[str, Any]]:
        if guild_id is None:
            rows = await self.pool.fetch("select * from audit_log order by created_at desc, id desc limit $1", limit)
        else:
            rows = await self.pool.fetch(
                "select * from audit_log where guild_id = $1 order by created_at desc, id desc limit $2",
                guild_id,
                limit,
            )
        return [dict(r) for r in rows]

    # ------------------------------------------------------------ bot work queue
    async def pending_role_grants(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = await self.pool.fetch(
            """
            select v.id, v.guild_id, v.discord_id, g.verified_role_id
            from verifications v join guilds g on g.id = v.guild_id
            where v.status = 'approved' and v.role_applied_at is null and g.verified_role_id is not null
            order by v.decided_at nulls first, v.created_at
            limit $1
            """,
            limit,
        )
        return [dict(r) for r in rows]

    async def mark_role_applied(self, verification_id: Any) -> None:
        await self.pool.execute(
            "update verifications set role_applied_at = now() where id = $1 and role_applied_at is null",
            _as_uuid(verification_id),
        )

    async def pending_ban_applications(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = await self.pool.fetch(
            """
            select id, guild_id, discord_id, decision_note from verifications
            where status = 'banned' and ban_applied_at is null
            order by decided_at nulls first, created_at
            limit $1
            """,
            limit,
        )
        return [dict(r) for r in rows]

    async def mark_ban_applied(self, verification_id: Any) -> None:
        await self.pool.execute(
            "update verifications set ban_applied_at = now() where id = $1", _as_uuid(verification_id)
        )

    async def pending_log_posts(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = await self.pool.fetch(
            """
            select v.id, v.guild_id, v.status, v.card, v.decided_at, v.verdict, v.points, v.clean_pct,
                   v.alt_decision, v.alt_confidence, v.alt_evidence, g.log_channel_id, g.security_settings
            from verifications v join guilds g on g.id = v.guild_id
            where g.log_channel_id is not null and v.log_posted_at is null
              and v.status in ('approved','review','blocked','banned')
              and v.card is not null
            order by v.updated_at
            limit $1
            """,
            limit,
        )
        return [dict(r) for r in rows]

    async def mark_log_posted(self, verification_id: Any) -> None:
        await self.pool.execute(
            "update verifications set log_posted_at = now() where id = $1", _as_uuid(verification_id)
        )

    # ---------------------------------------------------------- exemptions
    async def add_exemption(
        self,
        guild_id: int,
        discord_id: int,
        username: str,
        reason: str,
        created_by: int | None,
        expires_at: dt.datetime | None = None,
    ) -> dict[str, Any]:
        row = await self.pool.fetchrow(
            """
            insert into verification_exemptions (guild_id, discord_id, username, reason, created_by, expires_at)
            values ($1, $2, $3, $4, $5, $6)
            on conflict (guild_id, discord_id) do update
            set username = excluded.username, reason = excluded.reason,
                created_by = excluded.created_by, expires_at = excluded.expires_at, created_at = now()
            returning *
            """,
            guild_id,
            discord_id,
            username,
            reason,
            created_by,
            expires_at,
        )
        return dict(row)

    async def remove_exemption(self, guild_id: int, discord_id: int) -> bool:
        result = await self.pool.execute(
            "delete from verification_exemptions where guild_id = $1 and discord_id = $2",
            guild_id,
            discord_id,
        )
        return result.endswith(" 1")

    async def list_exemptions(self, guild_id: int, limit: int = 200) -> list[dict[str, Any]]:
        rows = await self.pool.fetch(
            "select * from verification_exemptions where guild_id = $1 order by created_at desc limit $2",
            guild_id,
            limit,
        )
        return [dict(r) for r in rows]

    async def is_exempt(self, guild_id: int, discord_id: int) -> bool:
        val = await self.pool.fetchval(
            """
            select 1 from verification_exemptions
            where guild_id = $1 and discord_id = $2
              and (expires_at is null or expires_at > now())
            """,
            guild_id,
            discord_id,
        )
        return bool(val)

    # ----------------------------------------------------- structured log events
    async def enqueue_log_event(
        self,
        guild_id: int,
        category: str,
        event_type: str,
        dedupe_key: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> int | None:
        """Insert a log event once per dedupe key. Returns the new id or None."""
        try:
            row = await self.pool.fetchrow(
                """
                insert into log_events (guild_id, category, event_type, dedupe_key, payload)
                values ($1, $2, $3, $4, $5)
                on conflict (guild_id, dedupe_key) where dedupe_key is not null do nothing
                returning id
                """,
                guild_id,
                category,
                event_type,
                dedupe_key,
                dict(payload or {}),
            )
            return int(row["id"]) if row else None
        except asyncpg.UniqueViolationError:
            return None

    async def pending_log_events(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = await self.pool.fetch(
            """
                            select e.*, g.log_channel_id, g.log_categories, g.security_settings, g.name as guild_name
            from log_events e join guilds g on g.id = e.guild_id
            where e.delivered_at is null and e.next_attempt_at <= now()
              and e.attempts < e.max_attempts
            order by e.created_at
            limit $1
            """,
            limit,
        )
        return [dict(r) for r in rows]

    async def mark_log_event_delivered(self, event_id: int, channel_id: int | None) -> None:
        await self.pool.execute(
            "update log_events set delivered_at = now(), channel_id = coalesce($2, channel_id), last_error = '' where id = $1",
            event_id,
            channel_id,
        )

    async def mark_log_event_retry(self, event_id: int, error: str, delay_seconds: int) -> None:
        await self.pool.execute(
            """
            update log_events
            set attempts = attempts + 1, last_error = $2,
                next_attempt_at = now() + make_interval(secs => $3)
            where id = $1
            """,
            event_id,
            error[:300],
            max(5, int(delay_seconds)),
        )

    async def list_log_events(
        self, guild_id: int, category: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        if category:
            rows = await self.pool.fetch(
                "select * from log_events where guild_id = $1 and category = $2 order by created_at desc limit $3",
                guild_id,
                category,
                limit,
            )
        else:
            rows = await self.pool.fetch(
                "select * from log_events where guild_id = $1 order by created_at desc limit $2",
                guild_id,
                limit,
            )
        return [dict(r) for r in rows]

    async def count_log_events_by_type(self, guild_id: int, since: dt.datetime | None = None) -> dict[str, int]:
        if since is None:
            rows = await self.pool.fetch(
                "select event_type, count(*) as n from log_events where guild_id = $1 group by event_type",
                guild_id,
            )
        else:
            rows = await self.pool.fetch(
                "select event_type, count(*) as n from log_events where guild_id = $1 and created_at >= $2 group by event_type",
                guild_id,
                since,
            )
        return {r["event_type"]: int(r["n"]) for r in rows}

    # --------------------------------------------------- anti-alt engine storage
    async def get_subject_fingerprint_observation(
        self,
        guild_id: int,
        discord_id: int,
        verification_id: Any,
    ) -> dict[str, Any] | None:
        """Return the stored fingerprint observation for one verification."""
        if not verification_id:
            return None
        row = await self.pool.fetchrow(
            """
            select *
            from fingerprint_observations
            where guild_id = $1 and discord_id = $2 and verification_id = $3
            order by observed_at desc
            limit 1
            """,
            guild_id,
            discord_id,
            _as_uuid(verification_id),
        )
        return dict(row) if row else None

    async def get_subject_network_observation(
        self,
        guild_id: int,
        discord_id: int,
        verification_id: Any,
    ) -> dict[str, Any] | None:
        """Return the stored network observation for one verification."""
        if not verification_id:
            return None
        row = await self.pool.fetchrow(
            """
            select *
            from network_observations
            where guild_id = $1 and discord_id = $2 and verification_id = $3
            order by observed_at desc
            limit 1
            """,
            guild_id,
            discord_id,
            _as_uuid(verification_id),
        )
        return dict(row) if row else None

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
        """Find other-account observations sharing at least one signal digest.

        Uses the fingerprint_signal_index lookup index instead of scanning the
        whole observation table.
        """
        keys = [str(key) for key in signal_digests.keys()][:64]
        digests = [str(signal_digests[key]) for key in keys]
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                """
                select o.*
                from fingerprint_observations o
                where o.guild_id = $1
                  and o.discord_id <> $2
                  and o.expires_at > $3
                  and (
                        o.device_hash = any($6::text[])
                     or o.browser_hash = any($7::text[])
                     or exists (
                            select 1
                            from fingerprint_signal_index i
                            where i.observation_id = o.id
                              and i.guild_id = $1
                              and (i.signal_key, i.digest) in (
                                  select k, d from unnest($4::text[], $5::text[]) as t(k, d)
                              )
                        )
                  )
                order by o.observed_at desc
                limit $8
                """,
                guild_id,
                exclude_discord_id,
                now,
                keys,
                digests,
                list(device_hashes or []),
                list(browser_hashes or []),
                max(1, int(limit)),
            )
        return [dict(r) for r in rows]

    async def find_network_overlap_observations(
        self,
        guild_id: int,
        exclude_discord_id: int,
        ip_hash: str,
        subnet_hash: str,
        now: dt.datetime,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        if not ip_hash and not subnet_hash:
            return []
        rows = await self.pool.fetch(
            """
            select * from network_observations
            where guild_id = $1 and discord_id <> $2 and expires_at > $3
              and (
                    ($4 <> '' and ip_hash = $4)
                 or ($5 <> '' and subnet_hash = $5)
              )
            order by observed_at desc
            limit $6
            """,
            guild_id,
            exclude_discord_id,
            now,
            ip_hash or "",
            subnet_hash or "",
            max(1, int(limit)),
        )
        return [dict(r) for r in rows]

    async def get_account_statuses(self, guild_id: int, discord_ids: Iterable[int]) -> dict[int, str]:
        ids = [int(i) for i in {int(x) for x in discord_ids if int(x) > 0}]
        if not ids:
            return {}
        out: dict[int, str] = {}
        rank = {"banned": 4, "verified": 3, "review": 2, "blocked": 1}

        def merge(account_id: int, status: str) -> None:
            existing = out.get(account_id, "unknown")
            if rank.get(status, 0) > rank.get(existing, 0):
                out[account_id] = status

        async with self.pool.acquire() as conn:
            banned = await conn.fetch(
                "select discord_id from banned_accounts where guild_id = $1 and discord_id = any($2::bigint[])",
                guild_id,
                ids,
            )
            for row in banned:
                merge(int(row["discord_id"]), "banned")
            rows = await conn.fetch(
                """
                select distinct on (discord_id) discord_id, status
                from verifications
                where guild_id = $1 and discord_id = any($2::bigint[])
                order by discord_id, created_at desc, updated_at desc
                """,
                guild_id,
                ids,
            )
            for row in rows:
                status = str(row["status"] or "unknown")
                if status == "approved":
                    merge(int(row["discord_id"]), "verified")
                elif status in ("banned", "review", "blocked"):
                    merge(int(row["discord_id"]), status)
            hashes = await conn.fetch(
                """
                select discord_id, status
                from identity_hashes
                where guild_id = $1 and discord_id = any($2::bigint[])
                """,
                guild_id,
                ids,
            )
            for row in hashes:
                status = str(row["status"] or "")
                if status in ("banned", "verified", "review"):
                    merge(int(row["discord_id"]), status)
        return out

    async def list_account_relationships(
        self,
        guild_id: int,
        discord_id: int,
        now: dt.datetime | None = None,
        include_expired: bool = False,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        now = now or _now()
        if include_expired:
            rows = await self.pool.fetch(
                """
                select * from account_relationships
                where guild_id = $1 and discord_id = $2 and is_current = true
                order by last_seen_at desc
                limit $3
                """,
                guild_id,
                discord_id,
                limit,
            )
        else:
            rows = await self.pool.fetch(
                """
                select * from account_relationships
                where guild_id = $1 and discord_id = $2 and is_current = true
                  and expires_at > $3
                order by last_seen_at desc
                limit $4
                """,
                guild_id,
                discord_id,
                now,
                limit,
            )
        return [dict(r) for r in rows]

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
        primary_category = _primary_evidence_category(evidence)
        await self.pool.execute(
            """
            insert into verification_evidence
                (guild_id, verification_id, discord_id, decision, primary_category,
                 correlation_confidence, account_risk, evidence)
            values ($1, $2, $3, $4, $5, $6, $7, $8)
            """,
            guild_id,
            _as_uuid(verification_id),
            discord_id,
            decision,
            primary_category,
            max(0.0, min(1.0, float(correlation_confidence))),
            int(account_risk),
            evidence,
        )

    async def record_anti_alt_result(
        self,
        *,
        guild_id: int,
        discord_id: int,
        verification_id: Any,
        fingerprint_observation: FingerprintObservation | None,
        network_observation: NetworkObservation | None,
        relationships: list[dict[str, Any]],
        decision: str,
        correlation_confidence: float,
        account_risk: int,
        evidence: list[dict[str, Any]],
        now: dt.datetime | None = None,
    ) -> None:
        """Persist observations, relationships and evidence in one transaction.

        Partial writes are rolled back if any insert fails. Concurrent checks
        for the same verification cannot create duplicate observations.
        """
        now = now or _now()
        vid = _as_uuid(verification_id) if verification_id else None
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                if fingerprint_observation is not None:
                    obs = fingerprint_observation
                    inserted = await conn.fetchrow(
                        """
                        insert into fingerprint_observations
                            (guild_id, discord_id, verification_id, algorithm_version,
                             browser_hash, device_hash, session_hash, signals,
                             privacy_flags, automation_flags, observed_at, expires_at)
                        values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                        on conflict (guild_id, discord_id, verification_id, algorithm_version, device_hash)
                        where verification_id is not null do nothing
                        returning id
                        """,
                        guild_id,
                        discord_id,
                        vid,
                        obs.algorithm_version,
                        obs.browser_hash,
                        obs.device_hash,
                        obs.session_hash,
                        {k: v.to_dict() for k, v in obs.signals.items()},
                        list(obs.privacy_flags),
                        list(obs.automation_flags),
                        obs.observed_at or now,
                        obs.expires_at or (now + dt.timedelta(days=90)),
                    )
                    if inserted is not None:
                        obs_id = int(inserted["id"])
                        for key, value in obs.signals.items():
                            if not value.digest:
                                continue
                            await conn.execute(
                                """
                                insert into fingerprint_signal_index
                                    (observation_id, guild_id, signal_key, digest)
                                values ($1, $2, $3, $4)
                                on conflict (observation_id, signal_key) do nothing
                                """,
                                obs_id,
                                guild_id,
                                key[:64],
                                value.digest,
                            )
                if network_observation is not None:
                    net = network_observation
                    await conn.execute(
                        """
                        insert into network_observations
                            (guild_id, discord_id, verification_id, ip_hash, subnet_hash,
                             network_type, observed_at, expires_at)
                        values ($1, $2, $3, $4, $5, $6, $7, $8)
                        on conflict (guild_id, discord_id, verification_id, ip_hash)
                        where verification_id is not null do nothing
                        """,
                        guild_id,
                        discord_id,
                        vid,
                        net.ip_hash,
                        net.subnet_hash,
                        net.network_type[:64],
                        net.observed_at or now,
                        net.expires_at or (now + dt.timedelta(days=90)),
                    )
                for row in relationships or []:
                    related = int(row.get("related_discord_id") or 0)
                    if not related or related == int(discord_id):
                        continue
                    last_vid = str(row.get("verification_id") or "")
                    await conn.execute(
                        """
                        insert into account_relationships
                            (guild_id, discord_id, related_discord_id, relationship_type,
                             category, strength, confidence, reliability, occurrences,
                             reason, fingerprint_version, evidence, verification_id,
                             last_verification_id, first_seen_at, last_seen_at, expires_at, is_current)
                        values ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9, $10, $11, $12, $13, $14, $15, $16, true)
                        on conflict (guild_id, discord_id, related_discord_id, relationship_type)
                        do update set
                            category = excluded.category,
                            strength = excluded.strength,
                            confidence = greatest(account_relationships.confidence, excluded.confidence),
                            reliability = greatest(account_relationships.reliability, excluded.reliability),
                            occurrences = account_relationships.occurrences + case
                                when account_relationships.last_verification_id <> excluded.last_verification_id then 1
                                else 0 end,
                            reason = excluded.reason,
                            fingerprint_version = excluded.fingerprint_version,
                            evidence = excluded.evidence,
                            verification_id = excluded.verification_id,
                            last_verification_id = excluded.last_verification_id,
                            first_seen_at = least(account_relationships.first_seen_at, excluded.first_seen_at),
                            last_seen_at = greatest(account_relationships.last_seen_at, excluded.last_seen_at),
                            expires_at = greatest(account_relationships.expires_at, excluded.expires_at),
                            is_current = true
                        """,
                        guild_id,
                        discord_id,
                        related,
                        str(row.get("relationship_type") or "unknown")[:64],
                        str(row.get("category") or "")[:32],
                        str(row.get("strength") or "weak")[:16],
                        max(0.0, min(1.0, float(row.get("confidence") or 0.0))),
                        max(0.0, min(1.0, float(row.get("reliability") or 0.0))),
                        str(row.get("reason") or "")[:500],
                        str(row.get("fingerprint_version") or "")[:32],
                        dict(row.get("evidence") or {}),
                        vid,
                        last_vid[:64],
                        row.get("first_seen_at") or now,
                        row.get("last_seen_at") or now,
                        row.get("expires_at") or (now + dt.timedelta(days=90)),
                    )
                await conn.execute(
                    """
                    insert into verification_evidence
                        (guild_id, verification_id, discord_id, decision, primary_category,
                         correlation_confidence, account_risk, evidence)
                    values ($1, $2, $3, $4, $5, $6, $7, $8)
                    """,
                    guild_id,
                    vid,
                    discord_id,
                    decision,
                    _primary_evidence_category(list(evidence or [])),
                    max(0.0, min(1.0, float(correlation_confidence))),
                    int(account_risk),
                    list(evidence or []),
                )

    # ------------------------------------------------------------ monitoring
    async def add_monitoring_incident(self, kind: str, severity: str, summary: str, value: float = 0.0) -> None:
        await self.pool.execute(
            """
            insert into operational_incidents (kind, severity, summary, value)
            values ($1, $2, $3, $4)
            """,
            str(kind)[:64],
            str(severity)[:16],
            str(summary)[:200],
            float(value),
        )

    async def list_monitoring_incidents(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = await self.pool.fetch(
            "select * from operational_incidents order by created_at desc limit $1",
            max(1, int(limit)),
        )
        return [dict(row) for row in rows]

    async def record_bot_heartbeat(
        self,
        instance_id: str,
        guild_count: int = 0,
        latency_ms: float | None = None,
    ) -> None:
        await self.pool.execute(
            """
            insert into bot_heartbeats (instance_id, guild_count, latency_ms, started_at, last_seen_at)
            values ($1, $2, $3, now(), now())
            on conflict (instance_id) do update set
                guild_count = excluded.guild_count,
                latency_ms = excluded.latency_ms,
                last_seen_at = now()
            """,
            str(instance_id)[:64],
            int(guild_count),
            latency_ms,
        )

    async def get_bot_heartbeat(self) -> dict[str, Any] | None:
        row = await self.pool.fetchrow("select * from bot_heartbeats order by last_seen_at desc limit 1")
        return dict(row) if row else None

    # ------------------------------------------------------------------ cleanup
    async def cleanup(self, now: dt.datetime | None = None) -> dict[str, int]:
        """Delete expired data. Safe to run often (bot runs it every 15 minutes)."""
        now = now or _now()
        counts: dict[str, int] = {}
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # 1. Expired hashes
                r = await conn.execute("delete from identity_hashes where expires_at <= $1", now)
                counts["hashes_deleted"] = int(r.split()[-1])
                # Anti-alt observations, relationships and evidence retention.
                r = await conn.execute("delete from fingerprint_observations where expires_at <= $1", now)
                counts["fingerprint_observations_deleted"] = int(r.split()[-1])
                r = await conn.execute("delete from network_observations where expires_at <= $1", now)
                counts["network_observations_deleted"] = int(r.split()[-1])
                r = await conn.execute("delete from account_relationships where expires_at <= $1", now)
                counts["relationships_deleted"] = int(r.split()[-1])
                r = await conn.execute(
                    "delete from verification_evidence where created_at < $1::timestamptz - interval '180 days'",
                    now,
                )
                counts["verification_evidence_deleted"] = int(r.split()[-1])

                # 2. Expired tokens (used or not, one day after expiry)
                r = await conn.execute(
                    "delete from verification_tokens where expires_at <= $1",
                    now - dt.timedelta(days=1),
                )
                counts["tokens_deleted"] = int(r.split()[-1])
                await conn.execute("delete from oauth_states where expires_at <= $1", now - dt.timedelta(days=1))

                # 3. Review queue cards expire: clear card data and hashes
                rows = await conn.fetch(
                    """
                    select id, guild_id, discord_id from verifications
                    where expires_at <= $1 and status in ('review','retry','verifying','pending')
                    """,
                    now,
                )
                for row in rows:
                    await conn.execute(
                        """
                        update verifications set status = 'expired', card = null, review_reason = '',
                               points = 0, clean_pct = 100, updated_at = now()
                        where id = $1
                        """,
                        row["id"],
                    )
                    await conn.execute(
                        "delete from identity_hashes where guild_id = $1 and discord_id = $2 and verification_id = $3 and status = 'review'",
                        row["guild_id"],
                        row["discord_id"],
                        row["id"],
                    )
                    await conn.execute(
                        """
                        insert into log_events (guild_id, category, event_type, dedupe_key, payload)
                        values ($1, 'verification', 'verification.expired', $2, $3)
                        on conflict (guild_id, dedupe_key) where dedupe_key is not null do nothing
                        """,
                        row["guild_id"],
                        f"verification:{row['id']}:expired",
                        {
                            "user_id": row["discord_id"],
                            "decision": "expired",
                            "risk": "low",
                            "summary": "Verification link or review card expired",
                        },
                    )
                counts["review_cards_expired"] = len(rows)

                # 4. Coarse data retention: strip geo/card data after its expiry
                r = await conn.execute(
                    """
                    update verifications set card = null
                    where coarse_expires_at <= $1 and card is not null
                    """,
                    now,
                )
                counts["cards_cleared"] = int(r.split()[-1])

                # 5. Strip card snapshots from old audit log entries
                r = await conn.execute(
                    """
                    update audit_log set details = details - 'card'
                    where details ? 'card' and created_at < $1::timestamptz - interval '90 days'
                    """,
                    now,
                )
                counts["audit_cards_cleared"] = int(r.split()[-1])

                # 6. Old audit entries for blocked verifications without card stay; audit is kept.
                r = await conn.execute(
                    "delete from verification_tokens where used_at is not null and used_at < $1::timestamptz - interval '7 days'",
                    now,
                )
                counts["used_tokens_deleted"] = int(r.split()[-1])

                # 7. Log event retention (per guild, default 30 days).
                r = await conn.execute(
                    """
                    delete from log_events e using guilds g
                    where e.guild_id = g.id and e.created_at < $1::timestamptz - make_interval(days => greatest(g.log_retention_days, 1))
                    """,
                    now,
                )
                counts["log_events_deleted"] = int(r.split()[-1])
                # Operational incidents and stale bot heartbeats are bounded.
                await conn.execute(
                    "delete from operational_incidents where created_at < $1::timestamptz - interval '30 days'",
                    now,
                )
                await conn.execute(
                    "delete from bot_heartbeats where last_seen_at < $1::timestamptz - interval '7 days'",
                    now,
                )
        return counts
