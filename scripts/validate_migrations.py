"""Validate forward-only migrations against a real PostgreSQL database.

Used by CI. Steps:
1. Apply migrations 001..005 as an existing deployment.
2. Insert legacy guild and verification rows.
3. Apply the remaining migrations with Repository.run_migrations().
4. Verify existing rows are intact, defaults/constraints are present and a
   second run applies nothing.

Usage:
    DATABASE_URL=postgresql://postgres:postgres@localhost:5432/vouch_test \
        python scripts/validate_migrations.py
"""

from __future__ import annotations

import asyncio
import datetime as dt
import os
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import asyncpg  # noqa: E402

from vouch.db import Repository  # noqa: E402

UTC = dt.timezone.utc


async def main() -> None:
    dsn = os.environ.get("DATABASE_URL", "").strip()
    if not dsn:
        raise SystemExit("DATABASE_URL is required")
    pool = await asyncpg.create_pool(dsn, min_size=1, max_size=4)
    try:
        migrations = sorted((ROOT / "migrations").glob("*.sql"))
        names = [p.name for p in migrations]
        assert names[:5] == [
            "001_init.sql",
            "002_cta_upgrade.sql",
            "003_security_hardening.sql",
            "004_anti_alt_engine.sql",
            "005_remove_stored_location.sql",
        ], names
        assert "006_monitoring_and_policy.sql" in names, names

        async with pool.acquire() as conn:
            await conn.execute(
                """
                create table if not exists schema_migrations (
                    name text primary key,
                    applied_at timestamptz not null default now()
                )
                """
            )
            for path in migrations[:5]:
                async with conn.transaction():
                    await conn.execute(path.read_text(encoding="utf-8"))
                    await conn.execute("insert into schema_migrations (name) values ($1)", path.name)

            # Seed an existing deployment before applying migration 006.
            await conn.execute(
                "insert into guilds (id, name, verified_role_id) values ($1, $2, $3)",
                1001,
                "Legacy Guild",
                4242,
            )
            vid = str(uuid.uuid4())
            now = dt.datetime.now(UTC)
            await conn.execute(
                """
                insert into verifications
                    (id, guild_id, discord_id, username, status, verdict, points, clean_pct,
                     coarse_expires_at, expires_at)
                values ($1, $2, $3, $4, 'approved', 'pass', 0, 100, $5, $6)
                """,
                uuid.UUID(vid),
                1001,
                900000000000000001,
                "legacyuser",
                now + dt.timedelta(days=30),
                now + dt.timedelta(days=30),
            )

        repo = Repository(pool)
        applied = await repo.run_migrations()
        assert applied == ["006_monitoring_and_policy.sql"], applied
        assert await repo.run_migrations() == [], "migrations must not re-apply"

        async with pool.acquire() as conn:
            legacy_guild = await conn.fetchrow("select * from guilds where id = 1001")
            legacy_verification = await conn.fetchrow("select * from verifications where id = $1", uuid.UUID(vid))
            assert legacy_guild["name"] == "Legacy Guild"
            assert legacy_guild["verified_role_id"] == 4242
            assert legacy_guild["alt_policy"] == "standard"
            assert legacy_verification["username"] == "legacyuser"
            assert legacy_verification["status"] == "approved"

            # Constraint rejects unsafe policy values.
            rejected = False
            try:
                await conn.execute("update guilds set alt_policy = 'unsafe-open' where id = 1001")
            except asyncpg.CheckViolationError:
                rejected = True
            assert rejected, "alt_policy check constraint must reject unknown policies"

            await conn.execute("update guilds set alt_policy = 'strict' where id = 1001")
            row = await conn.fetchrow("select alt_policy from guilds where id = 1001")
            assert row["alt_policy"] == "strict"

        await repo.add_monitoring_incident("database_down", "critical", "migration test incident", 1.0)
        incidents = await repo.list_monitoring_incidents(limit=5)
        assert incidents and incidents[0]["kind"] == "database_down"

        await repo.record_bot_heartbeat("ci-bot", guild_count=1, latency_ms=12.5)
        heartbeat = await repo.get_bot_heartbeat()
        assert heartbeat and heartbeat["instance_id"] == "ci-bot"

        print(f"migration validation passed: {len(names)} migrations, legacy data preserved")
    finally:
        await pool.close()


if __name__ == "__main__":
    asyncio.run(main())
