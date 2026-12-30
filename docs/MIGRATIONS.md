# Database migration guide

Migrations are plain SQL files in `migrations/`, applied in name order. Existing data must remain intact. Migrations are forward-only: do not edit a migration that has already been applied; add a new numbered file instead.

## Migration list

| File | Purpose | Destructive? |
|---|---|---|
| `001_init.sql` | Initial tables: guilds, tokens, verifications, identity hashes, audit, appeals, bans, flags | No (create if not exists) |
| `002_cta_upgrade.sql` | Guild age setting, exemptions, structured log events, logging columns | No (additive) |
| `003_security_hardening.sql` | `oauth_states` table | No (additive) |
| `004_anti_alt_engine.sql` | Fingerprint version registry, version columns and structured anti-alt observation/index/relationship/evidence tables | No (additive columns/tables and indexes) |
| `005_remove_stored_location.sql` | Strips stored country/city/network/organization from cards and audit card snapshots | Yes for those fields only (privacy cleanup, documented) |
| `006_monitoring_and_policy.sql` | `guilds.alt_policy` with check constraint, `operational_incidents`, `bot_heartbeats` | No (additive only) |

### Details for 005

`005_remove_stored_location.sql` removes location fields from existing JSON card and audit snapshot data. It does not delete rows. This was an intentional privacy cleanup; the application no longer stores those fields. Take a backup before applying it if you need to preserve historical values.

### Details for 006

`006_monitoring_and_policy.sql` is additive and idempotent where practical:

- Adds `guilds.alt_policy text not null default 'standard'` with `add column if not exists`. Existing guilds keep all current behavior and get `standard`.
- Adds a check constraint (`standard`, `high_risk_review`, `strict`); the constraint is dropped if it exists and recreated.
- Creates `operational_incidents` and `bot_heartbeats` with `create table if not exists` and indexes with `create index if not exists`.
- No existing rows are updated, rewritten or deleted.

## How migrations run

`Repository.run_migrations()` (`vouch/db.py`):

1. Creates `schema_migrations (name primary key, applied_at)` if needed.
2. Reads `migrations/*.sql` in sorted order.
3. Skips files already recorded.
4. For each new file, applies the SQL and inserts the filename in one transaction.
5. A failure rolls back that file's transaction and raises a clear exception with the file context; the migration is not recorded, so it can be retried after fixing the cause.

The bot calls `run_migrations()` on startup. The web app does not apply migrations automatically in production (serverless cold starts should be fast and predictable). Apply new migrations before deploying the web app.

## Applying by hand (Supabase SQL editor)

Run each new file in order, wrap it in your own transaction only if the SQL editor supports it, and record the filename in `schema_migrations`:

```sql
insert into schema_migrations (name) values ('006_monitoring_and_policy.sql')
on conflict (name) do nothing;
```

Alternatively, from a machine with Python and database access:

```bash
DATABASE_URL='postgresql://...' python - <<'PY'
import asyncio
from vouch.db import Repository
async def main():
    repo = await Repository.connect(__import__('os').environ['DATABASE_URL'])
    try:
        print(await repo.run_migrations())
    finally:
        await repo.close()
asyncio.run(main())
PY
```

## Safe procedure for production

1. Take a backup or confirm a recent restore point.
2. Review the SQL file (all files are plain SQL, no generated dynamic DDL).
3. Apply migrations during a low-traffic window; verify `/health/ready` returns `200`.
4. Run `Repository.run_migrations()` again; it must return `[]`.
5. Check legacy rows and settings in the dashboard.
6. Deploy the matching application version. Backward compatibility: the new code tolerates a missing `alt_policy` value by treating it as `standard`; old data has no `operational_incidents`/`bot_heartbeats` rows, and the monitoring UI shows empty states.

## Validation in CI

`.github/workflows/ci.yml` starts PostgreSQL 16 and runs `scripts/validate_migrations.py`. The script:

1. Applies migrations 001..005 as an existing deployment.
2. Inserts a legacy guild and verification row.
3. Runs `Repository.run_migrations()` and asserts only `006_monitoring_and_policy.sql` applies.
4. Re-runs migration application and asserts nothing applies.
5. Checks legacy rows are unchanged and the guild default policy is `standard`.
6. Verifies the policy check constraint rejects invalid values.
7. Verifies incident and bot heartbeat repository methods work.

Run locally with a real PostgreSQL database:

```bash
DATABASE_URL=postgresql://postgres:postgres@localhost:5432/vouch_test \
  python scripts/validate_migrations.py
```

## Rollback

There are no automatic down migrations because dropping columns or tables could destroy user data. To roll back:

- Restore the pre-migration database backup, or
- Deploy the previous application version (schema is additive and old code ignores new columns/tables for 006; 005 privacy removal is not reversible from the database alone).

Never drop or truncate production tables to "reset" migrations.
