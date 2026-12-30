# Deployment guide

Vouch has three runtime parts:

1. **Web app** (`python run_web.py` or Vercel function `api/index.py`): verification pages, OAuth callback, dashboard, API, health and metrics.
2. **Bot** (`python -m vouch.bot.bot`): Discord gateway process, role grants, log delivery, cleanup and heartbeat. Never runs on Vercel.
3. **PostgreSQL** (Supabase or self-hosted PostgreSQL 13+): stores configuration, hashed identifiers, verifications, anti-alt evidence and monitoring incidents/heartbeats.

Run exactly one bot process per `DISCORD_BOT_TOKEN`. The web app can run multiple instances when `REDIS_URL` is set for shared rate limits.

## Environment

Copy `.env.example` and fill in values. Never commit `.env` or real secrets.

### Mandatory in production web app

| Variable | Notes |
|---|---|
| `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET` | Discord application OAuth credentials |
| `OAUTH_REDIRECT_URL` | Exact registered callback URL |
| `PUBLIC_BASE_URL` | Public web base URL, no trailing slash |
| `DATABASE_URL` | PostgreSQL URL (pooled transaction URL for serverless; `sslmode=require` typically) |
| `SESSION_SECRET` | Signs sessions, OAuth state and token hashes; long random value |
| `HASH_PEPPER` | Keys all stored hashes; must equal the bot's value; long random value |

Production startup validates these and raises `RuntimeError` listing missing variable names (never values). Use `environment=production` (the default). `VOUCH_ENV=test`/`development` skips the check for local tools and tests.

### Mandatory for the bot

`DISCORD_BOT_TOKEN`, `DATABASE_URL`, `SESSION_SECRET`, `HASH_PEPPER` (the same pepper as the web app), and `PUBLIC_BASE_URL` for links in DMs.

### Optional integrations

- Providers: see [PROVIDERS.md](PROVIDERS.md).
- Shared rate limits: `REDIS_URL`.
- Error tracking: `SENTRY_DSN` (+ sampling variables).
- Metrics scraping: `MONITORING_TOKEN`.
- Alerts: `ALERT_WEBHOOK_URL` and `ALERT_*` thresholds.
- Superadmins: `SUPERADMIN_IDS` (comma-separated Discord IDs).
- Reverse proxy: `TRUST_PROXY_HEADERS`, `TRUSTED_PROXY_CIDRS`, `COOKIE_SECURE`, `HSTS_SECONDS`.
- Cloudflare (free plan): `TRUST_CLOUDFLARE_HEADERS`, `CLOUDFLARE_ONLY`, Turnstile keys and optional security-event polling. See [CLOUDFLARE.md](CLOUDFLARE.md).

Every variable is documented in [.env.example](../.env.example).

## Steps

1. Provision PostgreSQL and back it up before deploying a new version.
2. Apply migrations. The bot applies `migrations/*.sql` on start (`Repository.run_migrations`). A running web app does not apply migrations automatically. For a web-only deployment, apply new SQL files in order in the Supabase SQL editor or run the migration helper. See [MIGRATIONS.md](MIGRATIONS.md).
3. Configure environment variables on the web host and bot host. The web app must never receive `DISCORD_BOT_TOKEN`.
4. Register `OAUTH_REDIRECT_URL` in the Discord Developer Portal under OAuth2 -> Redirects.
5. Build and start the web app and the bot.
6. Check:
   - `GET /health/live` returns `{"status":"ok",...}`.
   - `GET /health/ready` returns `200` with `database: ok`; fix the database connection if it returns `503`.
   - `GET /health` shows provider status and bot status (`online` after the bot's first heartbeat).
   - A clean verification and a review/block case work.
7. Optional: configure Prometheus to scrape `/metrics` with `Authorization: Bearer $MONITORING_TOKEN`, and configure an external probe on `/health/ready`.

## Reverse proxy and client IPs

- Set `TRUST_PROXY_HEADERS=true` only behind a trusted proxy.
- Set `TRUSTED_PROXY_CIDRS` to the proxy network ranges. An empty or malformed list fails closed and ignores forwarded headers.
- `TRUST_PROXY_HEADERS=true` with an empty list does **not** trust every address.
- Left-most forwarded entries are not trusted. The chain is walked from the connecting peer and stops at the first untrusted address.
- Set `COOKIE_SECURE=true` when served over HTTPS. HSTS is enabled automatically over HTTPS when `COOKIE_SECURE=true` or `HSTS_SECONDS` is above 0.

## Health checks, graceful shutdown and startup

- Use `/health/live` for liveness probes and `/health/ready` for readiness probes. Readiness checks the database with a 3s timeout and returns `503` when it fails.
- On SIGTERM/SIGINT the web app cancels monitoring tasks, logs `app_shutdown` and closes the repository, intelligence client, OAuth client and limiter with isolated error handling so one failure does not block the others.
- The bot handles SIGTERM/SIGINT, cancels its decision/cleanup/monitoring tasks and closes the Discord connection.
- If mandatory production secrets are missing, the web app logs `startup_configuration_invalid` with the missing names and refuses to start.

## Secret rotation

- **HASH_PEPPER**: move the old value to `HASH_PEPPER_PREVIOUS`, set the new value in `HASH_PEPPER`, deploy web app and bot together. Lookups accept both values while the previous pepper remains. Remove `HASH_PEPPER_PREVIOUS` after the hash retention window and redeploy. Replacing the pepper without a previous value makes old hashes unmatchable.
- **SESSION_SECRET**: generate a new long random value and deploy. All sessions, OAuth states and open one-time links are invalidated; users sign in again.
- **DISCORD_CLIENT_SECRET** / provider keys / `MONITORING_TOKEN`: rotate in the provider portal and environment, then redeploy. Never put them in URLs or logs.
- **Discord bot token**: reset in the Developer Portal, update the bot host only, restart the bot.

## Backups and recovery

- Enable automated PostgreSQL backups (Supabase provides daily backups/PITR on paid plans; self-hosted: `pg_dump` schedule plus WAL archiving).
- Before every migration, take a backup or confirm the latest restore point.
- To restore: restore the database backup, then redeploy the matching application version. Migrations are forward-only; there are no destructive down migrations.
- Test restoration regularly. The application stores no raw IPs, emails or fingerprints, so a database leak has a smaller blast radius than the old analytics-tool design.

## Retention and cleanup

The bot cleanup worker runs periodically and removes expired hashes, review cards, OAuth states, monitoring incidents older than 30 days and bot heartbeats older than 7 days. Per-guild retention defaults are `HASH_RETENTION_DAYS=90` and `REVIEW_RETENTION_DAYS=30`; structured evidence records are removed by the cleanup logic after their retention period (180 days for verification evidence).

## Platform-specific guides

- [Vercel deployment](DEPLOY_VERCEL.md)
- [Orihost bot deployment](DEPLOY_ORIHOST.md)
