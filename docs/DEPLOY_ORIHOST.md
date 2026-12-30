# Deploy the Vouch bot on Orihost

The bot is one long-running Python process. It holds `DISCORD_BOT_TOKEN` and is the only process that changes roles or bans.

## Steps

1. On Orihost, create a Python 3.12 application from the repository (or upload the repo folder).
2. Install dependencies and create the environment file:

   ```bash
   python3.12 -m venv .venv
   .venv/bin/pip install -r requirements.txt
   cp .env.example .env
   ```

3. Fill the environment variables in the Orihost panel (preferred) or in `.env`:

   Required: `DISCORD_BOT_TOKEN`, `DATABASE_URL`, `SESSION_SECRET`, `HASH_PEPPER`, `PUBLIC_BASE_URL`.
   Optional: `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`, `OAUTH_REDIRECT_URL` (the bot uses `PUBLIC_BASE_URL` only to build links), `IPQS_API_KEY`, `IPINFO_TOKEN`, `MAXMIND_ACCOUNT_ID`, `MAXMIND_LICENSE_KEY`, `IP2PROXY_API_KEY`, `ENABLE_FREE_GEO_LOOKUP` (default false; context only), `HASH_PEPPER_PREVIOUS` (rotation only), `INTEL_CACHE_DIR`, `INTEL_REFRESH_ENABLED`, `REDIS_URL`, `HASH_RETENTION_DAYS`, `REVIEW_RETENTION_DAYS`, `TOKEN_TTL_MINUTES`.

4. Set the process command:

   ```bash
   .venv/bin/python vouch/bot/bot.py
   ```

   Working directory: the repository root. Keep the process count at 1.

5. Start it. On first start the bot applies `migrations/*.sql`, prints the bot online message with its instance ID, and syncs `/cta` commands.

## What the bot does

- On member join: resolves the invite code, stores a one-time token hash, DMs the link and posts it in the verify channel. No verified role is granted.
- Every 10 seconds: grants the verified role for approved verifications, bans confirmed alts, removes the role from flagged linked accounts, posts profile-card embeds to the log channel.
- Every 15 minutes: runs the cleanup worker (expired hashes, expired review cards, old tokens, expired OAuth state rows, old audit card snapshots).
- Every 30 seconds: writes a heartbeat to `bot_heartbeats` (instance ID, guild count, gateway latency) and updates bot health metrics. Heartbeats older than 7 days are removed by cleanup.
- On first start the bot applies pending `migrations/*.sql` in order, including `006_monitoring_and_policy.sql` (additive `guilds.alt_policy`, `operational_incidents`, `bot_heartbeats`). No existing data is deleted or rewritten by migration 006.
- Handles SIGINT/SIGTERM by cancelling background tasks, closing the gateway connection and logging `bot_shutdown`.

## Requirements in Discord

- Server Members Intent turned on in the Developer Portal.
- Bot permissions: Manage Roles, Ban Members, Send Messages, Embed Links, Read Message History.
- The bot role must be above the verified role.

## Health checks

- Logs show the bot online message and structured JSON events (`bot_shutdown`, gateway disconnects/resumes, background failures) at start.
- `GET /health` on the web app reports Discord bot status from the heartbeat (`online`, `stale` or `unknown`); the monitoring dashboard shows the same data.
- The bot process records heartbeat every 30 seconds; check database connectivity if status is `unknown`.
- `/cta verification stats` and `/cta security overview` show configuration, queue and detection counts. `/cta help` lists every command group.
- If roles are not granted, check that the verified role ID is set and that the bot role is above it.

- The bot uses the same `HASH_PEPPER`, `SESSION_SECRET`, `DATABASE_URL` and `PUBLIC_BASE_URL` as the web app. Do not set `DISCORD_BOT_TOKEN` on the web host or Vercel.
- Optional `LOG_LEVEL` / `LOG_FORMAT` control structured logging. Optional `ANTI_ALT_RETRIEVAL_FAILURE_POLICY` (`retry` default or `review`) and `ANTI_ALT_QUERY_TIMEOUT_SECONDS` control degraded anti-alt handling.
- Bot monitoring data (heartbeat, events, failures) contains no member data or secrets. See `docs/MONITORING.md` and `docs/DEPLOYMENT.md`.
