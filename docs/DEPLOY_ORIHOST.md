# Deploy the CTA Verification bot on Orihost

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

5. Start it. On first start the bot applies `migrations/*.sql`, prints `CTA Verification bot online as ...`, and syncs `/cta` commands.

## What the bot does

- On member join: resolves the invite code, stores a one-time token hash, DMs the link and posts it in the verify channel. No verified role is granted.
- Every 10 seconds: grants the verified role for approved verifications, bans confirmed alts, removes the role from flagged linked accounts, posts profile-card embeds to the log channel.
- Every 15 minutes: runs the cleanup worker (expired hashes, expired review cards, old tokens, expired OAuth state rows, old audit card snapshots).
- On first start the bot also applies migration `003_security_hardening.sql` (additive `oauth_states` table).

## Requirements in Discord

- Server Members Intent turned on in the Developer Portal.
- Bot permissions: Manage Roles, Ban Members, Send Messages, Embed Links, Read Message History.
- The bot role must be above the verified role.

## Health checks

- Logs show `CTA Verification bot online as <name>` at start.
- `/cta verification stats` and `/cta security overview` show configuration, queue and detection counts. `/cta help` lists every command group.
- If roles are not granted, check that the verified role ID is set and that the bot role is above it.
