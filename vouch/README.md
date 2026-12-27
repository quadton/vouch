# Vouch

Vouch is a privacy-first Discord verification bot. It keeps out alt accounts, VPNs, proxies and ban evaders. It was built as a safer, stronger alternative to Double Counter after the October 2026 breach.

- **No raw IPs, emails or raw device fingerprints are stored.** Only salted HMAC-SHA256 hashes and coarse data (country, city, ASN, network flags).
- **No analytics, no extra admin panels, no Redis.** One FastAPI web app, one bot process, one PostgreSQL database.
- **Free by default.** Bundled Tor and hosting ranges plus free geo lookup. An IPQualityScore key is optional.
- **Scores every check.** Every signal adds points. The total decides pass, moderator review or block. Every weight and threshold is configurable per server.

## How it works

1. A member joins. The bot gives no verified role. It sends a one-time verification link by DM (if DMs are open) and posts it in the verification channel.
2. The member opens the link and signs in with Discord OAuth2 (`identify`). This proves the account owner. The page reads the member's real IP from the request.
3. The page builds a browser fingerprint locally and posts it once with the browser timezone. The server hashes the IP, the /24 subnet and the fingerprint, runs the checks, builds a profile card and deletes the raw values.
4. The score picks the outcome:
   - **0–24 pass**: the bot grants the verified role.
   - **25–54 review**: the account is held in the moderator queue.
   - **55+ block**: blocked. If a VPN, proxy or Tor flag fired, the page shows "Turn off your VPN and try again" with a Retry button.
5. Moderators approve (hashes whitelisted as verified) or confirm an alt (account banned, hashes moved to the banned list, linked accounts flagged, verified role removed from flagged accounts). Appeals let real people ask for a review. Every action goes to the audit log.

## Signals and default weights

| Signal | Key | Points |
|---|---|---|
| Exact IP hash matches a banned alt | `ip_match_banned` | 60 |
| Device fingerprint hash matches a banned alt | `fingerprint_match_banned` | 45 |
| /24 subnet hash matches a banned alt | `subnet_match_banned` | 30 |
| Exact IP hash matches a verified member | `ip_match_verified` | 25 |
| Device fingerprint hash matches a verified member | `fingerprint_match_verified` | 20 |
| Name similarity > 0.85 to a banned account (leetspeak and case folded) | `name_similarity_banned` | 20 |
| IP is Tor | `ip_tor` | 50 |
| IP is a proxy | `ip_proxy` | 30 |
| IP is a VPN | `ip_vpn` | 25 |
| IP is datacenter / hosting | `ip_hosting` | 15 |
| 3+ different accounts from the same IP hash within 15 minutes | `ip_multi_account` | 25 |
| Account under 7 days old | `account_age_lt_7d` | 15 |
| Account under 30 days old | `account_age_lt_30d` | 8 |
| Default avatar | `default_avatar` | 10 |
| 5+ joins from the same invite code within 10 minutes | `join_burst_invite` | 15 |
| Browser timezone does not match IP country | `timezone_mismatch` | 10 |

Thresholds: 0–24 pass, 25–54 review, 55+ block. Clean percentage = 100 − points, clamped to 0–100. An account under 7 days old gets the 15 points only, not the 30-day 8 points too.

## Repository layout

```
vouch/
  config.py            environment settings
  crypto.py            peppered hashes, signed cookies and tokens
  scoring.py           weighted scoring engine (pure functions)
  models.py            statuses, profile card
  verify_service.py    one verification check, start to finish
  db.py                PostgreSQL repository (asyncpg, plain SQL)
  ratelimit.py         in-memory rate limiter
  intel/               IP providers: local fallback, optional IPQS, service chain
    data/              bundled hosting ranges, Tor exits, timezone map
  web/                 FastAPI app, routes, OAuth, templates, static files
  bot/bot.py           Discord gateway process (links, role grants, bans, logs, cleanup)
migrations/001_init.sql
api/index.py           Vercel serverless entry
run_web.py             local web server entry
scripts/update_intel.py  refresh bundled Tor / hosting / timezone data
tests/                 scoring, crypto and verify-flow tests
```

## Setup

### 1. Discord application

1. Create an application in the Discord Developer Portal (owner: Genesis). Save the **Application ID** and **Client Secret**.
2. Bot page: create the bot, save the **Bot Token**. Turn on **Server Members Intent**. Turn off Presence and Message Content intents (not needed).
3. OAuth2 page: add a redirect URL, for example `https://your-domain.example/auth/callback`. It must match `OAUTH_REDIRECT_URL` exactly.
4. Invite the bot with the `bot` and `applications.commands` scopes and permissions: Manage Roles, Ban Members, Send Messages, Embed Links, Read Message History, Manage Server (for setup). The bot role must sit above the verified role.

### 2. Database (Supabase)

1. Create a Supabase project. Copy the PostgreSQL connection string.
2. Set `DATABASE_URL`. Use the session/direct URL for the bot and web server. For Vercel serverless, use the pooled transaction URL.
3. Migrations run automatically on bot start (`Repository.run_migrations`). To apply by hand, run `migrations/001_init.sql` in the Supabase SQL editor.

### 3. Environment

Copy `.env.example` to `.env` and fill in the values. Never commit `.env`.

Generate two independent secrets:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Use one for `SESSION_SECRET` and one for `HASH_PEPPER`. Keep `HASH_PEPPER` stable: changing it makes old hashes unmatchable.

### 4. Install and test

```bash
python3.12 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest -q
```

### 5. Run locally

```bash
# Web app (verify page, dashboard, API)
python run_web.py                 # http://localhost:8000

# Bot (separate process, needs DISCORD_BOT_TOKEN)
python -m vouch.bot.bot      # or: python vouch/bot/bot.py
```

For local OAuth, set `OAUTH_REDIRECT_URL=http://localhost:8000/auth/callback` and `PUBLIC_BASE_URL=http://localhost:8000` in both the environment and the Discord portal.

### 6. Set up the server

In Discord, run `/vouch setup role:@Verified channel:#verify [logs:#vouch-logs]`. You can also set IDs in the dashboard under Settings.

Commands: `/vouch setup`, `/vouch status`, `/vouch link @member` (new one-time link), `/vouch panel` (posts a verification message with a persistent **Verify** button in the current channel).

## Deployment

### Bot on Orihost

The bot is a plain Python process. It needs Python 3.12 and outbound HTTPS to Discord and PostgreSQL.

```bash
# on Orihost (once)
git clone <repo> vouch && cd vouch
python3.12 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env    # fill values in the panel or in .env (never commit it)
```

Process command:

```bash
.venv/bin/python vouch/bot/bot.py
```

`python -m vouch.bot.bot` also works if the panel allows editing the command.

Working directory: the repo root. Set the environment variables in the Orihost panel. The bot applies migrations on start, grants roles, bans confirmed alts, posts log cards and runs the cleanup worker every 15 minutes. Run exactly one bot process.

### Web app on Vercel (optional)

`vercel.json` and `api/index.py` are included. Import the repo in Vercel, then set these environment variables in the project settings:

`DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`, `OAUTH_REDIRECT_URL` (your `https://.../auth/callback`), `PUBLIC_BASE_URL`, `DATABASE_URL` (pooled URL), `SESSION_SECRET`, `HASH_PEPPER`, `TRUST_PROXY_HEADERS=true`, `COOKIE_SECURE=true`, optional `IPQS_API_KEY`, optional `ENABLE_FREE_GEO_LOOKUP`, optional `SUPERADMIN_IDS`.

Add the Vercel callback URL to the Discord portal redirects. The verification and dashboard work on Vercel because the bot process on Orihost applies role and ban decisions from the database within about 10 seconds. **Do not try to run the bot on Vercel.**

In-memory rate limits apply per serverless instance. For strict global limits, keep the web app on one process or add platform-level rate limiting.

### Intel data refresh

Bundled files in `vouch/intel/data/` make Vouch work without any API key. Refresh them now and then:

```bash
python scripts/update_intel.py
```

`ENABLE_FREE_GEO_LOOKUP=false` turns off ip-api.com for a fully offline setup (flags still come from the bundled hosting and Tor ranges).

## Moderator dashboard

Open `/dashboard` and sign in with Discord. The dashboard shows servers where you have **Manage Server** and where Vouch is configured. Superadmins in `SUPERADMIN_IDS` see every server.

Tabs: Overview, Review queue (profile cards, Approve, Confirm alt), Flagged, Appeals, Banned list, Settings (role, channels, thresholds, weights, retention), Audit log. `/security` lists exactly what Vouch collects and why. `/privacy` holds the privacy policy draft for server owners.

JSON API (moderator session, writes need `X-CSRF-Token`): `/api/health`, `/api/guilds`, `/api/guilds/{id}/queue`, `/api/guilds/{id}/settings` (GET/PUT), `/api/guilds/{id}/audit`, `/api/guilds/{id}/banned`, `/api/guilds/{id}/appeals`, `POST /api/guilds/{id}/queue/{vid}/approve`, `POST /api/guilds/{id}/queue/{vid}/confirm-alt`, `POST /api/guilds/{id}/appeals/{aid}/approve|deny`.

## Data retention

- Hashes: deleted after `hash_retention_days` (default 90).
- Review queue cards, coarse geo data and uncarded review state: expire after `review_retention_days` (default 30).
- Old tokens: deleted one day after expiry.
- Audit card snapshots: stripped after 90 days; audit rows stay.
- The cleanup worker in the bot runs `Repository.cleanup()` every 15 minutes.

## Renaming

"Vouch" is a working name. It appears in templates (`vouch/web/templates`), the OAuth app name (Discord portal), the DM and channel text in `vouch/bot/bot.py`, and the docs. Search and replace as needed.

## Documentation

- [SECURITY.md](SECURITY.md) — threat model, data rules, controls and reporting.
- [PRIVACY.md](PRIVACY.md) — privacy policy draft for server owners.
- [docs/DEPLOY_ORIHOST.md](docs/DEPLOY_ORIHOST.md) — bot process on Orihost.
- [docs/DEPLOY_VERCEL.md](docs/DEPLOY_VERCEL.md) — web app on Vercel.

## Development helpers

- `scripts/update_intel.py` — refresh bundled Tor, hosting and timezone data.
- `scripts/smoke_db.py` — end-to-end check against a real local PostgreSQL. Needs `pip install pgserver` (development only). It applies the migration, runs verification, alt confirmation, inheritance, appeals and cleanup, then checks that no raw IP or fingerprint is in the database.
- `scripts/dev_preview_pg.py` — starts a throwaway local PostgreSQL and seeds a demo server for UI work.
