# CTA Verification (Vouch)

CTA Verification is a privacy-first Discord verification bot. It keeps out alt accounts, VPNs, proxies and ban evaders. It was built as a safer, stronger alternative to Double Counter after the October 2026 breach.

- **Private verification links by design.** Links go only in a DM (when a moderator requests one) or in an ephemeral Discord reply. The bot never posts a personal verification URL or token in a public channel. If DMs are closed, the member clicks **Verify** or runs `/cta verify` for a private link.
- **Immediate enforcement.** A confirmed VPN, proxy or Tor connection ends verification at once: the link is invalidated, the attempt is rejected, no hashes are saved, no role is granted, no review bypass exists and the decision cannot be appealed. Provider outages and uncertain results do not trigger this rule.
- **CTA Verification profile cards.** Black-and-silver PNG cards built with Pillow (2x supersampled). Members see their own card; moderators get a separate private view with risk information. Cards never show raw network addresses, fingerprints or provider data.
- **Structured logging.** Verification, security and admin events are stored in `log_events` and delivered to Discord with retries, category filters, duplicate prevention and configurable retention. Logging failures never crash verification.
- **No raw IPs, emails or raw device fingerprints are stored.** Only salted HMAC-SHA256 hashes and coarse data (country, city, ASN, network flags).
- **No analytics, no extra admin panels, no Redis.** One FastAPI web app, one bot process, one PostgreSQL database.
- **Free by default.** Bundled Tor and hosting ranges plus free geo lookup. An IPQualityScore key is optional.
- **Scores every check.** Every signal adds points. The total decides pass, moderator review or block. Every weight and threshold is configurable per server. Confirmed prohibited connections override the score.

## How it works

1. A member joins. The bot gives no verified role and sends no DM. The member gets a private one-time link from the **Verify** panel button or `/cta verify`.
2. The member opens the link and signs in with Discord OAuth2 (`identify`). This proves the account owner. The link is tied to that Discord user ID and works once. The page reads the member's real network address from the request.
3. The page builds two device signals locally and posts them once with the browser timezone: a full browser fingerprint and a stable device fingerprint (screen size without orientation, platform, hardware, canvas and WebGL signature). The server hashes the network address, the /24 (IPv4) or /64 (IPv6) subnet and both fingerprints, runs the checks, builds a profile card and deletes the raw values.
4. The result is decided:
   - **Confirmed VPN, proxy or Tor**: rejected immediately. The token is invalidated, no hashes are stored, no role is granted, no retry page and no moderator-review bypass. A security log event is queued.
   - **Minimum account age not met** (when configured): rejected immediately.
   - **Exempt member**: approved automatically (confirmed prohibited connections are still rejected).
   - **0–24 pass**: the bot grants the verified role.
   - **25–54 review**: the account is held in the moderator queue.
   - **55+ block**: blocked.
5. Moderators approve (hashes whitelisted as verified) or confirm an alt (account banned, hashes moved to the banned list, linked accounts flagged, verified role removed from flagged accounts). Appeals let real people ask for a review, except confirmed prohibited-connection rejections. Every action goes to the audit log and the structured log queue.

## Signals and default weights

| Signal | Key | Points |
|---|---|---|
| Exact IP hash matches a banned alt | `ip_match_banned` | 60 |
| Device fingerprint hash matches a banned alt | `fingerprint_match_banned` | 45 |
| /24 subnet hash matches a banned alt | `subnet_match_banned` | 30 |
| Exact IP hash matches a verified member | `ip_match_verified` | 25 |
| Device fingerprint hash matches a verified member | `fingerprint_match_verified` | 25 |
| /24 or /64 subnet hash matches a verified member | `subnet_match_verified` | 10 |
| Exact IP hash matches an account in review | `ip_match_pending` | 20 |
| Device fingerprint hash matches an account in review | `fingerprint_match_pending` | 25 |
| Username or display name similarity > 0.85 to a banned account (leetspeak and case folded) | `name_similarity_banned` | 20 |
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
  card.py              CTA Verification PNG profile card renderer (user and moderator views)
  logging_system.py    structured event catalog, scrubbing, Discord log embeds
  assets/              bundled Roboto fonts for profile cards (Apache 2.0)
  bot/bot.py           Discord gateway process (private links, grouped slash commands, role grants, bans, log delivery, cleanup)
migrations/001_init.sql
migrations/002_cta_upgrade.sql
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
3. Migrations run automatically on bot start (`Repository.run_migrations`). To apply by hand, run `migrations/001_init.sql` and then `migrations/002_cta_upgrade.sql` in the Supabase SQL editor.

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

In Discord, run `/cta verification setup role:@Verified channel:#verify [logs:#cta-logs]`. Then run `/cta verification panel` in your verification channel, and `/cta verification test` to check roles, channels and logging. You can also set IDs in the dashboard under Settings.

Commands are grouped under `/cta`. `/cta help` lists everything in Discord. The bot needs the **Message Content** intent off and **Server Members Intent** on, as before. Profile card rendering uses the bundled Roboto font files in `vouch/assets/` (Apache 2.0).

| Group | Commands |
|---|---|
| `/cta` | `verify` (your private link), `help` |
| `/cta verification` | `setup`, `panel`, `link`, `requirements`, `stats`, `attempts`, `test` |
| `/cta security` | `overview`, `age`, `detection`, `events`, `blocklist`, `block-add`, `block-remove`, `exempt-list`, `exempt-add`, `exempt-remove` |
| `/cta logging` | `channel`, `categories`, `retention`, `test`, `events` |
| `/cta logs` | `config` (up to four roles to ping when an alt is detected) |
| `/cta config` | `view`, `set`, `reset`, `export`, `import`, `history` |
| `/cta profile` | `view`, `status`, `history`, `inspect` |

Administrator commands require **Manage Server** and reply ephemerally. Destructive actions (reset, remove block, remove exemption, import) ask for confirmation first. Autocomplete helps with config keys, log categories and blocked user IDs. Member commands work across multiple servers and are scoped to the server where you run them.

`/cta profile view` shows your own private PNG card. `/cta profile inspect` is moderator-only and shows a private moderator view. `/cta profile status` and `/cta profile history` show only your own records unless a moderator asks for another member.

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

Tabs: Overview, Review queue (profile cards, Approve, Confirm alt), Flagged, Appeals, Banned list, Settings (role, channels, thresholds, weights, retention, minimum account age, log categories and log retention), Audit log. `/security` lists exactly what CTA Verification collects and why. `/privacy` holds the privacy policy draft for server owners.

## Structured logging

Events are written to `log_events` (deduplicated by key). Verification results appear in the configured log channel as a detailed CTA Verification card: Discord ID, Clean percentage and points, account age, avatar, join method, signals and linked accounts, with a plain-language footer reason. The wording uses "network" (not IP) everywhere. Admin events are delivered by the bot as compact embeds. Every event includes the event type, user, timestamp, server, decision, detection category, risk level and responsible moderator when relevant. Sensitive keys (`raw_ip`, `ip_address`, `fingerprint`, `token`, `secret`, `password`, `api_key`, `credential`) are stripped before storage or delivery.

- **Verification events:** started, completed, rejected, expired, retried, failed.
- **Security events:** VPN, proxy, Tor, suspicious hosting, suspicious account, account-age restriction, duplicate account, device match, repeated attempts, potential abuse.
- **Admin events:** configuration changed, panel created, roles changed, logging changed, security settings changed, moderator action, exemption created or removed.

When an alt is detected or a verification is not approved, the verification card in the log channel pings the roles chosen with `/cta logs config <role1> [role2] [role3] [role4]` (maximum four roles). Use `/cta logs config clear:true` to remove all ping roles. Role pings only work in the configured log channel.

Delivery retries with increasing delay (15s, 30s, 60s, ... up to 5 attempts). A disabled category is marked delivered without sending. A missing channel or Discord error never affects verification. Retention is set per server with `/cta logging retention` (default 30 days). Logging configuration is in `migrations/002_cta_upgrade.sql` and applies automatically on bot start.

JSON API (moderator session, writes need `X-CSRF-Token`): `/api/health`, `/api/guilds`, `/api/guilds/{id}/queue`, `/api/guilds/{id}/settings` (GET/PUT), `/api/guilds/{id}/audit`, `/api/guilds/{id}/banned`, `/api/guilds/{id}/appeals`, `POST /api/guilds/{id}/queue/{vid}/approve`, `POST /api/guilds/{id}/queue/{vid}/confirm-alt`, `POST /api/guilds/{id}/appeals/{aid}/approve|deny`.

## Data retention

- Hashes: deleted after `hash_retention_days` (default 90).
- Review queue cards, coarse geo data and uncarded review state: expire after `review_retention_days` (default 30).
- Old tokens: deleted one day after expiry.
- Audit card snapshots: stripped after 90 days; audit rows stay.
- The cleanup worker in the bot runs `Repository.cleanup()` every 15 minutes.

## Renaming

The Discord command group is `/cta`. User-facing text uses the name CTA Verification. The OAuth app name in the Discord Developer Portal must be changed there. Internal Python package, file paths and test helper names still use `vouch`.

## Documentation

- [SECURITY.md](SECURITY.md) — threat model, data rules, controls and reporting.
- [PRIVACY.md](PRIVACY.md) — privacy policy draft for server owners.
- [docs/DEPLOY_ORIHOST.md](docs/DEPLOY_ORIHOST.md) — bot process on Orihost.
- [docs/DEPLOY_VERCEL.md](docs/DEPLOY_VERCEL.md) — web app on Vercel.

## Development helpers

- `scripts/update_intel.py` — refresh bundled Tor, hosting and timezone data.
- `scripts/smoke_db.py` — end-to-end check against a real local PostgreSQL. Needs `pip install pgserver` (development only). It applies the migration, runs verification, alt confirmation, inheritance, appeals and cleanup, then checks that no raw IP or fingerprint is in the database.
- `scripts/dev_preview_pg.py` — starts a throwaway local PostgreSQL and seeds a demo server for UI work.
