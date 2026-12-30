# Deploy the Vouch web app on Vercel

The verify page, moderator dashboard and JSON API can run as a Vercel Python serverless function. `vercel.json` and `api/index.py` are included. The Discord gateway bot **cannot** run on Vercel; keep it on Orihost (see `DEPLOY_ORIHOST.md`). Role grants, bans and log posts still work because the bot polls the same database.

## Steps

1. Push the repo to GitHub and import it in Vercel. Framework preset: FastAPI (or Other). No build command is needed. The FastAPI preset sends all requests to `api/index.py` with the original path; do not add a catch-all rewrite in `vercel.json`, because Vercel routes rewritten requests using the destination path.
2. Add environment variables in the Vercel project (Production and Preview):

   | Variable | Value |
   |---|---|
   | `DISCORD_CLIENT_ID` | Application ID |
   | `DISCORD_CLIENT_SECRET` | OAuth2 client secret |
   | `OAUTH_REDIRECT_URL` | `https://<your-domain>/auth/callback` |
   | `PUBLIC_BASE_URL` | `https://<your-domain>` |
   | `DATABASE_URL` | Supabase **pooled** (transaction) PostgreSQL URL, with `?sslmode=require` |
   | `SESSION_SECRET` | long random secret (same as bot is fine) |
   | `HASH_PEPPER` | long random secret — **must equal the bot's `HASH_PEPPER`** |
   | `TRUST_PROXY_HEADERS` | `true` (Vercel sets `X-Forwarded-For`) |
   | `TRUSTED_PROXY_CIDRS` | comma-separated proxy network ranges for your Vercel deployment (required; an empty or malformed list ignores forwarding headers and fails closed) |
   | `COOKIE_SECURE` | `true` |
   | `IPQS_API_KEY` | optional — VPN/proxy/Tor detection |
   | `IPINFO_TOKEN` | optional — requires IPinfo **Plus or Max** for privacy fields |
   | `MAXMIND_ACCOUNT_ID` / `MAXMIND_LICENSE_KEY` | optional — GeoIP2 Insights / Anonymous Plus web service |
   | `IP2PROXY_API_KEY` / `IP2PROXY_PACKAGE` | optional — default package `PX11` |
   | `INTEL_FAILURE_POLICY` | `retry` (default), `review` or `block` when intelligence is unavailable |
   | `REDIS_URL` | optional — shared rate limits across instances |
   | `ENABLE_FREE_GEO_LOOKUP` | `false` (default) or `true`; context only, never clean proof |
   | `SUPERADMIN_IDS` | optional comma-separated Discord IDs (monitoring dashboard access) |
   | `VOUCH_ENV` | `production` (leave unset for default; never `test` in production) |
   | `MONITORING_TOKEN` | optional long random token for Prometheus `/metrics` scraping; superadmin session also works |
   | `SENTRY_DSN` / `SENTRY_ENABLED` | optional Sentry error tracking and enable flag |
   | `ALERT_WEBHOOK_URL` | optional Discord webhook for operational alerts |
   | `ANTI_ALT_RETRIEVAL_FAILURE_POLICY` | `retry` (default) or `review` when anti-alt retrieval is degraded |
   | `LOG_LEVEL` / `LOG_FORMAT` | optional logging controls (default `INFO` / `json`) |

   Do **not** set `DISCORD_BOT_TOKEN` on Vercel.

3. In the Discord Developer Portal, add `https://<your-domain>/auth/callback` to OAuth2 Redirects (keep the localhost URL for local development if you want).
4. Apply migration `006_monitoring_and_policy.sql` before deploying this version (see `docs/MIGRATIONS.md`). Existing data is preserved; it only adds `guilds.alt_policy` (default `standard`), `operational_incidents` and `bot_heartbeats`.
5. Deploy, then check `https://<your-domain>/health/live` (`200`), `https://<your-domain>/health/ready` (`200` when the database is reachable) and `https://<your-domain>/api/health`. The legacy `/api/health` stays available.
6. Open `https://<your-domain>/dashboard` and sign in with a Discord account that has Manage Server on a configured server.
7. Optional monitoring: set `MONITORING_TOKEN` and scrape `/metrics` with `Authorization: Bearer <token>`. Superadmins (`SUPERADMIN_IDS`) can open `/dashboard/monitoring`. For downtime alerts from outside Vercel, point an external uptime probe at `/health/ready`.

## Notes

- The serverless function includes templates, static files, bundled intel data and migrations through `includeFiles` in `vercel.json`.
- `asyncio` connection pools are per instance; the pooled Supabase URL handles the connection count. If you see connection limits, lower traffic or move the web app to a single process.
- Rate limits are in memory per instance unless `REDIS_URL` is set. For strict global limits, use Redis or add Vercel WAF / edge rate limiting.
- Without a privacy-capable provider (IPQS, IPinfo Plus/Max, MaxMind or IP2Proxy), or with only an IPinfo free plan (no privacy fields), the check runs in local-only mode using bundled Tor/hosting ranges. It does not stay in retry. VPN/proxy detection from a provider is then unavailable. A configured provider that fails transiently follows `INTEL_FAILURE_POLICY` (default `retry`).
- `TRUST_PROXY_HEADERS=true` is not safe on its own: set `TRUSTED_PROXY_CIDRS` to the Vercel proxy ranges that reach the deployment. Forwarding headers from other peers are ignored.
- Custom domains: update `OAUTH_REDIRECT_URL`, `PUBLIC_BASE_URL` and the Discord redirect entry together.

- The web app refuses to start when mandatory production variables are missing (`SESSION_SECRET`, `HASH_PEPPER`, `PUBLIC_BASE_URL`, `DATABASE_URL`, Discord OAuth credentials). Logs list only variable names.
- Serverless instances keep Prometheus counters in memory and reset them when an instance is recycled. The monitoring dashboard shows "since process start". Use Prometheus scraping for long-term metrics.
- Optional `SENTRY_DSN`, `ALERT_WEBHOOK_URL` and `MONITORING_TOKEN` are never exposed to the browser.
