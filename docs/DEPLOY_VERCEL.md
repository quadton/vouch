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
   | `COOKIE_SECURE` | `true` |
   | `IPQS_API_KEY` | optional |
   | `ENABLE_FREE_GEO_LOOKUP` | `true` or `false` |
   | `SUPERADMIN_IDS` | optional comma-separated Discord IDs |

   Do **not** set `DISCORD_BOT_TOKEN` on Vercel.

3. In the Discord Developer Portal, add `https://<your-domain>/auth/callback` to OAuth2 Redirects (keep the localhost URL for local development if you want).
4. Deploy and open `https://<your-domain>/api/health`. It must return `{"status":"ok",...}`.
5. Open `https://<your-domain>/dashboard` and sign in with a Discord account that has Manage Server on a configured server.

## Notes

- The serverless function includes templates, static files, bundled intel data and migrations through `includeFiles` in `vercel.json`.
- `asyncio` connection pools are per instance; the pooled Supabase URL handles the connection count. If you see connection limits, lower traffic or move the web app to a single process.
- Rate limits are in memory per instance. Add Vercel WAF or another edge rate limit for strict global limits.
- Custom domains: update `OAUTH_REDIRECT_URL`, `PUBLIC_BASE_URL` and the Discord redirect entry together.
