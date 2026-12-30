# Vouch (formerly CTA Verification)

CTA Verification is a privacy-first Discord verification bot. It keeps out alt accounts, VPNs, proxies and ban evaders. It was built as a safer, stronger alternative to Double Counter after the October 2026 breach.

- **Private verification links by design.** Links go only in a DM (when a moderator requests one) or in an ephemeral Discord reply. The bot never posts a personal verification URL or token in a public channel. If DMs are closed, the member clicks **Verify** or runs `/cta verify` for a private link.
- **Immediate enforcement.** A confirmed VPN, proxy or Tor connection ends verification at once: the link is invalidated, the attempt is rejected, no hashes are saved, no role is granted, no review bypass exists and the decision cannot be appealed. Provider outages and uncertain results do not trigger this rule.
- **CTA Verification profile cards.** Black-and-silver PNG cards built with Pillow (2x supersampled). Members see their own card; moderators get a separate private view with risk information. Cards never show raw network addresses, fingerprints or provider data.
- **Structured logging.** Verification, security and admin events are stored in `log_events` and delivered to Discord with retries, category filters, duplicate prevention and configurable retention. Logging failures never crash verification.
- **No raw IPs, emails or raw device fingerprints are stored.** Only keyed HMAC-SHA256 hashes and coarse connection flags (VPN, proxy, Tor, hosting). Country, city, network name and organization are never stored. Rejected prohibited-connection attempts store no hashes at all.
- **No analytics, no extra admin panels.** One FastAPI web app, one bot process, one PostgreSQL database. Redis is optional for shared rate limits; the default limiter is in memory per process.
- **Managed local intelligence, paid providers optional.** Bundled Tor exit list and hosting/cloud ranges are validated, deduplicated, cached and refreshed with last-known-good fallback. IPQualityScore, IPinfo Plus/Max, MaxMind and IP2Proxy adapters are optional. Normal approvals require at least one privacy-capable provider (see Providers below); local data alone can confirm Tor but cannot confirm a clean connection.
- **Scores every check.** Every signal adds points. The total decides pass, moderator review or block. Every weight and threshold is configurable per server. Confirmed prohibited connections override the score, zero weights and exemptions.

## How it works

1. A member joins. The bot gives no verified role and sends no DM. The member gets a private one-time link from the **Verify** panel button or `/cta verify`.
2. The member opens the link and signs in with Discord OAuth2 (`identify`). This proves the account owner. The link is tied to that Discord user ID and works once. The page reads the member's real network address from the request.
3. The page builds a categorized, versioned fingerprint payload locally (version `3`) and posts it once with the browser timezone. Categories are browser, device, rendering, session and network context, plus privacy and automation flags. Raw values are sent only for the single server-side check. The server validates and normalizes every field, derives its own keyed identifiers, and hashes the network address and subnet (policy depends on network type; default /24 IPv4 or /64 IPv6). The raw values are then discarded. Client-submitted legacy fingerprint strings are not trusted as identity when a structured v3 payload is present.
4. The intelligence chain runs local datasets plus any configured providers concurrently with timeouts, bounded retries, backoff, circuit breakers, caching and deduplication. Results are normalized into evidence categories. The provider-independent anti-alt engine evaluates weighted device similarity, network history, account characteristics and repeated behavior in parallel. The result is decided:
   - **Confirmed VPN, proxy or Tor** (`confirmed_prohibited`): rejected immediately. The token is invalidated, no hashes are stored, no role is granted, no retry page and no moderator-review or appeal bypass. A security log event is queued.
   - **Provider unavailable, unknown or missing privacy fields**: follows `INTEL_FAILURE_POLICY` (default `retry` → temporary retry, no role; `review` → moderator queue; `block` → denied). An outage is never reported as confirmed VPN and never silently treated as clean. Exemptions do not skip this check.
   - **Strong anti-alt evidence** (`STRONG_ALT_EVIDENCE`): multiple meaningful, independent categories (device plus network or repeated history) with no unresolved conflict or manipulation uncertainty block the attempt even when external providers are unavailable. A single device similarity match is only `HIGH_RISK` review, never a confirmed alt.
   - **Suspicious / probable evidence** (for example a low-confidence provider flag or a high fraud score with abuse signals): held for moderator review, not a mandatory rejection. `MANUAL_REVIEW` also covers conflicting device evidence, older-version evidence, and manipulation uncertainty.
   - **Minimum account age not met** (when configured): rejected immediately.
   - **Exempt member**: approved automatically (confirmed prohibited connections and failed intelligence checks are still enforced).
   - **0–24 pass**: the bot grants the verified role.
   - **25–54 review**: the account is held in the moderator queue.
   - **55+ block**: blocked. A block based only on weak network/name evidence is downgraded to moderator review; a shared mobile carrier or public Wi-Fi IP never creates an alt match from the network alone. A passing score is approved even when the engine finds correlation-only `SUSPICIOUS` or `HIGH_RISK` evidence. `STRONG_ALT_EVIDENCE` still blocks, and `MANUAL_REVIEW` uncertainty still goes to moderator review.
5. Moderators approve (hashes whitelisted as verified) or confirm an alt (account banned, hashes moved to the banned list, linked accounts flagged, verified role removed from flagged accounts). Appeals let real people ask for a review, except confirmed prohibited-connection rejections. Every action goes to the audit log and the structured log queue.

## Provider-independent anti-alt engine

The core anti-alt engine lives in `vouch/anti_alt/` and needs no external intelligence provider. It treats browser and device signals as probabilistic evidence, never as a physical hardware identifier.

- **Versioned categories.** Structured version `3` payloads carry `browser`, `device`, `rendering`, `session`, privacy and automation flags. Raw server-side observations store only keyed digests for signals that are stable enough to compare. Each observation has an algorithm version. Version `3` device/browser identifiers are kept in the observation history and are not placed in the exact legacy `identity_hashes` index. Legacy version `1`/`2`/missing hashes keep the old exact-match path with a reliability cap.
- **Signal reliability and common-value suppression.** `vouch/anti_alt/fingerprint.py` defines signal categories, reliability, stability and common-value rules. Common values (standard screen sizes, language, platform, common CPU/RAM counts) are heavily discounted; Canvas/WebGL are rendering context only and are scaled down when privacy protection is detected. Missing signals contribute nothing; contradictory signals subtract points. `vouch/anti_alt/similarity.py` and `config.py` document the weights, group caps and category caps that prevent correlated signals (for example screen size and viewport) from being double-counted.
- **Correlation.** `vouch/anti_alt/correlation.py` combines independent categories: device similarity (weight 1.0), network overlap (exact IP 0.30, subnet 0.15, repeated overlap bonus up to 0.45), temporal recurrence (0.22 + 0.08 per repeat, max 0.55) and account characteristics/name similarity (cap 0.45, weight 0.20). Shared mobile carrier and public Wi-Fi networks are suppressed. Network/account evidence is supporting context and never independent proof.
- **Decisions.** Correlation confidence maps to `LOW_RISK`, `SUSPICIOUS`, `HIGH_RISK`, `STRONG_ALT_EVIDENCE` or `MANUAL_REVIEW`. `STRONG_ALT_EVIDENCE` requires device confidence ≥ 0.45, correlation ≥ 0.68, at least two meaningful independent categories including device, and no conflict or manipulation uncertainty. Conflicting device signals, manipulation flags, version mismatch and legacy-only evidence go to `MANUAL_REVIEW`. Evidence strength, correlation confidence, overall account risk and decision severity are separate values.
- **History and expiry.** Observations, network observations, relationships and verification evidence are stored in additive tables. Old evidence decays with a 45-day half-life, hard-expires after 90 days, and is ignored after its stored expiry. Older-version evidence is not mixed with current signals and cannot produce a strong decision by itself. Stale or expired evidence never permanently condemns an account.
- **Manipulation handling.** Payloads are size-limited and schema-validated on the server. Automation flags, user-agent/platform mismatches, malformed/oversized/unsupported payloads and contradictions become uncertainty, not proof of malice. Record writes are transactional; a failed history write never crashes a check and never leaves partial observations.
- **Explainability.** Every decision stores structured evidence records with type, source, category, confidence, reliability, timestamps, related account ID, fingerprint version, historical/current flag, conflict flag and a non-sensitive reason. Validation and tests are in `tests/test_anti_alt_fingerprint.py`, `tests/test_anti_alt_correlation.py` and `tests/test_anti_alt_flow.py`.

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
  alt_detection.py     legacy account/device/network correlation rules
  anti_alt/            provider-independent anti-alt engine
    fingerprint.py, similarity.py, correlation.py, pipeline.py, config.py, models.py
  ratelimit.py         async rate limiter (in-memory or optional Redis)
  intel/               normalized provider chain, classification and local datasets
    base.py, classify.py, resilience.py, iputil.py
    local.py, ipqs.py, ipinfo.py, maxmind.py, ip2proxy.py, service.py
    data/              bundled hosting ranges, Tor exits, timezone map
  web/                 FastAPI app, routes, OAuth, templates, static files
  card.py              CTA Verification PNG profile card renderer (user and moderator views)
  logging_system.py    structured event catalog, scrubbing, Discord log embeds
  assets/              bundled Roboto fonts for profile cards (Apache 2.0)
  bot/bot.py           Discord gateway process (private links, grouped slash commands, role grants, bans, log delivery, cleanup)
migrations/001_init.sql
migrations/002_cta_upgrade.sql
migrations/003_security_hardening.sql
migrations/004_anti_alt_engine.sql
migrations/005_remove_stored_location.sql
migrations/006_monitoring_and_policy.sql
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
3. Migrations run automatically on bot start (`Repository.run_migrations`). To apply by hand, run `migrations/001_init.sql`, `migrations/002_cta_upgrade.sql`, `migrations/003_security_hardening.sql`, `migrations/004_anti_alt_engine.sql` and `migrations/005_remove_stored_location.sql` and `migrations/006_monitoring_and_policy.sql` in the Supabase SQL editor. Migration 006 is additive only: a per-guild `alt_policy` setting (default `standard`) and `operational_incidents` / `bot_heartbeats` monitoring tables. See `docs/MIGRATIONS.md`. Migration 003 is additive only (`oauth_states` table). Migration 004 is additive only: a fingerprint version registry, version columns on existing hash/verification rows, and observation, signal index, network observation, relationship and evidence tables with indexes. Migration 005 removes stored country, city, network name and organization from existing cards and audit card snapshots. Existing rows remain valid and old exact-hash behavior is preserved.

### 3. Environment

Copy `.env.example` to `.env` and fill in the values. Never commit `.env`.

Generate two independent secrets:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Use one for `SESSION_SECRET` and one for `HASH_PEPPER`. To rotate `HASH_PEPPER`, copy the old value to `HASH_PEPPER_PREVIOUS`, set the new value in `HASH_PEPPER`, deploy, and remove the previous value after the hash retention window. New writes use the new pepper; lookups still match old hashes while the previous value is configured.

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

`DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`, `OAUTH_REDIRECT_URL` (your `https://.../auth/callback`), `PUBLIC_BASE_URL`, `DATABASE_URL` (pooled URL), `SESSION_SECRET`, `HASH_PEPPER`, `TRUST_PROXY_HEADERS=true`, `TRUSTED_PROXY_CIDRS=<trusted proxy ranges>`, `COOKIE_SECURE=true`, optional `IPQS_API_KEY`, optional `IPINFO_TOKEN`, optional `MAXMIND_ACCOUNT_ID` + `MAXMIND_LICENSE_KEY`, optional `IP2PROXY_API_KEY`, optional `REDIS_URL`, optional `SUPERADMIN_IDS`.

`TRUST_PROXY_HEADERS=true` is not enough: forwarding headers are trusted only from peers in `TRUSTED_PROXY_CIDRS`. Put the proxy network ranges that reach your deployment there (for Vercel, the proxy ranges for your deployment). If the list is empty or malformed, forwarded headers are ignored (fail closed).

Add the Vercel callback URL to the Discord portal redirects. The verification and dashboard work on Vercel because the bot process on Orihost applies role and ban decisions from the database within about 10 seconds. **Do not try to run the bot on Vercel.**

In-memory rate limits apply per serverless instance. Set `REDIS_URL` for shared limits across instances, or add platform-level rate limiting.

### Intel data refresh

Bundled files in `vouch/intel/data/` are validated snapshots of the Tor Project exit list (`check.torproject.org/torbulkexitlist`) and hosting/cloud CIDRs (curated ranges plus Amazon AWS `ip-ranges.amazonaws.com/ip-ranges.json` and Google Cloud `www.gstatic.com/ipranges/cloud.json`). Refresh them with:

```bash
python scripts/update_intel.py
```

Updates are validated, deduplicated, written atomically and never replace a valid dataset with a failed, empty or malformed download. Metadata (`tor.meta.json`, `hosting.meta.json`) records the last successful update. Tor data is stale after 48 hours and expired after 168 hours; hosting data is stale after 7 days and expired after 30 days. Expired datasets stop producing matches; stale data still matches with lower confidence. Set `INTEL_CACHE_DIR` for persistent last-known-good storage and `INTEL_REFRESH_ENABLED=true` for background refresh.

`ENABLE_FREE_GEO_LOOKUP` (default `false`) enables the optional free ip-api.com lookup for coarse country/city/ASN and network hints. Country, city and ASN from the lookup are not stored; only the connection category is saved. It uses plain HTTP on the free endpoint and is never treated as proof that a connection is clean; enable it only when that third-party lookup is acceptable. All decisions can run without it.

### Providers and subscriptions

| Provider | Env vars | Product needed | What it adds | Works without key? |
|---|---|---|---|---|
| Local datasets | `INTEL_CACHE_DIR`, `INTEL_REFRESH_ENABLED` | None | Tor exit list, hosting/cloud ranges, Tor rejection, hosting context | Yes |
| IPQualityScore | `IPQS_API_KEY`, `IPQS_STRICTNESS=1`, `IPQS_ALLOW_PUBLIC_ACCESS_POINTS=true` | Proxy Detection API | VPN, active VPN, proxy, Tor, active Tor, fraud/abuse context, hosting/mobile | No |
| IPinfo | `IPINFO_TOKEN` | **Plus or Max** (free/Lite has no privacy fields) | VPN, proxy, Tor, hosting, residential proxy (when returned), ASN/company/carrier | No |
| MaxMind | `MAXMIND_ACCOUNT_ID`, `MAXMIND_LICENSE_KEY` | GeoIP2 Insights / Anonymous Plus web service | Anonymous VPN, public proxy, residential proxy, Tor, hosting, anonymizer confidence, ASN/ISP | No |
| IP2Proxy | `IP2PROXY_API_KEY`, `IP2PROXY_PACKAGE=PX11` | IP2Proxy Web API package | VPN, Tor, public web proxy, residential proxy, datacenter | No |

Local data alone cannot confirm a clean connection (it lacks authoritative VPN/proxy privacy fields). If no privacy-capable provider is configured (or every configured one reports an unsupported plan, such as an IPinfo free token), the check continues in local-only mode and uses the bundled Tor/hosting ranges; it does not stay in the retry state. A configured provider that fails transiently (timeout, rate limit, 5xx) still follows `INTEL_FAILURE_POLICY` (default `retry`). Missing privacy fields are never reported as a confirmed clean provider result. Confidence thresholds, timeouts, retries, circuit breakers, cache TTL and concurrency are configurable through the `INTEL_*` variables in `.env.example`. Provider HTTP contracts are covered by mocked tests; live provider responses were not tested in this repository.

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

- Hashes and anti-alt observation/network history/relationship records: deleted after `hash_retention_days` / anti-alt TTL settings (default 90 days). Structured verification evidence rows are deleted after 180 days.
- Review queue cards, connection category data and uncarded review state: expire after `review_retention_days` (default 30).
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


## Platform upgrade: monitoring and anti-alt reliability

Vouch now includes a complete observability layer and fail-closed anti-alt evidence retrieval:

- Health endpoints: `/health/live` (no external dependencies), `/health/ready` (database check, `503` when down), `/health` (coarse component report) and `/metrics` (Prometheus, protected by `MONITORING_TOKEN` or a superadmin session).
- Superadmin monitoring dashboard at `/dashboard/monitoring`. It shows only collected metrics and labels counters "since process start"; it never invents history.
- Optional Sentry error tracking (`SENTRY_DSN`, sampling controls, PII scrubbing) and optional Discord alert webhook (`ALERT_WEBHOOK_URL`) with threshold/duration/cooldown/dedup rules.
- Configured alerts cover database loss, elevated 5xx rate, latency, verification failures, anti-alt retrieval failures, provider outages, circuit-breaker activations, high memory and background worker failures.
- Anti-alt retrieval failures return typed outcomes (`ok_matches`, `ok_no_matches`, `partial_failure`, `complete_failure`) and mark the assessment degraded. Degraded checks follow `ANTI_ALT_RETRIEVAL_FAILURE_POLICY` (`retry` default, or `review`); they never approve cleanly, never store hashes and never auto-ban. Strong independent evidence still blocks.
- Per-server `alt_policy` (`standard`, `high_risk_review`, `strict`) controls how suspicious/high-risk correlation affects verification. `standard` keeps old clean-score approvals and holds uncertain/manual-review results.
- Fingerprint accuracy evaluation utilities live in `vouch/anti_alt/evaluation.py` with synthetic fixtures in `tests/test_fingerprint_evaluation.py` (confusion matrix, precision, recall, F1, FPR, FNR). Results are synthetic calibration checks, not real-world accuracy benchmarks.

Full documentation: root `README.md`, `docs/MONITORING.md`, `docs/ANTI_ALT.md`, `docs/PROVIDERS.md`, `docs/DEPLOYMENT.md`, `docs/MIGRATIONS.md`, `docs/TROUBLESHOOTING.md`, `SECURITY.md`, `PRIVACY.md`, `CONTRIBUTING.md`.
