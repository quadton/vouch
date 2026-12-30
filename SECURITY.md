# Security policy

Vouch was built in response to the Double Counter breach of 4 October 2026. That incident came from an old analytics tool on a retired server that leaked cloud keys, which let an attacker steal a bot token and copy about 12 GB of user data. Vouch removes that whole class of risk:

- **No analytics tools, no Metabase, no extra admin panels, no bot-token access from the web app.** The web app never holds the bot token. Only the bot process on the owner's server has it.
- **Blast radius is small by design.** A leak of the database exposes hashes and coarse data, not raw IPs, emails or fingerprints. Hashes are HMAC-SHA256 with a server-side pepper that is not in the database.
- **One code base, small dependencies.** discord.py, FastAPI, Uvicorn, Jinja2, asyncpg, httpx. Review `requirements.txt` before you deploy.

## Data rules (enforced in code)

| Rule | Where |
|---|---|
| Raw IP is used in one request, hashed at the top of `perform_check`, never written or logged | `vouch/verify_service.py`, `vouch/crypto.py` |
| Raw browser fingerprint is hashed before storage and never written or logged | `vouch/verify_service.py`, `vouch/crypto.py` |
| Emails are never requested: member OAuth scope is `identify` only | `vouch/web/routes_verify.py` |
| Stored values for IP, subnet and fingerprint are keyed HMAC-SHA256(pepper, purpose:value); a versioned fingerprint hash and optional previous pepper are supported for rotation | `vouch/crypto.py` |
| Structured v3 fingerprint observations store only server-derived keyed digests per signal with an algorithm version, expiry and purpose namespace; raw UA, canvas/WebGL output, screen/language values and raw identifiers are never stored | `vouch/anti_alt/fingerprint.py`, `vouch/anti_alt/models.py`, `vouch/db.py` |
| Client-submitted fingerprint data is schema-validated with type, key-count, string-length and payload-size limits on the server; malformed, oversized, unsupported-version or manipulated values become uncertainty flags, never automatic blocks | `vouch/anti_alt/fingerprint.py`, `vouch/verify_service.py` |
| Secret-derived digest comparisons use constant-time `hmac.compare_digest`; all anti-alt SQL uses bound parameters and partial unique indexes to prevent duplicate observations under concurrent requests | `vouch/anti_alt/fingerprint.py`, `vouch/db.py`, `migrations/004_anti_alt_engine.sql` |
| Anti-alt observation, network and relationship writes for one check are one transaction; a failed history write rolls back and never crashes or partially updates the check | `Repository.record_anti_alt_result` |
| Prohibited, invalid-input and failed-intelligence attempts store no IP/subnet/fingerprint hashes and never enter the trusted-member index | `vouch/verify_service.py` |
| Non-public, private, loopback, link-local, reserved, documentation and invalid addresses are rejected and never sent to external providers | `vouch/intel/iputil.py`, `vouch/intel/resilience.py`, `vouch/intel/service.py` |
| Connection flags/category only (VPN, proxy, Tor, hosting) live on the profile card with a retention expiry; country, city, ASN, organization and network name are not stored. Migration 005 strips old stored values from cards and audit snapshots | `migrations/001_init.sql`, `migrations/005_remove_stored_location.sql`, `vouch/models.py`, `vouch/verify_service.py`, `vouch/db.py` |
| Hashes expire (default 90 days); review cards expire (default 30 days); cleanup deletes them and expired OAuth state rows | `Repository.cleanup`, bot `cleanup_worker` |
| The profile card, audit trail, log payloads and moderator API responses never contain raw IPs, fingerprints, tokens or hash fields | `vouch/models.py`, `vouch/verify_service.py`, `vouch/web/routes_api.py` |

The tests in `tests/test_verify_flow.py` assert that the raw IP, raw subnet and raw fingerprint do not appear anywhere in stored hashes, verifications, tokens or audit rows after a check.

## Secrets

All secrets come from environment variables. `.env` is git-ignored and `.env.example` holds no real values.

- `DISCORD_BOT_TOKEN` — bot process only. Never put it in the web app or in Vercel.
- `DISCORD_CLIENT_SECRET` — web app only (OAuth code exchange).
- `SESSION_SECRET` — signs session cookies, OAuth state and pending-verification cookies, and keys one-time token lookup hashes. Rotating it signs everyone out and invalidates open one-time links.
- `HASH_PEPPER` — keys all stored IP, subnet and fingerprint hashes. Key derivation uses domain separation (`ip`, `subnet`, `fingerprint`, `device-fingerprint`, versioned fingerprint, and separate structured v3 purpose namespaces for browser, device, session and individual signal digests), so one hash cannot be replayed as another kind. To rotate without breaking matching, set `HASH_PEPPER_PREVIOUS` to the old value and `HASH_PEPPER` to the new value: new writes use the new pepper and lookups accept both until the previous value is removed after the retention window. Replacing the pepper without the previous value makes old hashes unmatchable and makes structured v3 history unmatchable for new checks. Structured v3 signal digests are stored only in versioned history observations, not in the exact legacy fingerprint index; older-version evidence is isolated and capped.
- `IPQS_API_KEY`, `IPINFO_TOKEN`, `MAXMIND_ACCOUNT_ID` / `MAXMIND_LICENSE_KEY`, `IP2PROXY_API_KEY` — optional provider credentials. Never exposed to frontend code, URLs, logs or API responses. Provider requests use fixed endpoints; users cannot supply provider URLs (no SSRF).
- `REDIS_URL` — optional. Used only for shared rate limiting; if unset or the package is unavailable, the app falls back to the in-memory limiter.

If a secret leaks: revoke the Discord token or client secret in the Developer Portal, generate new secrets, redeploy, and review the audit log. If the bot token leaks, the attacker can act as the bot until you reset it; they cannot read Vouch's database through the bot process.

## Web protections

- **Signed cookies**: session, OAuth state and pending verification are HMAC-signed, expiring tokens (`vouch/crypto.py`). Cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` when `COOKIE_SECURE=true`. OAuth state cookies also carry the PKCE verifier in a signed payload; tokens never appear in URLs, logs or browser-visible data.
- **OAuth2 + PKCE**: Discord authorization code flow with S256 PKCE (`code_challenge` sent, `code_verifier` sent on token exchange). The state value is random, signed, short-lived (10 minutes) and single-use through the server-side `oauth_states` table (only a keyed hash is stored). Redirect URI must be http(localhost) or https with path `/auth/callback` and no fragment/credentials. Discord endpoints are fixed. `next` must be a local path.
- **One-time tokens**: 256-bit random tokens tied to one Discord ID and one guild. Only their keyed hash is stored. Consuming the token and creating the verification row happen in one transaction with a per-member advisory lock; the OAuth account must match the token's Discord ID. Wrong-account attempts do not consume the token. Concurrent attempts are claimed with an optimistic `attempts` update, so only one check can decide.
- **OAuth state check**: `/auth/login` sets a signed state cookie and stores the state hash server-side; `/auth/callback` requires an exact constant-time state match, then atomically consumes the state record. Replaying a state fails.
- **CSRF**: every dashboard form carries a per-session token compared in constant time. JSON API writes and the verify check endpoint require the `X-CSRF-Token` header. Session ownership is checked on pending verification and dashboard operations.
- **Open redirect protection**: `next` must be a local path (no scheme, protocol-relative or backslash paths).
- **Rate limits**: verify check 8/min (`VERIFY_CHECK_RATE_LIMIT`, `VERIFY_CHECK_WINDOW_SECONDS`), account-scoped check 12/min, OAuth login and callback 20/min (`OAUTH_RATE_LIMIT`, `OAUTH_WINDOW_SECONDS`), appeal submit 5 per 5 min (`APPEAL_RATE_LIMIT`, `APPEAL_WINDOW_SECONDS`), 10 attempts per verification. Redis is used when `REDIS_URL` is set; otherwise an in-memory limiter with progressive cooldown applies. The key uses the validated client address only, so spoofed forwarding headers cannot bypass limits.
- **Trusted proxy handling**: forwarding headers (`Forwarded`, `X-Forwarded-For`, `X-Real-IP`) are used only when `TRUST_PROXY_HEADERS=true` AND the direct TCP peer is inside `TRUSTED_PROXY_CIDRS`. Chains are parsed strictly, walked from the trusted side, normalized (IPv4-mapped IPv6), and malformed chains are rejected. An empty or invalid CIDR list fails closed (ignores headers). `TRUST_PROXY_HEADERS=true` alone does not trust all clients.
- **Cloudflare client IP**: `CF-Connecting-IP` is trusted only when `TRUST_CLOUDFLARE_HEADERS=true` AND the direct TCP peer is inside a verified official Cloudflare IPv4/IPv6 range (bundled list, validated override file or validated refresh). From a Cloudflare peer the header is authoritative and `X-Forwarded-For`/`Forwarded` are ignored; from any other peer Cloudflare headers are ignored. Malformed values are rejected. `CLOUDFLARE_ONLY=true` optionally rejects non-Cloudflare socket peers (loopback excepted).
- **Cloudflare Turnstile**: optional for verification check and appeal forms. Tokens are validated server-side with Siteverify (success, hostname, action, challenge age, single-use replay cache). The secret stays in server environment only. Siteverify outages fail closed with HTTP 503 unless the operator explicitly sets `TURNSTILE_UNAVAILABLE_POLICY=allow`; OAuth, CSRF, rate limits and anti-alt checks still apply. CSP adds only `https://challenges.cloudflare.com` while Turnstile is enabled.
- **Cloudflare free-plan controls**: prepared WAF and rate-limit rules use only free-plan features; no paid ruleset, add-on, trial or upgrade is requested. `docs/CLOUDFLARE.md` records the account audit and current limitations.
- **Security headers**: strict Content-Security-Policy (`default-src 'self'`, no inline scripts), `X-Frame-Options: DENY`, `x-content-type-options: nosniff`, strict referrer policy, no-store on private routes, HSTS when HTTPS and `COOKIE_SECURE=true` (or explicit `HSTS_SECONDS`), no CORS allow-origin.
- **Request limits and safe errors**: request body size is capped by `MAX_REQUEST_BYTES` (413); validation errors do not expose internals; unhandled errors return a generic 500 without stack traces, environment values or provider secrets.
- **Moderator authorization**: the dashboard trusts only guilds where Discord reports `MANAGE_GUILD` (or `owner`) at login, intersected with configured guilds, plus optional `SUPERADMIN_IDS`. It does not trust user-supplied guild IDs. Moderator JSON API strips `ip_hash`, `subnet_hash`, `fingerprint_hash` and `token_hash`.
- **Mandatory prohibited-connection enforcement**: confirmed VPN/proxy/Tor is decided separately from the score and cannot be overridden by zero weights, guild settings, exemptions, moderator approval or appeals. Prohibited rejections invalidate the member's live links and store no hashes.
- **Audit log**: verification outcomes, approvals, alt confirmations, settings changes, bans, flags, appeals and appeal decisions are all recorded with the actor.

## Processing and third parties

- Discord OAuth2 (scopes `identify`, plus `guilds` for the moderator dashboard) and gateway.
- Local datasets in `vouch/intel/data/`: Tor Project exit list, curated hosting ranges, Amazon AWS and Google Cloud published ranges. Dataset updates come from those fixed endpoints and keep last-known-good data on failure.
- IPQualityScore Proxy Detection API, only when `IPQS_API_KEY` is set (default strictness 1; public access points allowed by default to reduce false positives).
- IPinfo privacy API, only when `IPINFO_TOKEN` is set and the subscription is Plus or Max. Free/Lite responses without privacy fields are marked `unsupported` and never clean.
- MaxMind GeoIP2 Insights / Anonymous Plus web service, only when `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY` are set. minFraud was evaluated and is not used.
- IP2Proxy Web API, only when `IP2PROXY_API_KEY` is set.
- Optional ip-api.com free lookup when `ENABLE_FREE_GEO_LOOKUP=true` (default false). It uses the free HTTP endpoint and is coarse context only; it never confirms a clean connection or triggers a mandatory rejection.
- Supabase PostgreSQL. Enable row level security or network restrictions so the database is not publicly reachable. Use a dedicated database user for Vouch.

No other services. No analytics, no advertising, no third-party scripts on any page except Cloudflare Turnstile when the operator enables it. Turnstile validation does not forward the visitor IP to Siteverify. Private, loopback, reserved and documentation addresses are never sent to external providers. Cloudflare, when used as a proxy, processes visitor IP addresses as part of its service and does not make them anonymous.

## Known limits

- In-memory rate limits are per process. Use `REDIS_URL` or platform-level rate limiting for multiple serverless instances.
- Local data alone confirms Tor and hosting context but cannot confirm a clean provider result. When no privacy-capable provider is configured (or every configured one reports an unsupported plan, such as IPinfo free), the check runs in local-only mode with bundled Tor/hosting ranges and does not stay in retry. When a configured provider fails transiently, the default failure policy holds members in the safe retry state. Unknown is never reported as a confirmed clean provider result.
- Live provider responses, live Discord OAuth and real PostgreSQL concurrency were not exercised by the automated tests. Provider contracts are covered by mocked contract tests; database invariants are covered with the in-memory repository double. Run `scripts/smoke_db.py` against a real database before production migration if needed.
- IPQS strictness, public-access handling and confidence thresholds may need tuning on real traffic. Residential-proxy signals depend on provider coverage; no single provider is treated as proof.
- An attacker who controls the member's browser can lie about the browser timezone and client-visible fingerprint signals. The server validates and normalizes every field, treats automation/inconsistency/malformed input as uncertainty, and does not trust legacy client fingerprint strings when a structured v3 payload is present. However, JavaScript cannot reliably read a universal physical hardware identifier: Vouch's device correlation is probabilistic, not a confirmed physical-device match. Canvas/WebGL output is never definitive, common values are suppressed, and weak or single-category evidence cannot independently produce `STRONG_ALT_EVIDENCE` or a block. The score and evidence are for moderators, not proof. Confirm-alt bans happen only by a moderator decision or an appeal decision.
- Structured v3 history depends on the current (or configured previous) `HASH_PEPPER`; a pepper rotation starts a new observation history. Historical evidence decays and expires, and older-version observations are not mixed with current signals. A cleared or expired history reduces recall until new observations accumulate; this is intentional to avoid stale condemnation.
- Migration `004_anti_alt_engine.sql` and the new repository SQL were checked by static review and the in-memory repository tests, not against a live PostgreSQL instance in this environment. Run `scripts/smoke_db.py` against a real database before production deployment.
- Link previews and browser extensions can read page content, but the page never shows raw IPs or fingerprints.
- The dashboard shows connection category and signals. It never shows city, country, network name or organization. Server owners should tell members this in their privacy notice (`PRIVACY.md`).
- Ban evasion decisions use account age as risk context, not automatic proof; a new Discord account is not malicious by itself.

## Reporting a vulnerability

Report security issues privately to the owner (Genesis, GitHub `quadton` org) through GitHub security advisories on the repository. Do not open a public issue with exploit details. Please include steps to reproduce and the affected version. We aim to respond within 72 hours.


## Platform upgrade security controls (December 2026)

### Monitoring and diagnostics

- `/health/live` and `/health/ready` expose only status and coarse component checks. Database errors show only the exception class, never connection strings, hostnames, addresses, stack traces or secrets.
- `/health` reports coarse component status only. Providers and bot status are distinguishable from database failure.
- `/metrics` requires a constant-time token match (`MONITORING_TOKEN` via bearer or `X-Monitoring-Token`) or a superadmin session. Unauthenticated requests get `401`; other authenticated users get `403`.
- `/dashboard/monitoring` is restricted to `SUPERADMIN_IDS`.
- Prometheus labels are low-cardinality only (method, route template, status/status class, provider, classification, reason, source, category). Discord IDs, IP addresses, usernames, raw fingerprints, tokens and secrets are never labels.
- Structured JSON logs redact sensitive keys (`authorization`, `cookie`, `token`, `secret`, `password`, `ip`, `fingerprint`, `signals`, `evidence`, hashes and similar) before emission.
- Optional Sentry uses SDK data collection controls that disable user info, cookies, HTTP bodies and query parameters, plus a second scrubber (`before_send`) that removes user objects, cookies, query strings, bodies, credentials, CSRF headers, IPs, usernames, tokens, fingerprints and breadcrumb data. Initialization errors never log the DSN. Sentry is disabled when the DSN is empty, `SENTRY_ENABLED=false` or `environment=test`.
- Alert webhooks contain only kind, severity, a short summary and a coarse value, with `allowed_mentions` set to parse nothing.

### Startup and secret validation

- In production (`VOUCH_ENV`/`ENVIRONMENT` not `test` or `development`), the web app refuses to start with `RuntimeError` listing missing mandatory variable names (never values): `SESSION_SECRET`, `HASH_PEPPER`, `PUBLIC_BASE_URL`, and `DATABASE_URL`/Discord OAuth credentials when the app must create those clients itself.
- Secrets are read only from environment variables. `.env` is git-ignored and `.env.example` contains no real values.
- Secret rotation for `HASH_PEPPER`, `SESSION_SECRET`, OAuth/provider keys and the Discord bot token is documented in `docs/DEPLOYMENT.md` and `docs/TROUBLESHOOTING.md`.

### Anti-alt fail-closed behavior

- Critical anti-alt retrieval failures return explicit `RetrievalOutcome` values and never become clean approvals. Degraded assessments do not store hashes, do not grant roles and do not auto-ban. `ANTI_ALT_RETRIEVAL_FAILURE_POLICY` selects `retry` (default) or `review`; strong independent evidence still blocks.
- Database queries use bound parameters; dynamic column names in `update_guild`/`update_verification` come from allowlists. A bandit `B608` finding on those two statements is reviewed as a false positive and annotated with `# nosec B608`.
- The `"0.0.0.0"` string in IP normalization is a fail-closed sentinel, not a bind address (`# nosec B104` reviewed).

### Dependency audit (2026-12-29)

Tools: `pip-audit`, `bandit`, `ruff`, `mypy` (new monitoring modules) in CI.

Fixed by upgrading within compatible lines and validating with the full test suite:

| Package | Before | After | Reason |
|---|---|---|---|
| fastapi | 0.115.6 | 0.170.3 | pulls fixed Starlette (1.11.2) resolving 7 Starlette advisories |
| jinja2 | 3.1.4 | 3.1.6 | 3 advisories (CVE-2024-56201, CVE-2024-56326, CVE-2025-27516) |
| python-multipart | 0.0.19 | 0.0.31 | 6 advisories including CVE-2026-24486 and multipart parsing issues |
| python-dotenv | 1.0.1 | 1.2.2 | CVE-2026-28684 |
| pillow | 11.0.0 | 13.0.0 | 55 of 56 advisories fixed |
| pytest (dev/runtime test dep) | 8.3.4 | 9.0.3 | CVE-2025-71176 |
| pytest-asyncio (dev) | 0.24.0 | 1.5.0 | compatibility with pytest 9 |

**Accepted risk:** Pillow 13.0.0 has one advisory with no fixed release at audit time: `GHSA-rr9w-vmjp-9cg9` / `CVE-2026-137940` (ImageMath integer divide/modulo overflow on a crafted TIFF). Vouch uses Pillow only in `vouch/card.py` to draw the profile card and to open Discord avatar image bytes. It never uses `ImageMath`, never accepts member-uploaded image files, and never parses TIFF input from users. Residual risk is low. CI runs `pip-audit --ignore-vuln GHSA-rr9w-vmjp-9cg9`; remove the ignore and upgrade Pillow as soon as a fixed release exists. Review again on every dependency update.

Bandit medium/high review: the only medium findings are the reviewed SQL allowlist statements and sentinel IP literals above. Low-severity `try/except/pass` and non-crypto `random` jitter findings are intentional optional-integration and retry-jitter handling.

### CI and quality gates

`.github/workflows/ci.yml` runs Ruff lint and format check, mypy on the new monitoring modules, Bandit at medium severity and higher, pip-audit, bytecode compile check, the full pytest suite, and PostgreSQL 16 migration validation (`scripts/validate_migrations.py`). No deployment job runs automatically and no secrets are printed in CI logs.
