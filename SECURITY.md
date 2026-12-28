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
| Stored values for IP, subnet and fingerprint are HMAC-SHA256(pepper, purpose:value) | `vouch/crypto.py` |
| Coarse data (country, city, ASN, flags) lives on the profile card with a retention expiry | `migrations/001_init.sql`, `vouch/db.py` |
| Hashes expire (default 90 days); review cards expire (default 30 days); cleanup deletes them | `Repository.cleanup`, bot `cleanup_worker` |
| The profile card and audit trail never contain raw IPs or raw fingerprints | `vouch/models.py`, `vouch/verify_service.py` |

The tests in `tests/test_verify_flow.py` assert that the raw IP, raw subnet and raw fingerprint do not appear anywhere in stored hashes, verifications, tokens or audit rows after a check.

## Secrets

All secrets come from environment variables. `.env` is git-ignored and `.env.example` holds no real values.

- `DISCORD_BOT_TOKEN` — bot process only. Never put it in the web app or in Vercel.
- `DISCORD_CLIENT_SECRET` — web app only (OAuth code exchange).
- `SESSION_SECRET` — signs session cookies, OAuth state and pending-verification cookies, and keys one-time token lookup hashes. Rotating it signs everyone out and invalidates open one-time links.
- `HASH_PEPPER` — keys all stored IP, subnet and fingerprint hashes. Do not rotate it casually; if it leaks, rotate it and accept that old hashes stop matching. Key derivation uses domain separation (`ip`, `subnet`, `fingerprint`, `device-fingerprint`), so one hash cannot be replayed as another kind.
- `IPQS_API_KEY` — optional.

If a secret leaks: revoke the Discord token or client secret in the Developer Portal, generate new secrets, redeploy, and review the audit log. If the bot token leaks, the attacker can act as the bot until you reset it; they cannot read Vouch's database through the bot process.

## Web protections

- **Signed cookies**: session, OAuth state and pending verification are HMAC-signed, expiring tokens (`vouch/crypto.py`). Cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` when `COOKIE_SECURE=true`.
- **One-time tokens**: 256-bit random tokens tied to one Discord ID and one guild. Only their keyed hash is stored. They are consumed atomically (`used_at is null and expires_at > now`) and the OAuth account must match the token's Discord ID. Wrong-account attempts do not consume the token.
- **OAuth state check**: `/auth/login` sets a signed state cookie; `/auth/callback` requires an exact constant-time match.
- **CSRF**: every dashboard form carries a per-session token compared in constant time. JSON API writes require the `X-CSRF-Token` header. The verify check endpoint also requires the header.
- **Open redirect protection**: `next` must be a local path.
- **Rate limits** (in memory, per client IP, no Redis): verify check 8/min, appeal submit 5 per 5 min, 10 attempts per verification. Login and callback pages are cheap; Discord limits OAuth itself.
- **Security headers**: strict Content-Security-Policy (`default-src 'self'`, no inline scripts), `X-Frame-Options: DENY`, `nosniff`, strict referrer policy, no-store on private routes.
- **Moderator authorization**: the dashboard trusts only guilds where Discord reports `MANAGE_GUILD` (or `owner`) at login, intersected with configured guilds, plus optional `SUPERADMIN_IDS`. It does not trust user-supplied guild IDs.
- **Audit log**: verification outcomes, approvals, alt confirmations, settings changes, bans, flags, appeals and appeal decisions are all recorded with the actor.
- **Proxy headers** are trusted only when `TRUST_PROXY_HEADERS=true`. Set it behind Vercel or nginx, leave it off when clients connect directly, or IP checks can be spoofed.

## Processing and third parties

- Discord OAuth2 and gateway.
- ip-api.com free lookup (country, city, ASN, proxy and hosting flags) when `ENABLE_FREE_GEO_LOOKUP=true`. Turn it off for an offline setup.
- IPQualityScore, only when `IPQS_API_KEY` is set.
- Supabase PostgreSQL. Enable row level security or network restrictions so the database is not publicly reachable. Use a dedicated database user for Vouch.

No other services. No analytics, no advertising, no third-party scripts on any page.

## Known limits

- In-memory rate limits are per process. A multi-instance serverless deployment needs platform-level rate limiting.
- VPN and proxy detection depends on the provider. The free path uses bundled hosting/Tor ranges plus ip-api.com flags; IPQS adds stronger VPN detection.
- An attacker who controls the member's browser can lie about the browser timezone and fingerprint. The score is evidence for moderators, not proof. Confirm-alt bans happen only by a moderator decision or an appeal decision.
- Link previews and browser extensions can read page content, but the page never shows raw IPs or fingerprints.
- The dashboard shows coarse location (country, city, ASN). Server owners should tell members this in their privacy notice (`PRIVACY.md`).

## Reporting a vulnerability

Report security issues privately to the owner (Genesis, GitHub `quadton` org) through GitHub security advisories on the repository. Do not open a public issue with exploit details. Please include steps to reproduce and the affected version. We aim to respond within 72 hours.
