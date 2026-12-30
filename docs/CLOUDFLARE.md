# Cloudflare security integration

This guide covers the free-plan Cloudflare security work in Vouch: what is
active, what is implemented in code and awaiting a zone, what is not available
on the free plan, and how to configure and roll back every part.

**No paid Cloudflare feature is required or used.** No subscription, add-on,
Workers Paid plan, paid WAF ruleset, paid rate-limiting feature, paid analytics,
trial or billing change was activated. No domain was purchased and no nameserver
was changed.

## 1. Current audit (2026-12-29)

| Item | Finding |
|---|---|
| Cloudflare account | One standard account (`3eddae37ea0a3344847a6b8dcd982ec3`). |
| Zones | None accessible. `GET /zones` returned HTTP 403 `Invalid access token` / code 9109 through the connected integration. No zone was modified or created. |
| DNS records, nameservers, DNSSEC, proxy status | Not readable without a zone. Nothing changed. |
| Existing WAF / firewall / rate-limit rules | Not readable without a zone. Nothing changed. |
| Bot Fight Mode / SSL settings | Not readable without a zone. Nothing changed. |
| Cloudflare Tunnels | Zero tunnels in the account. |
| Cloudflare Access | Not enabled for the account. The API returned `access.api.error.not_enabled` (must be enabled in the dashboard). No Access application was created. |
| Turnstile | Account API works. Widget **Vouch verification** created (managed mode, domains `quadton-vouch.vercel.app`, `quadton-vouch-genesis26s-projects.vercel.app`, `localhost`). |
| Production hosting | Vercel project `quadton-vouch` (Hobby plan), production host `https://quadton-vouch.vercel.app`. A serverless Python function (`api/index.py`) serves the web app. No custom domain is attached to the Vercel project. |
| Origin TLS | Vercel-managed certificate for `*.vercel.app`; HTTPS and HTTP-to-HTTPS redirect are handled by Vercel. |
| Existing Vercel settings | `TRUST_PROXY_HEADERS=true`, `COOKIE_SECURE=true`, `ENABLE_FREE_GEO_LOOKUP=true` (no secret values shown). |

### Why DNS, WAF, proxy and SSL zone changes were not applied

`quadton-vouch.vercel.app` is a Vercel-owned hostname, not a domain in a
Cloudflare zone. The connected Cloudflare token can list the account and manage
Turnstile, but it cannot list or read any zone. A zone cannot be created for a
`vercel.app` name and no paid domain was purchased. Therefore Cloudflare proxy,
DNS, DNSSEC, zone SSL, custom WAF rules, rate-limiting rules and Bot Fight Mode
are **not applicable to the current hostname** and are **blocked until a zone
exists and a scoped zone token is provided**.

When a custom domain is added to Cloudflare and proxied to the origin (see
section 11), run `scripts/cloudflare_apply.py` to apply the prepared free-plan
rules and settings, or create them in the dashboard as documented below.

## 2. Status summary

### Successfully configured

- Turnstile widget **Vouch verification** created in the Cloudflare account.
- Turnstile site key and secret key stored only in the Vercel project
  environment (`TURNSTILE_SITE_KEY` plain, `TURNSTILE_SECRET_KEY` sensitive;
  target `production` only, so protected preview hostnames are not broken).
  They are not in this repository.
- Application Turnstile validation, trusted Cloudflare IP extraction, optional
  origin lock, optional security-event polling, custom WAF/rate-limit rule
  builders and the audit/apply/rollback script are implemented and tested.

### Implemented in code but awaiting credentials or a zone

- Trusted `CF-Connecting-IP` extraction (`TRUST_CLOUDFLARE_HEADERS=true`).
  Requires Cloudflare to be the direct peer of the app, or a verified
  Cloudflare range to reach the app directly.
- Direct-origin lock (`CLOUDFLARE_ONLY=true`) for a self-hosted origin that
  Cloudflare proxies directly. Not usable on Vercel, where the socket peer is
  the Vercel edge.
- Cloudflare security-event polling (`CLOUDFLARE_SECURITY_EVENTS_ENABLED=true`
  with `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ZONE_ID`). Needs a zone and a
  scoped Analytics token; free-plan availability of the
  `firewallEventsAdaptiveGroups` dataset must be confirmed on that zone.
- DNS/DNSSEC/SSL/WAF/Bot Fight Mode/rate-limiting changes: prepared in
  `scripts/cloudflare_apply.py` and documented below, but not applied because
  no zone is accessible.
- Cloudflare Access protection for `/metrics` and `/dashboard/monitoring`:
  Access is not enabled in the account, so Vouch keeps its own controls
  (monitoring bearer token and superadmin session).

### Not available on the current free plan or account state

- Cloudflare Access API is disabled until Zero Trust/Access is enabled in the
  dashboard. If enabled, the free tier covers a limited number of users (check
  the current limit in the dashboard) and can protect internal monitoring
  routes without affecting public verification pages.
- Free-plan rate limiting includes a single rule. The account has no zone to
  verify the exact current quota or whether the `log` staging action is
  accepted. The apply script requests only one rule and never removes existing
  non-Vouch rules.
- Paid managed WAF rulesets, paid advanced rate limiting and paid bot
  management are intentionally not used.
- `firewallEventsAdaptiveGroups` GraphQL dataset availability varies by plan
  and zone; the poller is off by default and fails safely.

### Not applicable to the current architecture

- Origin firewall IP allowlisting on Vercel Hobby: Vercel does not expose an
  origin IP allowlist for serverless functions. Vercel Deployment Protection
  covers preview deployments (not custom domains). The safest available
  alternatives are Cloudflare proxy + WAF on a custom domain, Turnstile on
  public forms, and Vouch rate limits.
- Authenticated Origin Pulls / Full (strict) origin certificates: managed by
  Vercel for `*.vercel.app`; Cloudflare is not in the path.
- DNS records, MX/TXT preservation, DNSSEC DS records: no zone exists.

## 3. Trusted client-IP extraction

Vouch uses client IP addresses for IP intelligence and anti-alt correlation, so
header spoofing must not be possible.

Implementation: `vouch/cloudflare/ip_ranges.py`, `vouch/web/deps.py`.

- The bundled official Cloudflare IPv4 (15 ranges) and IPv6 (7 ranges) lists
  are embedded from `https://www.cloudflare.com/ips-v4` and
  `https://www.cloudflare.com/ips-v6`.
- `TRUST_CLOUDFLARE_HEADERS=true` enables `CF-Connecting-IP` only when the
  immediate TCP peer belongs to a verified Cloudflare range.
- From a verified Cloudflare peer, `CF-Connecting-IP` is authoritative and
  `X-Forwarded-For`, `Forwarded` and `X-Real-IP` are ignored.
- From any other peer, `CF-Connecting-IP` is ignored. Existing
  `TRUST_PROXY_HEADERS` + `TRUSTED_PROXY_CIDRS` chain walking still applies.
- Values are parsed strictly: one bare IPv4 or IPv6 address, no lists, ports,
  brackets, whitespace or control characters. Malformed values raise an error
  and the request is treated as invalid (never falls back to a trusted value).
- IPv4-mapped IPv6 addresses are normalized to plain IPv4.
- Ranges are cached in memory. Requests never call an external service.
- Optional override file: `CLOUDFLARE_IP_RANGES_FILE` (one CIDR per line).
  Invalid files (malformed CIDR, `/0`, overly broad prefixes, oversized files)
  are ignored and the bundled list is used.
- Controlled refresh: `CLOUDFLARE_IP_RANGES_AUTO_REFRESH=true` starts one
  background task that fetches both official HTTPS lists with a 5 second
  timeout and 32 KiB response cap, validates every entry, and swaps the
  in-memory list atomically. On any error the previous list is kept.
- `CLOUDFLARE_ONLY=true` rejects HTTP requests with 403 unless the socket peer
  is in a verified Cloudflare range or is loopback (for local platform health
  checks). Headers cannot satisfy this check. Keep it `false` on Vercel.
- No diagnostic endpoint echoes the origin address or the peer address.

## 4. Turnstile

### Widget

- Name: `Vouch verification`; mode: managed; domains:
  `quadton-vouch.vercel.app`, `quadton-vouch-genesis26s-projects.vercel.app`
  and `localhost` (local testing).
- Keys live in the Vercel project environment only. For self-hosted deployments,
  set `TURNSTILE_SITE_KEY` and `TURNSTILE_SECRET_KEY` in the server environment.
  Never put the secret in a template, script or repository file.
- Turnstile is disabled when either key is empty. With default settings no
  Cloudflare script, iframe or CSP origin is added to any page.

### Where it is enforced

- Verification check submission: `POST /api/verify/check` with action
  `verify_check`. The check page renders an explicit widget only when enabled.
- Appeal submission: `POST /appeal` with action `appeal`. Both appeal forms
  include an implicit widget when enabled.
- Turnstile is an additional layer. OAuth, CSRF, rate limits, session checks,
  anti-alt checks and authorization remain enforced.

### Server-side validation (`vouch/cloudflare/turnstile.py`)

1. Token must be present, printable ASCII, length 1-2048.
2. Token digest is stored in a bounded in-memory replay cache before the
   network call. A reused token is rejected without a second Siteverify call.
   No raw token is stored or logged.
3. POST to `https://challenges.cloudflare.com/turnstile/v0/siteverify` with the
   secret and response. Timeout: `TURNSTILE_TIMEOUT_SECONDS` (default 4.0).
   No `remoteip` is sent, so Vouch does not forward raw client addresses to an
   additional third party.
4. Response must be HTTP 200, JSON, `success: true`, matching `action`, matching
   `hostname` (`TURNSTILE_EXPECTED_HOSTNAME` or the host of `PUBLIC_BASE_URL`),
   and a valid `challenge_ts` no older than `TURNSTILE_MAX_AGE_SECONDS`
   (default 300) and not more than 60 seconds in the future.
5. Any failure gives a clear user-facing error. Missing/invalid/expired/replay/
   mismatch returns HTTP 400. Siteverify outage returns HTTP 503 by default
   (`TURNSTILE_UNAVAILABLE_POLICY=reject`). An operator may set
   `TURNSTILE_UNAVAILABLE_POLICY=allow` to explicitly skip only the challenge
   during an outage; every other control stays active, and a warning is logged.
6. Outcomes are counted in `vouch_turnstile_validations_total{outcome=...}`.
   Labels are fixed outcome names, never tokens or IPs.

Limitations: the replay cache is per process. On serverless/multi-instance
deployments, Cloudflare's own single-use token enforcement remains the primary
replay barrier; Vouch's cache blocks replay within one instance. Tokens expire
on Cloudflare's side and by the timestamp check.

### CSP

When Turnstile is enabled, the Content-Security-Policy adds exactly
`https://challenges.cloudflare.com` to `script-src`, `connect-src`, `frame-src`
and `style-src`. When disabled, the strict self-only CSP is unchanged.

## 5. WAF and rate-limiting rules (prepared, not applied)

No zone exists today, so these rules were not created. They are defined in
`vouch/cloudflare/rules.py` and applied by `scripts/cloudflare_apply.py`.

Five free-plan custom rules (`http_request_firewall_custom` phase):

| Ref | Action (enforced) | Purpose |
|---|---|---|
| `vouch_sensitive_files` | block | Probes for `.env`, `.git`, `.svn`, `wp-admin`, `wp-login.php`, `phpmyadmin`, `xmlrpc.php`, `server-status`, `actuator`, `docker-compose.yml`, `config.json`, `backup.*`. |
| `vouch_sqli_patterns` | managed challenge | Common SQL injection tokens in path or query. |
| `vouch_xss_patterns` | managed challenge | Common XSS patterns in path or query. |
| `vouch_malformed_requests` | block | TRACE/TRACK/CONNECT, `../`, `%00`, `%5c`. |
| `vouch_scanner_user_agents` | managed challenge | Known scanner user agents (sqlmap, nikto, nmap, masscan, acunetix, nessus, zgrab, nuclei). |

`--staging` switches these rules to the `log` action so they can be observed
before enforcement. If the plan rejects the `log` action, the script reports
the API error and makes no paid upgrade.

One free-plan rate-limiting rule (`http_ratelimit` phase):

- Ref `vouch_auth_rate_limit`, action `managed_challenge`.
- Expression: paths `/auth/login`, `/auth/callback`, `/appeal`,
  `/api/verify/check`.
- `ip.src`, 40 requests per 60 seconds, 60 second mitigation timeout.
- Existing non-Vouch rules are preserved. If the plan's single-rule quota is
  already used, the script reports the error and does not delete the existing
  rule.

Vouch's application-level rate limits (`VERIFY_CHECK_RATE_LIMIT`, `OAUTH_RATE_LIMIT`,
`APPEAL_RATE_LIMIT`, per-account limits, optional Redis) stay enabled and are
the primary protection on Vercel.

Not matched by design: Discord OAuth initiation/callback, verification landing
and check pages, API reads with a moderator session, static assets, health
endpoints and normal dashboard traffic.

## 6. Security-event monitoring

Optional and disabled by default. Configuration: `CLOUDFLARE_API_TOKEN`,
`CLOUDFLARE_ZONE_ID`, `CLOUDFLARE_SECURITY_EVENTS_ENABLED=true`.

- One bounded GraphQL query per interval (minimum 60 seconds, default 300) to
  `https://api.cloudflare.com/client/v4/graphql`.
- Only `firewallEventsAdaptiveGroups` aggregate counts by `action` are
  requested. Paths, user agents, client addresses and raw event data are never
  requested or stored.
- Metrics: `vouch_cloudflare_security_events_total{action}`,
  `vouch_cloudflare_security_events_last_success_timestamp_seconds`,
  `vouch_cloudflare_security_events_poll_failures_total`.
- The monitoring dashboard shows the last poll time and action counts.
  `/health` includes a coarse `cloudflare` block (modes, range count, last poll
  time) without secrets, hostnames or IPs.
- Failures keep the service running, log only the error type and continue at
  the next interval. No retry storm.
- SSL/TLS error events, origin connectivity events and DNS change feeds are not
  polled: they need zone-level products or API scopes that are not available in
  this account state.

## 7. Origin protection and DNS/SSL steps for a future zone

When a custom domain is added and the zone is available:

1. Point the custom domain at Cloudflare nameservers (registrar step), then
   attach it to the Vercel project. Do not proxy mail or non-HTTP services.
2. Keep MX, TXT (SPF/DKIM/DMARC, verification) records DNS-only. Proxy only the
   HTTP/HTTPS record for the Vouch web app.
3. Verify Vercel serves a valid certificate for the custom domain, then run:
   `python scripts/cloudflare_apply.py --apply --ssl-mode strict --enable-always-https`
   Do not set Full (strict) until the certificate is valid.
4. Enable HSTS only after HTTPS works for the domain and subdomains:
   `--apply --enable-hsts`. The script sets a 180-day max-age with
   `includeSubDomains` and preload disabled.
5. Enable Bot Fight Mode with `--enable-bot-fight-mode`. Free Bot Fight Mode can
   challenge automated traffic; check security events and Vouch error rates
   after enabling. Discord OAuth callbacks are browser requests and should not
   be blocked; Vouch server-to-server calls go to Discord, not to Vouch.
6. Enable DNSSEC with `--enable-dnssec`, then add the printed DS record at the
   registrar. DS submission cannot be automated by Cloudflare.
7. Roll out WAF rules in staging first:
   `python scripts/cloudflare_apply.py --apply --staging --backup cloudflare-backup.json`.
   Review Security Events, then run without `--staging`.

Origin firewall for a self-hosted origin (not Vercel):

- Allow inbound TCP 443/80 only from the official Cloudflare ranges listed in
  section 3, deny other HTTP/HTTPS traffic.
- Keep SSH and deployment access on a separate allowlist for your own
  addresses. Do not lock out your deployment path or health checks.
- Prefer a Cloudflare Tunnel for the web app so no inbound HTTP port is open.
- Set `TRUST_CLOUDFLARE_HEADERS=true` and `CLOUDFLARE_ONLY=true` on that origin.
- Keep `/health/live` reachable from loopback for local probes.
- On Vercel these network rules cannot be applied; use the Cloudflare proxy/WAF
  on a custom domain and the application-level controls in Vouch.

Cloudflare Access (if enabled later): create a self-hosted Access application
for `dashboard/monitoring` and `/metrics` with an allow policy for your admin
email, and keep the Vouch superadmin session check and monitoring token. Do not
put `/verify/*`, `/auth/*`, `/api/verify/*` or `/appeal` behind Access.

## 8. API token security

Use scoped API tokens, never the Global API Key. Store tokens only in the
server secret manager or environment. The apply script reads only
`CLOUDFLARE_API_TOKEN` from the environment, never prints it and never writes it
to the backup file.

| Use | Minimum permissions |
|---|---|
| Read-only audit (`scripts/cloudflare_apply.py` without `--apply`) | Zone:Read, Zone Settings:Read, Zone WAF:Read, DNS:Read, Analytics:Read (for events), Account Settings:Read if listing zones |
| Apply WAF/rate-limit rules | Zone WAF:Edit plus Zone:Read |
| Apply SSL/HTTPS/Bot Fight Mode | Zone Settings:Edit plus Zone:Read |
| Enable DNSSEC | Zone:Edit plus DNS:Edit |
| Turnstile widget management | Account Turnstile:Edit (account-scoped) |
| Security-event polling | Zone Analytics:Read (or Account Analytics:Read) for the one zone |

Limit zone resources to the Vouch zone. Keep a separate read-only token for
inspection if needed. Do not create extra tokens unnecessarily. The connected
integration token is not exposed to the repository or logs.

## 9. IP privacy

- Vouch's HMAC-SHA256 architecture is unchanged: raw IPs, subnets and
  fingerprints are hashed with `HASH_PEPPER`; session and OAuth signatures use
  the separate `SESSION_SECRET`. No HMAC format changed.
- No raw IP is written to the database, metrics labels, logs, Sentry events or
  Turnstile requests.
- Cloudflare-related request headers (`CF-Connecting-IP`, `CF-Connecting-IPv6`,
  `True-Client-IP`, `X-Forwarded-For`, `Forwarded`, `X-Real-IP`,
  `CF-Access-Jwt-Assertion`, `CF-Turnstile-Response`) and Cloudflare/Turnstile
  secrets are scrubbed from structured logs and Sentry events. Literal IP
  addresses are also redacted from strings sent to logs and error tracking.
- Cloudflare is a reverse proxy, CDN and security provider. It processes
  visitor IP addresses as part of its service. Using Cloudflare does **not**
  make IP addresses anonymous. Cloudflare's own data retention and logging
  controls are separate from Vouch; review them in the Cloudflare dashboard.
- Turnstile validation does not forward the visitor IP to Siteverify.

## 10. Environment variables

See [.env.example](../.env.example) for every variable. Cloudflare-specific
names:

| Variable | Default | Purpose |
|---|---|---|
| `TRUST_CLOUDFLARE_HEADERS` | `false` | Trust `CF-Connecting-IP` only from verified Cloudflare peers. |
| `CLOUDFLARE_IP_RANGES_FILE` | empty | Optional validated CIDR list override. |
| `CLOUDFLARE_IP_RANGES_URL_V4` / `_V6` | official URLs | Refresh sources. |
| `CLOUDFLARE_IP_RANGES_REFRESH_SECONDS` | `86400` | Refresh interval (minimum 300). |
| `CLOUDFLARE_IP_RANGES_AUTO_REFRESH` | `false` | Start the background refresh task. |
| `CLOUDFLARE_IP_RANGES_TIMEOUT_SECONDS` | `5.0` | Refresh request timeout. |
| `CLOUDFLARE_ONLY` | `false` | Reject direct-origin peers (self-hosted origin only). |
| `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY` | empty | Enable Turnstile when both are set. |
| `TURNSTILE_EXPECTED_HOSTNAME` | `PUBLIC_BASE_URL` host | Siteverify hostname check. |
| `TURNSTILE_VERIFY_URL` | official Siteverify URL | Override for tests only. |
| `TURNSTILE_TIMEOUT_SECONDS` | `4.0` | Siteverify timeout. |
| `TURNSTILE_MAX_AGE_SECONDS` | `300` | Maximum accepted token age. |
| `TURNSTILE_UNAVAILABLE_POLICY` | `reject` | `reject` (503) or explicit `allow` on outage. |
| `CLOUDFLARE_API_TOKEN` | empty | Scoped token for events and `scripts/cloudflare_apply.py`. |
| `CLOUDFLARE_ZONE_ID` | empty | Zone for events and the apply script. |
| `CLOUDFLARE_ACCOUNT_ID` | empty | Account ID reference (Turnstile tooling). |
| `CLOUDFLARE_SECURITY_EVENTS_ENABLED` | `false` | Enable optional event polling. |
| `CLOUDFLARE_EVENTS_INTERVAL_SECONDS` | `300` | Poll interval (minimum 60). |
| `CLOUDFLARE_EVENTS_LOOKBACK_SECONDS` | `300` | First-poll lookback window. |
| `CLOUDFLARE_EVENTS_TIMEOUT_SECONDS` | `5.0` | GraphQL timeout. |
| `CLOUDFLARE_GRAPHQL_URL` | official URL | Override for tests only. |

On Vercel, add these in Project Settings → Environment Variables. Never commit
real values.

## 11. Script usage

```bash
# Read-only audit (no writes):
CLOUDFLARE_API_TOKEN=... CLOUDFLARE_ZONE_ID=... python scripts/cloudflare_apply.py

# Apply rules in staging (log) mode with a backup:
CLOUDFLARE_API_TOKEN=... CLOUDFLARE_ZONE_ID=... python scripts/cloudflare_apply.py \
  --apply --staging --backup cloudflare-backup.json

# Enforce rules and safe HTTPS/Bot Fight Mode settings:
... --apply --enable-bot-fight-mode --enable-always-https

# Roll back settings and rulesets from the backup:
CLOUDFLARE_API_TOKEN=... CLOUDFLARE_ZONE_ID=... python scripts/cloudflare_apply.py \
  --rollback cloudflare-backup.json
```

`cloudflare-backup*.json` is git-ignored. The backup contains zone settings,
rulesets and DNS records but no token. Turnstile widgets are not changed by
this script.

## 12. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Zone list returns 403 `Invalid access token` | Connected token lacks Zone:Read or is not scoped to a zone. Use a scoped token in `CLOUDFLARE_API_TOKEN` for the apply script; the integration cannot change zones it cannot list. |
| Turnstile returns `action_mismatch` | Widget `data-action` must equal the server action (`verify_check` for the check API, `appeal` for appeals). Recreate/redeploy the widget markup if changed. |
| Turnstile returns `hostname_mismatch` | The page hostname is not in the widget domain list or does not match `TURNSTILE_EXPECTED_HOSTNAME`. Add preview hostnames to the widget or set the expected hostname. |
| Turnstile 503 "temporarily unavailable" | Siteverify timed out or failed; default policy is fail-closed. Check Cloudflare status, then retry. Set `TURNSTILE_UNAVAILABLE_POLICY=allow` only as an explicit temporary choice. |
| Turnstile widget does not render | Check both keys are set in the deployed environment, CSP includes `https://challenges.cloudflare.com` (automatic when enabled), and the widget domain includes the current host. |
| `CF-Connecting-IP` appears ignored | The direct peer is not a verified Cloudflare range (for example Vercel edge). Keep `TRUST_CLOUDFLARE_HEADERS=false` unless Cloudflare is the direct peer, or configure `TRUSTED_PROXY_CIDRS` for the actual proxy. |
| Every request gets 403 after `CLOUDFLARE_ONLY=true` | Traffic is reaching the origin without Cloudflare, or the app is behind another proxy (for example Vercel). Disable the flag and fix the origin/allowlist. |
| Rate-limit rule apply fails | The free plan allows one rule and an existing rule may already use it. The script does not remove existing rules; inspect the audit output. |
| Event polling records nothing | Polling is disabled, token/zone is missing, the zone has no events, or the plan does not expose the dataset. Check `/health` `cloudflare.security_events` and logs for `cloudflare_security_events_poll_failed`. |

## 13. Rollback

- **Turnstile code:** remove `TURNSTILE_SITE_KEY` and `TURNSTILE_SECRET_KEY`
  from the environment and redeploy. Turnstile becomes a no-op and the strict
  self-only CSP returns. The widget can be deleted in the Cloudflare dashboard.
- **Vercel environment:** remove the two Turnstile variables from the project
  (they affect only the next deployment; the current production deployment is
  unchanged until redeploy).
- **App configuration:** set `TRUST_CLOUDFLARE_HEADERS=false`,
  `CLOUDFLARE_ONLY=false`, `CLOUDFLARE_IP_RANGES_AUTO_REFRESH=false`,
  `CLOUDFLARE_SECURITY_EVENTS_ENABLED=false`.
- **Zone changes:** run the script `--rollback cloudflare-backup.json` to
  restore the settings and ruleset entrypoints captured before `--apply`.
  Revert DNS/DNSSEC changes manually from the backup's DNS records and DNSSEC
  status; remove the DS record at the registrar if DNSSEC was enabled.
