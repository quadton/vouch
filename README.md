# Vouch

Vouch is a Discord verification, account-correlation and anti-alt platform. It keeps out ban evaders, alt accounts, VPNs, proxies and Tor exits while storing only keyed hashes and coarse connection flags. It runs as a small FastAPI web app, a Discord gateway bot and one PostgreSQL database.

## Features

- **Private verification links** delivered by DM or ephemeral reply, signed and single-use, with OAuth2 + PKCE (`identify` scope only).
- **Advanced anti-alt detection** with a provider-independent, versioned fingerprint engine. Device similarity is probabilistic browser similarity, not proof of physical identity.
- **Multi-provider IP intelligence**: IPQualityScore, IPinfo Plus/Max, MaxMind and IP2Proxy, plus local Tor and hosting datasets. Providers are optional and failures never silently become a clean result.
- **Moderation workflows** for review queues, appeals, flags, bans, audit logs and configurable per-server policy.
- **Security policies** for trusted proxies, request limits, rate limits, fail-closed anti-alt retrieval, production startup checks and strict CSP.
- **Operational monitoring** with structured JSON logs, request/correlation IDs, Prometheus metrics, health endpoints, optional Sentry, alerting and a superadmin monitoring dashboard.
- **Free Cloudflare edge security**: verified `CF-Connecting-IP` extraction, optional server-side Turnstile validation with replay protection, optional security-event polling, custom WAF/rate-limit rule builders and an audit/apply/rollback script.

## Quick start

```bash
python3.12 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env             # fill in values; never commit .env
pytest -q                        # 265 tests
python run_web.py                # http://localhost:8000
python -m vouch.bot.bot          # separate process; needs DISCORD_BOT_TOKEN
```

Production startup fails clearly when mandatory variables are missing. See [.env.example](.env.example) for every environment variable and [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for deployment steps.

## Monitoring at a glance

| Endpoint | Purpose | Access |
|---|---|---|
| `GET /health/live` | Process liveness, no external dependencies | Public |
| `GET /health/ready` | Database readiness; `503` when the database is down | Public |
| `GET /health` | Coarse component status (database, providers, bot) without secrets | Public |
| `GET /metrics` | Prometheus text exposition | `MONITORING_TOKEN` bearer/`X-Monitoring-Token` or superadmin session |
| `GET /dashboard/monitoring` | Live monitoring dashboard | Superadmin dashboard session only |

Metrics are collected in process and labelled only with low-cardinality values (`method`, route template, status, provider, classification). Discord IDs, IP addresses, usernames and fingerprints are never labels. The dashboard shows only collected values and marks request counters as "since process start". See [docs/MONITORING.md](docs/MONITORING.md).

## Anti-alt reliability

- Every critical evidence query returns an explicit `RetrievalOutcome`: `ok_matches`, `ok_no_matches`, `partial_failure` or `complete_failure`.
- A failed query is never treated as "no related account". The assessment is marked degraded, keeps available evidence and never reports a clean result.
- Degraded checks follow `ANTI_ALT_RETRIEVAL_FAILURE_POLICY` (`retry` by default, or `review`). They never auto-approve, never auto-ban and do not store hashes.
- The engine in `vouch/anti_alt/` is the single authority for account-correlation classification. Legacy `assess_alt()` only downgrades unsafe blocks to review; it cannot create or override correlation evidence.
- Per-server `alt_policy` selects `standard` (default), `high_risk_review` or `strict`. Strong evidence always blocks.

See [docs/ANTI_ALT.md](docs/ANTI_ALT.md) for the full decision flow and the synthetic fingerprint evaluation metrics.

## Requirements

- Python 3.12
- PostgreSQL 13+ (tested against Supabase and PostgreSQL 16 in CI)
- Optional: Redis for shared rate limits, Sentry DSN, Discord alert webhook, IP intelligence provider keys

## Documentation

- [Monitoring and observability](docs/MONITORING.md)
- [Cloudflare security integration](docs/CLOUDFLARE.md)
- [Anti-alt architecture](docs/ANTI_ALT.md)
- [Provider configuration guide](docs/PROVIDERS.md)
- [Deployment guide](docs/DEPLOYMENT.md)
- [Database migration guide](docs/MIGRATIONS.md)
- [Troubleshooting guide](docs/TROUBLESHOOTING.md)
- [Security policy](SECURITY.md)
- [Privacy notice](PRIVACY.md)
- [Contributing](CONTRIBUTING.md)
- [Vercel deployment](docs/DEPLOY_VERCEL.md)
- [Orihost bot deployment](docs/DEPLOY_ORIHOST.md)
- [CLI and bot command reference](vouch/README.md)

## Tests and CI

The test suite covers unit, integration, security and failure behavior, including anti-alt retrieval failures for every source, alerts, metrics authorization, provider metrics, template rendering, security headers, CSRF, OAuth replay and concurrent verification attempts. GitHub Actions (`.github/workflows/ci.yml`) runs lint, format check, type check, Bandit, pip-audit, compile check, the full test suite and PostgreSQL migration validation.

## Repository layout

```
vouch/
  config.py            environment settings and validation
  crypto.py            peppered hashes, signed cookies and tokens
  verify_service.py    one verification check, start to finish
  db.py                PostgreSQL repository (asyncpg, plain SQL)
  anti_alt/            fingerprint, similarity, correlation, pipeline, retrieval, evaluation
  intel/               normalized provider chain, classification, local datasets
  monitoring/          metrics, structured logging, middleware, health, alerts, Sentry, dashboard
  web/                 FastAPI routes, templates, static assets
  bot/bot.py           Discord bot process (heartbeat, role grants, logs, cleanup)
migrations/            001..006 forward-only SQL migrations
scripts/               migration validation, DB smoke test, intel update, local preview
tests/                 pytest suite
docs/                  operational and architecture documentation
```
