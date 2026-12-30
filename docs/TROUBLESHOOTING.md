# Troubleshooting guide

## Web app refuses to start

**Symptom:** `RuntimeError: Missing required environment variables: ...` and log event `startup_configuration_invalid`.

**Cause:** Production startup validation found missing mandatory settings.

**Fix:** Set the listed variables (`SESSION_SECRET`, `HASH_PEPPER`, `PUBLIC_BASE_URL`, `DATABASE_URL` when no repository is injected, `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`). Never use `VOUCH_ENV=test` in production.

## `/health/ready` returns 503

- Response `checks.database` is `fail`. The database ping failed within 3 seconds.
- Check `DATABASE_URL`, database credentials, SSL mode, network access and provider status.
- The error detail contains only the exception class (for example `TimeoutError`), not the connection string.
- Use the database provider console or your own PostgreSQL client to diagnose the actual connection issue.

## `/metrics` returns 401 or 403

- `401`: no credentials supplied. Send `Authorization: Bearer <MONITORING_TOKEN>` or `X-Monitoring-Token: <MONITORING_TOKEN>`.
- `403`: credentials were supplied but did not match and the session is not a superadmin.
- If `MONITORING_TOKEN` is empty, only a superadmin dashboard session can read `/metrics`. Set a long random token.
- Verify there is no extra whitespace in the header value.

## Monitoring dashboard shows unknown bot status

- The bot writes a heartbeat to `bot_heartbeats` every 30 seconds.
- `unknown` means no heartbeat row exists: the bot has not started or migration 006 has not been applied.
- `stale` means the latest heartbeat is older than 90 seconds: check the bot process, gateway connection and database access.
- Heartbeats older than 7 days are deleted by cleanup.

## Monitoring counters reset after deploy

Prometheus counters are in-process and reset when the web process restarts. The dashboard labels them "since process start". For persistent history, scrape `/metrics` with Prometheus. Incidents (`operational_incidents`) and bot heartbeats are persisted in PostgreSQL.

## Alerts do not fire

- Check `ALERT_WEBHOOK_URL` and the threshold variables. Alerts still appear on the dashboard and in `operational_incidents` without a webhook.
- Threshold rules require the breach to last `ALERT_DURATION_SECONDS` (default 30s). The monitoring loop runs every `MONITORING_INTERVAL_SECONDS` (default 30s), so allow at least duration + interval.
- Alerts are deduplicated while active and respect `ALERT_COOLDOWN_SECONDS`.
- Webhook failures are logged as `alert_webhook_failed` or `alert_webhook_rejected` without exposing the URL. Confirm the webhook still exists in Discord.
- For total application downtime, use an external probe on `/health/ready`; the process cannot alert about its own outage.

## Sentry events are missing

- `SENTRY_DSN` must be set, `SENTRY_ENABLED` must not be `false`, and `VOUCH_ENV`/`ENVIRONMENT` must not be `test`.
- Look for `sentry_init_failed` with an `error_type` field.
- Unhandled exceptions are captured by the web exception handler; handled optional failures intentionally return early.
- Sensitive fields are scrubbed before sending by design.

## Verification returns `retry` or `review` with reason `anti_alt_unavailable`

- A critical anti-alt evidence query failed or timed out (`ANTI_ALT_QUERY_TIMEOUT_SECONDS`).
- This is deliberate: a database failure is never treated as "no related account". No hashes are stored and no role is granted.
- Check database health and logs with event `anti_alt_retrieval_failed` (includes `source`, `outcome`, `error_type`).
- Metrics: `vouch_anti_alt_retrieval_failures_total{source}` and `vouch_anti_alt_degraded_assessments_total{source}`.
- `ANTI_ALT_RETRIEVAL_FAILURE_POLICY=retry` (default) returns a retryable state; `review` holds for moderators. Neither auto-approves nor auto-bans.
- If failures persist, investigate the specific source query and database connection pool before changing the policy.

## Verification says VPN/provider unavailable

- If a configured privacy-capable provider fails, the check follows `INTEL_FAILURE_POLICY` (`retry`, `review`, `block`). It never reports confirmed VPN and never silently approves.
- Check provider status on `/health` and metrics `vouch_provider_requests_total{outcome="failed"|"timeout"}`.
- Check whether the circuit breaker is open (`vouch_provider_circuit_state`).
- IPinfo free/Lite lacks privacy fields and is reported as `unsupported`; use IPinfo Plus/Max or another privacy provider.
- Without any privacy-capable provider, Vouch runs in local-only mode using bundled Tor/hosting ranges.

## Members are unexpectedly held for review

- Server policy may be `high_risk_review` or `strict`. Check Dashboard -> Settings -> Anti-alt policy. `standard` is the default and only holds strong evidence or manual-review decisions.
- A degraded anti-alt retrieval causes retry/review by design.
- Review evidence in the moderation queue; explainability fields show category, confidence and related account ID (no raw fingerprints or IPs).
- Do not tune thresholds blindly; check [ANTI_ALT.md](ANTI_ALT.md) and calibration tests.

## Two unrelated iPhones or devices in the same school get flagged

- Common values are discounted and weak network evidence cannot establish device identity.
- If policy is `strict`, `SUSPICIOUS` subnet sharing holds for review. Consider `standard` or `high_risk_review` for communities with shared networks (schools, libraries, CGNAT).
- Confirm the moderation queue shows context rather than automatic bans.

## Rate limits trigger wrongly behind a proxy

- Set `TRUST_PROXY_HEADERS=true` and list the exact proxy ranges in `TRUSTED_PROXY_CIDRS`.
- Forwarding headers from untrusted peers are ignored; an empty/malformed CIDR list fails closed.
- Spoofed left-most `X-Forwarded-For` entries do not bypass limits.

## Tests fail on startup or configuration

- Run `.venv/bin/python -m pytest -q` (or `pytest -q` with the venv active).
- Ensure `VOUCH_ENV=test` is not needed for tests: fixtures set environment explicitly. Production startup tests expect a `RuntimeError` for missing secrets.
- If a new dependency upgrade breaks a transport internal, check `tests/conftest.py` and dependency compatibility before pinning.

## Database migration fails

- Read the error from `Repository.run_migrations()`; the file transaction is rolled back and the file is not recorded in `schema_migrations`.
- Confirm the database role has permission to create tables, indexes and constraints.
- Check for conflicting manually-created objects before re-running.
- Never delete `schema_migrations` rows or drop tables to force a migration. Restore a backup if needed. See [MIGRATIONS.md](MIGRATIONS.md).

## Cleanup worker or background tasks fail

- Metrics: `vouch_background_task_failures_total{task}`.
- Alert: `background_worker_failure`.
- Logs contain the task name and exception type without user data.
- Check database connectivity and the bot's log channel permissions.

## Dependency audit shows an accepted risk

- `pip-audit` reports Pillow `GHSA-rr9w-vmjp-9cg9` (ImageMath divide/modulo overflow on crafted TIFF). Vouch only opens Discord avatar image bytes and never calls `ImageMath`. There is no fixed Pillow release yet. CI ignores this advisory and the risk is documented in [SECURITY.md](../SECURITY.md). Review it again when a fixed release is published.
