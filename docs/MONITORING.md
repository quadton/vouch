# Monitoring and observability

Vouch monitors itself with structured logs, Prometheus metrics, health endpoints, optional Sentry and in-process operational alerts. Nothing in this system invents data: every gauge, counter, health status and incident comes from a real measurement or persisted record.

## Architecture

| Component | File | Purpose |
|---|---|---|
| Structured logging | `vouch/monitoring/logging_setup.py` | structlog over stdlib logging, JSON output (`LOG_FORMAT=json` by default), request/correlation context, sensitive-key redaction |
| HTTP middleware | `vouch/monitoring/middleware.py` | Pure ASGI middleware for `X-Request-ID` / `X-Correlation-ID`, request timing, HTTP status metrics, slow/error logs |
| Metrics | `vouch/monitoring/metrics.py` | Dedicated Prometheus registry (`prometheus-client`) plus runtime collector for uptime, memory and CPU |
| Health | `vouch/monitoring/health.py` | Liveness, readiness (database ping), coarse component report, bot heartbeat check |
| Alerts | `vouch/monitoring/alerts.py` | Threshold + duration + cooldown + dedup alert manager, optional Discord webhook, incident persistence |
| Sentry | `vouch/monitoring/sentry.py` | Optional Sentry SDK initialization with scrubbing; disabled for `environment=test` or empty DSN |
| Dashboard snapshot | `vouch/monitoring/dashboard.py` | Reads live metrics, health, incidents and resources for the superadmin dashboard |
| Runtime helpers | `vouch/monitoring/runtime.py` | Event-loop lag monitor task |

OpenTelemetry is intentionally not required. Structured logs carry request and correlation IDs, and Prometheus histograms provide latency by route template. Sentry provides optional distributed performance sampling when configured. The instrumentation is deliberately small to keep resource usage low.

## Logging

- Format is one JSON object per line; set `LOG_FORMAT=text` or `LOG_JSON=false` for readable local output.
- `LOG_LEVEL` controls verbosity (default `INFO`).
- Every request gets a request ID and correlation ID. A client-supplied `X-Request-ID` / `X-Correlation-ID` is accepted only after cleaning to a safe bounded identifier; both are returned as response headers.
- Sensitive keys (`authorization`, `cookie`, `token`, `secret`, `password`, `ip`, `fingerprint`, `signals`, `evidence`, hashes and similar) are replaced with `[redacted]` before emission.
- Unhandled exceptions are logged with type and request context, reported to Sentry when enabled, and returned as a generic error to the client. Stack traces are never returned publicly.
- Startup and shutdown events (`app_startup`, `app_shutdown`) log environment, release, uptime and optional Sentry state.

## Endpoints

| Endpoint | Dependencies | Response |
|---|---|---|
| `GET /health/live` | None | `200 {"status":"ok","service":"vouch","version":"..."}` |
| `GET /health/ready` | Database ping (3s timeout) | `200` when database is ok; `503 {"status":"not_ready",...}` when not |
| `GET /health` | Database, provider circuit states, bot heartbeat | Coarse component status. Provider outages appear as `degraded`/`unavailable` and are distinguishable from `database: fail` |
| `GET /metrics` | Metrics registry | Prometheus text format; requires token or superadmin session |
| `GET /dashboard/monitoring` | Superadmin session | Live HTML dashboard |

Security properties:

- `/health/live` never calls external providers.
- `/health/ready` checks the database and reports failure accurately with `503`.
- Error details expose only the exception class name (for example `TimeoutError`), never connection strings, hostnames, IPs, stack traces or secrets.
- `/metrics` returns `401` with `WWW-Authenticate: Bearer realm="vouch-metrics"` when unauthenticated and `403` when a non-superadmin session supplies no valid token.
- Access is granted by matching `Authorization: Bearer <MONITORING_TOKEN>` or `X-Monitoring-Token` with constant-time comparison, or by a superadmin dashboard session.
- No endpoint accepts a user ID or verification ID, so monitoring cannot enumerate users or history.
- Health and monitoring routes use `Cache-Control: no-store`.

If `MONITORING_TOKEN` is empty, only a superadmin session can read `/metrics`. Set a long random token (for example `python -c "import secrets; print(secrets.token_urlsafe(32))"`) for Prometheus scraping.

## Metrics reference

All metrics live in the dedicated `vouch` registry and use low-cardinality labels only. Routes are templated (`/verify/{guild_id}/{token}`, not raw URLs). No Discord ID, IP address, username, raw fingerprint or secret is ever a label.

### HTTP

| Metric | Type | Labels |
|---|---|---|
| `vouch_http_requests_total` | Counter | `method`, `route`, `status` |
| `vouch_http_request_duration_seconds` | Histogram | `method`, `route` |
| `vouch_http_errors_total` | Counter | `method`, `route`, `status_class` |
| `vouch_http_requests_in_flight` | Gauge | none |
| `vouch_rate_limit_rejections_total` | Counter | `scope` |
| `vouch_auth_failures_total` | Counter | `reason` |

### Verification

| Metric | Type | Labels |
|---|---|---|
| `vouch_verification_attempts_total` | Counter | none |
| `vouch_verification_approved_total` | Counter | none |
| `vouch_verification_blocked_total` | Counter | none |
| `vouch_verification_manual_review_total` | Counter | none |
| `vouch_verification_retry_total` | Counter | none |
| `vouch_verification_failures_total` | Counter | `reason` (non-approved outcomes only) |
| `vouch_verification_provider_unavailable_total` | Counter | none |
| `vouch_verification_processing_seconds` | Histogram | none |

### Anti-alt

| Metric | Type | Labels |
|---|---|---|
| `vouch_anti_alt_decisions_total` | Counter | `classification` |
| `vouch_anti_alt_strong_detections_total` | Counter | none |
| `vouch_anti_alt_manual_review_decisions_total` | Counter | none |
| `vouch_anti_alt_degraded_assessments_total` | Counter | `source` |
| `vouch_anti_alt_retrieval_failures_total` | Counter | `source` |
| `vouch_anti_alt_expired_evidence_total` | Counter | none |
| `vouch_anti_alt_similarity` | Histogram | none |
| `vouch_anti_alt_evidence_categories_total` | Counter | `category` |
| `vouch_anti_alt_decision_seconds` | Histogram | none |

### Providers

| Metric | Type | Labels |
|---|---|---|
| `vouch_provider_requests_total` | Counter | `provider`, `outcome` (`success`, `failed`, `timeout`, `unsupported`, `disabled`, `invalid_input`) |
| `vouch_provider_latency_seconds` | Histogram | `provider` |
| `vouch_provider_cache_total` | Counter | `provider`, `result` (`hit`, `miss`) |
| `vouch_provider_circuit_state` | Gauge | `provider` (1 = open) |
| `vouch_provider_circuit_openings_total` | Counter | `provider` |
| `vouch_provider_unsupported_plan_total` | Counter | `provider` |

### Infrastructure

| Metric | Type | Labels |
|---|---|---|
| `vouch_process_cpu_percent` | Gauge | none (from runtime collector) |
| `vouch_process_memory_bytes` | Gauge | none |
| `vouch_app_uptime_seconds` | Gauge | none |
| `vouch_db_connection_failures_total` | Counter | none |
| `vouch_db_query_duration_seconds` | Histogram | `operation` |
| `vouch_background_task_failures_total` | Counter | `task` |
| `vouch_event_loop_lag_seconds` | Gauge | none |
| `vouch_discord_bot_connected` | Gauge | none |
| `vouch_discord_bot_latency_seconds` | Gauge | none |
| `vouch_alerts_fired_total` | Counter | `kind` |

CPU and memory readings come from `/proc/self/status` on Linux and `process_time`/resource usage where available; they are current snapshots, not fabricated history.

## Operational alerts

`AlertManager` runs in the web app (`MONITORING_INTERVAL_SECONDS`, default 30s). Each rule has a threshold, duration and cooldown (default `ALERT_COOLDOWN_SECONDS=300`). A rule fires only after the condition stays above the threshold for its duration, then deduplicates while active and respects the cooldown after recovery.

| Rule kind | Condition | Default threshold / duration |
|---|---|---|
| `database_down` | Database readiness check fails | immediate |
| `http_error_rate` | 5xx request ratio in the interval (or snapshot ratio) | `ALERT_ERROR_RATE_THRESHOLD=0.05`, `ALERT_DURATION_SECONDS=30` |
| `abnormal_latency` | Approximate p95 HTTP latency | `ALERT_LATENCY_P95_SECONDS=2.0`, duration 30s |
| `verification_failures` | Non-approved verification outcomes in the interval | `ALERT_VERIFICATION_FAILURE_THRESHOLD=10`, window `ALERT_VERIFICATION_WINDOW_SECONDS=60` |
| `anti_alt_retrieval_failures` | Anti-alt retrieval failures in the interval | `ALERT_RETRIEVAL_FAILURE_THRESHOLD=5`, window `ALERT_RETRIEVAL_WINDOW_SECONDS=60` |
| `provider_outage` | Provider failed/timeout responses in the interval | `ALERT_PROVIDER_FAILURE_THRESHOLD=5`, window `ALERT_PROVIDER_WINDOW_SECONDS=60` |
| `circuit_breaker` | Closed-to-open circuit breaker transitions in the interval | `ALERT_CIRCUIT_BREAKER_THRESHOLD=3`, window `ALERT_RETRIEVAL_WINDOW_SECONDS=60` |
| `high_memory` | Resident memory above threshold | `ALERT_MEMORY_BYTES=1073741824` (1 GiB), duration 30s |
| `background_worker_failure` | Background task failures in the interval | `ALERT_WORKER_FAILURE_THRESHOLD=1`, duration 30s |

Alert records contain only kind, severity, a short generic summary and a coarse numeric value. They never include Discord IDs, usernames, IPs, fingerprints, evidence or secrets.

### Discord webhook

Set `ALERT_WEBHOOK_URL` to a Discord webhook URL. Vouch sends an embed titled `Vouch alert: <kind>` with severity and summary, and sets `allowed_mentions` to parse nothing so alerts cannot ping roles or users. Webhook failures are logged by exception type and never crash alert evaluation. If no webhook is configured, incidents are still stored and shown on the dashboard.

### Incidents

Incidents are persisted in `operational_incidents` (migration 006) and held in memory (latest 100). The dashboard shows up to 25 recent incidents. Incidents older than 30 days are removed by the regular cleanup job.

### Application downtime

The web process cannot alert about its own total outage. Use an external uptime probe (for example your hosting provider's health check, Better Stack, UptimeRobot or a Prometheus blackbox exporter) against `GET /health/ready` or `GET /health/live`. `/health/live` proves the process is running; `/health/ready` proves the database is reachable. Do not publish a public status page from this process alone.

## Monitoring dashboard

`GET /dashboard/monitoring` is restricted to superadmins (`SUPERADMIN_IDS`) and linked from the dashboard sidebar for them. It shows:

- Application status, version, environment, uptime and resource usage.
- Database status and ping latency.
- Provider status and configured count.
- Discord bot status from the real heartbeat table (`bot_heartbeats`); shows `unknown` when no bot has reported.
- Request volume, status distribution, 4xx/5xx counts, error rate and average/p50/p95/p99 latency.
- Verification statistics (attempts, approved, blocked, review, retry, failure reasons).
- Anti-alt statistics (decision counts, strong/manual-review, degraded sources, retrieval failures, similarity, categories).
- Provider request/latency snapshots.
- Recent operational incidents and active alerts.
- Background task failure count and event-loop lag.

### Historical data limits

Prometheus counters are reset when the process restarts, and there is no long-term time-series database in the repository. The dashboard explicitly says counters cover **"since process start"** and shows an empty state when no requests or incidents have been recorded. Persisted history exists only for operational incidents (`operational_incidents`) and bot heartbeats (`bot_heartbeats`). For long-term history, scrape `/metrics` with Prometheus or another compatible system.

## Error tracking (Sentry)

Sentry is optional and uses the official `sentry-sdk` package.

- `SENTRY_DSN` enables it; leave empty to disable.
- `SENTRY_ENABLED=false` disables it even when a DSN is set.
- `environment=test` (via `VOUCH_ENV=test`) never initializes Sentry.
- `SENTRY_TRACES_SAMPLE_RATE` controls performance sampling (default `0.05`); `SENTRY_PROFILES_SAMPLE_RATE` controls profiling sampling (default `0`).
- Release is reported as `vouch@<VOUCH_RELEASE>` and environment from `VOUCH_ENV` / `ENVIRONMENT`.
- SDK data collection disables user info, cookies, HTTP bodies and URL query parameters.
- `before_send` scrubs the event again: removes `user`, cookies, query strings, bodies, strips credentials/cookies/CSRF headers, redacts IPs/usernames/tokens/fingerprints and drops breadcrumb data.
- Initialization failures log only the exception type, never the DSN.

## Bot monitoring

The Discord bot process (`vouch/bot/bot.py`):

- Writes a heartbeat every 30 seconds to `bot_heartbeats` with instance ID, guild count and gateway latency.
- Sets `vouch_discord_bot_connected` and `vouch_discord_bot_latency_seconds`.
- Tracks gateway disconnect/resume events in structured logs.
- Measures event-loop lag every 0.5 seconds.
- Registers SIGINT/SIGTERM handlers and cancels background tasks on graceful shutdown.
- Records background task failures in `vouch_background_task_failures_total`.
- Records failures in `vouch_background_task_failures_total` instead of crashing loops.

Bot heartbeats older than 7 days are removed by cleanup. The health endpoint treats a heartbeat older than 90 seconds as `stale`.

## Database storage added by monitoring

Migration `006_monitoring_and_policy.sql` adds:

- `guilds.alt_policy` (`standard`, `high_risk_review`, `strict`) with a check constraint.
- `operational_incidents` (id, kind, severity, summary, value, created_at) with an index on `created_at desc`.
- `bot_heartbeats` (instance_id primary key, guild_count, latency_ms, started_at, last_seen_at) with an index on `last_seen_at desc`.

No existing rows are changed or deleted by the migration. Metrics themselves are in-process and are not written to PostgreSQL.

## Configuration summary

| Variable | Default | Notes |
|---|---|---|
| `VOUCH_ENV` / `ENVIRONMENT` | `production` | Use `test` or `development` only outside production |
| `VOUCH_RELEASE` | package version | Sentry release identifier |
| `LOG_LEVEL` | `INFO` | Standard log level |
| `LOG_FORMAT` | `json` | `text` for local readable logs |
| `SENTRY_DSN` | empty | Optional |
| `SENTRY_ENABLED` | `true` | Set `false` to disable |
| `SENTRY_TRACES_SAMPLE_RATE` | `0.05` | Clamped 0..1 |
| `SENTRY_PROFILES_SAMPLE_RATE` | `0.0` | Clamped 0..1 |
| `MONITORING_TOKEN` | empty | Protects `/metrics` |
| `MONITORING_INTERVAL_SECONDS` | `30` | Alert evaluation interval |
| `ALERT_WEBHOOK_URL` | empty | Optional Discord webhook |
| `ALERT_COOLDOWN_SECONDS` | `300` | Per-rule cooldown |
| `ALERT_DURATION_SECONDS` | `30` | Default breach duration for rate/resource rules |
| `ALERT_ERROR_RATE_THRESHOLD` | `0.05` | 5xx ratio |
| `ALERT_LATENCY_P95_SECONDS` | `2.0` | p95 latency |
| `ALERT_VERIFICATION_FAILURE_THRESHOLD` | `10` | Per interval |
| `ALERT_VERIFICATION_WINDOW_SECONDS` | `60` | Informational window label |
| `ALERT_RETRIEVAL_FAILURE_THRESHOLD` | `5` | Per interval |
| `ALERT_RETRIEVAL_WINDOW_SECONDS` | `60` | Informational window label |
| `ALERT_PROVIDER_FAILURE_THRESHOLD` | `5` | Per interval |
| `ALERT_PROVIDER_WINDOW_SECONDS` | `60` | Informational window label |
| `ALERT_CIRCUIT_BREAKER_THRESHOLD` | `3` | Circuit activations per interval |
| `ALERT_MEMORY_BYTES` | `1073741824` | Resident memory threshold |
| `ALERT_WORKER_FAILURE_THRESHOLD` | `1` | Background failures per interval |
