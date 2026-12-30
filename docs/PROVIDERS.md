# Provider configuration guide

Vouch combines optional external IP intelligence providers with bundled local datasets. The provider-independent anti-alt engine works with none configured. External provider failure never becomes a clean result and never becomes confirmed VPN usage.

## Supported providers

| Provider | Env variables | Plan or requirement | Notes |
|---|---|---|---|
| IPQualityScore | `IPQS_API_KEY`, `IPQS_STRICTNESS`, `IPQS_ALLOW_PUBLIC_ACCESS_POINTS` | Paid API key; strictness 0-2 (default 1) | VPN, proxy, Tor and fraud signals. Public access points (CGNAT/schools/libraries) are allowed by default to reduce false positives |
| IPinfo | `IPINFO_TOKEN` | **Plus or Max** plan required for privacy fields | Free/Lite responses lack privacy data and are marked `unsupported` (never clean) |
| MaxMind | `MAXMIND_ACCOUNT_ID`, `MAXMIND_LICENSE_KEY` | GeoIP2 Insights / Anonymous Plus web service | Uses fixed `geoip.maxmind.com` endpoint with Basic Auth |
| IP2Proxy | `IP2PROXY_API_KEY`, `IP2PROXY_PACKAGE` | Web API key; default package `PX11` | Proxy/VPN/Tor/datacenter classification |
| Local datasets | `INTEL_CACHE_DIR`, `INTEL_REFRESH_ENABLED`, `INTEL_REFRESH_INTERVAL_SECONDS` | No key | Bundled Tor exit list and hosting/cloud ranges; can refresh from Tor/AWS/Google range files with last-known-good cache |
| Free geo lookup | `ENABLE_FREE_GEO_LOOKUP=false` | No key | `ip-api.com` over plain HTTP; coarse location/ASN context only, never clean proof, never mandatory rejection |

`INTEL_DISABLED_PROVIDERS` (comma-separated, for example `ipqs,ipinfo`) disables providers even when credentials are present.

## Response handling

- Every provider adapter returns a normalized `ProviderResult` with status, confidence, evidence and classification.
- Responses are validated strictly; malformed or missing responses are treated as provider errors, not clean results.
- Unsupported-plan responses are explicit (`STATUS_UNSUPPORTED`), increment `vouch_provider_unsupported_plan_total{provider}` and are never cached as clean.
- An unavailable provider is never treated as confirmed VPN usage and never silently treated as clean.
- Provider data is network evidence only. It cannot independently establish physical-device identity.

## Resilience

Settings:

| Variable | Default | Purpose |
|---|---|---|
| `INTEL_PROVIDER_TIMEOUT` | `4.0` | Per-attempt timeout (seconds) |
| `INTEL_PROVIDER_RETRIES` | `2` | Retry count with exponential backoff and jitter |
| `INTEL_PROVIDER_CACHE_TTL` | `300` | Valid-result cache TTL (seconds) |
| `INTEL_PROVIDER_CONCURRENCY` | `8` | Bounded concurrent provider calls |
| `INTEL_CIRCUIT_FAILURE_THRESHOLD` | `5` | Failures before circuit opens |
| `INTEL_CIRCUIT_RESET_SECONDS` | `60` | Circuit open duration |
| `INTEL_FAILURE_POLICY` | `retry` | `retry`, `review` or `block` when a configured provider is unavailable |
| `INTEL_CONFIRMED_MIN_CONFIDENCE` | `0.7` | Confidence for confirmed prohibited classification |
| `INTEL_PROBABLE_MIN_CONFIDENCE` | `0.45` | Confidence for probable/suspicious classification |
| `SUBNET_MATCH_RULES_JSON` | empty | Optional per-category subnet rules |

Behavior:

- Retries use exponential backoff with jitter.
- Circuit breakers open after repeated failures, reject calls while open and reset after the configured interval. Each closed-to-open transition increments `vouch_provider_circuit_openings_total{provider}` and sets `vouch_provider_circuit_state{provider}`.
- Cache entries expire by TTL. Failures, unsupported plans and malformed results are never cached. Cache hits/misses increment `vouch_provider_cache_total`.
- Requests use bounded concurrency and short-lived request deduplication.
- Provider request counts, outcomes (`success`, `failed`, `timeout`, `unsupported`, `disabled`, `invalid_input`) and latency are exported as Prometheus metrics.

## Safe fallback

- If no privacy-capable provider is configured, or only an unsupported plan such as IPinfo free is present, the check continues in local-only mode using bundled Tor/hosting ranges. It does not retry forever.
- If a configured privacy-capable provider fails transiently, the check follows `INTEL_FAILURE_POLICY`:
  - `retry` (default): status `retry`, retryable, no role granted.
  - `review`: held for moderator review.
  - `block`: denied until the check can complete.
- A confirmed prohibited classification (Tor/proxy/VPN with sufficient confidence) still follows the existing immediate-enforcement rules; uncertain or failed providers do not trigger that rule.
- Local intelligence (Tor list, hosting ranges, timezone map) is independent of external providers.

## Private and reserved addresses

Non-public, private, loopback, link-local, reserved, documentation and invalid addresses are rejected and never sent to external providers. This is enforced in `vouch/intel/iputil.py`, `vouch/intel/resilience.py` and `vouch/intel/service.py`.

## Provider health and monitoring

- `GET /health` reports provider status (`ok`, `degraded`, `unavailable`) based on circuit-breaker state. Provider outages are distinguishable from database failure.
- Alerts: `provider_outage` and `circuit_breaker` rules in `vouch/monitoring/alerts.py`. See [MONITORING.md](MONITORING.md).
- Dashboard monitoring page shows per-provider request and latency data from the metrics registry.

## SSRF and endpoint safety

Provider URLs are fixed constants inside each adapter. Users and guild settings cannot supply provider URLs. Redirects are disabled on outbound provider requests. No secrets are placed in URLs, logs or error responses.
