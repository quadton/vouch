# Anti-alt architecture

Vouch correlates accounts using browser signals, network history, relationships and account behavior. Correlation is probabilistic. Browser similarity is not physical-device identity and must never be presented as proof.

## Components

- `vouch/anti_alt/fingerprint.py`: signal taxonomy, validation, normalization and versioned HMAC digests. Current version is `3`; weighted versions are `2` and `3`. Legacy version `1` is isolated and capped.
- `vouch/anti_alt/similarity.py`: weighted similarity comparing independent signal categories, common-value discounts, privacy discounts, contradiction penalties and historical decay.
- `vouch/anti_alt/correlation.py`: correlation engine producing evidence and one of `LOW_RISK`, `SUSPICIOUS`, `HIGH_RISK`, `STRONG_ALT_EVIDENCE` or `MANUAL_REVIEW`.
- `vouch/anti_alt/retrieval.py`: typed retrieval outcomes and bounded query helper.
- `vouch/anti_alt/pipeline.py`: builds the current observation, evaluates candidates/history and applies degraded-assessment handling.
- `vouch/anti_alt/evaluation.py`: synthetic labeled-pair evaluation calculating confusion matrix, precision, recall, F1, FPR and FNR.
- `vouch/verify_service.py`: orchestrates retrieval, scoring, policy, persistence and metrics.

## Retrieval failure handling (no fail-open)

Every critical repository call goes through `retrieve()` and returns a `RetrievalOutcome`:

| Status | Meaning |
|---|---|
| `ok_matches` | Query succeeded and returned records |
| `ok_no_matches` | Query succeeded and returned no records |
| `partial_failure` | Some combined sub-queries failed; available evidence is kept |
| `complete_failure` | Query failed or timed out; evidence is missing |

The query helper applies `ANTI_ALT_QUERY_TIMEOUT_SECONDS` (default 5s), logs the failure with source and exception type (never data), and increments `vouch_anti_alt_retrieval_failures_total{source}`.

Sources covered:

- `hash_matches` (IP, subnet and fingerprint hash indexes)
- `banned_names`
- `recent_ip_accounts`
- `invite_activity`
- `banned_accounts`
- `account_history`
- `fingerprint_candidates`
- `network_history`
- `relationships`
- `account_statuses`

When any critical source is degraded:

1. `evaluate_anti_alt()` adds an `evidence_retrieval_failure` evidence record and keeps all retrieved evidence.
2. Unless the engine already reached `STRONG_ALT_EVIDENCE`, the decision floor becomes `MANUAL_REVIEW`. It never becomes `LOW_RISK`.
3. `perform_check()` follows `ANTI_ALT_RETRIEVAL_FAILURE_POLICY`:
   - `retry` (default): status `retry`, verdict `review`, reason `anti_alt_unavailable`, retryable, no role.
   - `review`: status `review`, verdict `review`, reason `anti_alt_unavailable`, moderator review.
4. Degraded checks never store hashes (`avoid_hashes` includes degraded), never grant roles and never auto-ban.
5. A degraded result does not bypass exemptions; the degraded branch runs before exemption handling.
6. Existing independent strong evidence (for example network history plus device correlation) still blocks.
7. Metrics record `vouch_anti_alt_degraded_assessments_total{source}` and `vouch_anti_alt_retrieval_failures_total{source}`.

## Decision authority and flow

The engine is the single authority for account-correlation classification.

1. Gather evidence from hash matches, network history, fingerprint observations, relationships, banned accounts, account statuses and name similarity.
2. Run `evaluate_anti_alt()` with the current parsed fingerprint and all retrieved evidence. It produces the correlation decision, confidence, evidence list and degraded flag.
3. Legacy `assess_alt()` still extracts legacy hash/flag signals for scoring and card display. It can only downgrade an unsafe block to review (`downgrade_block_to_review`); it cannot produce `STRONG_ALT_EVIDENCE` or override the engine's correlation evidence.
4. Apply the override order in `perform_check()`:
   - Invalid input -> retry/review.
   - Provider pending failure policy -> `retry`/`review`/`block`.
   - Engine strong evidence -> `blocked` (even when providers fail, and not bypassable by exemption).
   - Anti-alt degraded -> `retry` or `review` by policy.
   - Exemption -> approved.
   - Minimum account age -> blocked.
   - Otherwise apply server `alt_policy`:
     - Engine `MANUAL_REVIEW` holds for review.
     - `high_risk_review` / `strict`: `HIGH_RISK` holds for review.
     - `strict`: `SUSPICIOUS` holds for review.
     - `standard` (default): `SUSPICIOUS`/`HIGH_RISK` remain advisory and a clean score can be approved.
   - Suspicious provider evidence -> review.
5. Ordinary account-risk scoring (`vouch/scoring.py`) stays separate from correlation confidence. The engine decision and confidence are stored separately (`alt_decision`, `alt_confidence`, `alt_risk`, `alt_evidence`).

## Decision policy safeguards

- Weak shared-network or subnet evidence cannot establish device identity.
- Common browser values are discounted by `ANTI_ALT_SIMILARITY_COMMON_FACTOR`.
- Rendering signals are low reliability and further reduced for privacy-protected browsers.
- `STRONG_ALT_EVIDENCE` requires independent meaningful categories including device evidence, no contradictions and no manipulation uncertainty.
- Contradictory stable signals reduce confidence; mutable signals (browser/OS version, viewport, orientation) do not contradict on change.
- Manipulation indicators cap confidence and are never proof of malice.
- Historical evidence decays exponentially (`ANTI_ALT_HISTORY_HALF_LIFE_DAYS=45`) and expires at `ANTI_ALT_HISTORY_MAX_AGE_DAYS=90`.
- Older algorithm versions are never compared to current observations.
- Missing signals contribute nothing; missing evidence is never treated as clean evidence.
- Shared households, schools, libraries and CGNAT only add weak network context, not strong device evidence.

## Candidate retrieval and scaling

- Fingerprint candidates use the indexed `fingerprint_signal_index` and are bounded by `ANTI_ALT_MAX_CANDIDATES` (default 250).
- Queries filter by expiry and retention windows (`ANTI_ALT_FINGERPRINT_HISTORY_DAYS`, `ANTI_ALT_NETWORK_HISTORY_DAYS`, `ANTI_ALT_RELATIONSHIP_DAYS`).
- Every critical query is bounded by a timeout.
- Anti-alt observation, network and relationship writes for one check are one transaction (`Repository.record_anti_alt_result`); partial writes roll back.
- Verification attempts use optimistic concurrency (`claim_verification_attempt`) and one-time token consumption; concurrent checks return the same decided row or a `409` in-progress response, never two decisions or two role grants. Tests cover token consumption, attempt claims and concurrent HTTP checks.
- Non-public, private, loopback, reserved and documentation IPs are rejected before provider calls.
- Database indexes from migrations 001-004 cover hash lookups, verification history, observations, signal index, network history, relationships and evidence.

## Fingerprint accuracy evaluation

`vouch/anti_alt/evaluation.py` scores labeled pairs and reports:

- Confusion matrix: true/false positives and true/false negatives.
- Precision, recall, F1, false-positive rate, false-negative rate and accuracy.
- Per-case confidence, conflict and privacy flags.

Run the synthetic fixture tests:

```bash
pytest -q tests/test_fingerprint_evaluation.py
```

The fixtures cover:

- Unrelated iPhones with common Safari values.
- Different Android devices.
- Different desktop browsers.
- Privacy-protected browsers with missing Canvas/WebGL.
- Spoofed inconsistent payloads.
- Same Android device after a browser upgrade.
- Same desktop after an OS upgrade.
- Same device with Canvas rotation.
- Same device from a different network.
- Different devices sharing the same network.
- Missing Canvas/WebGL on unrelated devices.

These fixtures are **synthetic**. They test expected calibration behavior and metric calculation. They are not real-world accuracy benchmarks and must not be quoted as such. At the weak candidate threshold (0.25), the current fixtures produce 4 true positives, 7 true negatives, 0 false positives, 0 false negatives in the unit test; this only confirms those constructed cases behave as designed.

## Configuration

All values are optional overrides; defaults are calibrated in `vouch/anti_alt/config.py` and exposed in `.env.example`.

| Variable | Default | Purpose |
|---|---|---|
| `ANTI_ALT_RETRIEVAL_FAILURE_POLICY` | `retry` | `retry` or `review` for degraded assessments |
| `ANTI_ALT_QUERY_TIMEOUT_SECONDS` | `5.0` | Per-query timeout |
| `ANTI_ALT_SIMILARITY_TARGET_POINTS` | `60` | Confidence normalization |
| `ANTI_ALT_SIMILARITY_COMMON_FACTOR` | `0.15` | Common-value discount |
| `ANTI_ALT_SIMILARITY_PRIVACY_FACTOR` | `0.25` | Privacy rendering discount |
| `ANTI_ALT_SIMILARITY_STRONG/MODERATE/WEAK_THRESHOLD` | `0.70/0.45/0.25` | Similarity bands |
| `ANTI_ALT_SUSPICIOUS/HIGH_RISK/STRONG_THRESHOLD` | `0.22/0.45/0.68` | Decision thresholds |
| `ANTI_ALT_MEANINGFUL_CATEGORY` | `0.25` | Minimum meaningful category score |
| `ANTI_ALT_STRONG_DEVICE_MIN` | `0.45` | Minimum device score for strong decisions |
| `ANTI_ALT_ACCOUNT_SUPPORT_MIN` | `0.25` | Minimum supporting account evidence |
| `ANTI_ALT_HISTORY_HALF_LIFE_DAYS` / `MAX_AGE_DAYS` | `45` / `90` | Historical decay |
| `ANTI_ALT_LEGACY_DEVICE_CAP` | `0.40` | Cap for legacy exact device hashes |
| `ANTI_ALT_CONFLICT_DEVICE_MULTIPLIER` | `0.70` | Contradiction multiplier |
| `ANTI_ALT_MANIPULATION_CAP` | `0.50` | Manipulation confidence cap |
| `ANTI_ALT_FINGERPRINT/NETWORK/RELATIONSHIP_DAYS` | `90` | History windows |
| `ANTI_ALT_MAX_CANDIDATES` | `250` | Candidate bound |

Server policy is stored in `guilds.alt_policy` and edited in Dashboard -> Settings -> Anti-alt policy. Invalid values are rejected by the settings validator and by a database check constraint.
