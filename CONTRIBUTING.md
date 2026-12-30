# Contributing to Vouch

## Development setup

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install ruff==0.8.6 bandit==1.8.2 pip-audit==2.10.1 mypy==1.11.2
cp .env.example .env
pytest -q
```

Never commit `.env`, credentials, tokens or real user data.

## Checks before a pull request

Run the same checks as CI:

```bash
ruff check vouch tests
ruff format --check vouch tests
mypy vouch/monitoring vouch/anti_alt/retrieval.py vouch/anti_alt/evaluation.py
bandit -q -ll -r vouch -x vouch/web/static
pip-audit -r requirements.txt --ignore-vuln GHSA-rr9w-vmjp-9cg9
python -m compileall -q vouch tests scripts
pytest -q
```

With a local PostgreSQL database, also run:

```bash
DATABASE_URL=postgresql://postgres:postgres@localhost:5432/vouch_test \
  python scripts/validate_migrations.py
```

## Guidelines

- Preserve existing verification, OAuth, moderation, appeal, dashboard and bot behavior.
- Migrations are forward-only and additive. Never drop or rewrite existing user data in a migration. Add a new `migrations/00N_*.sql` file instead of editing an applied migration.
- Never log or store raw IP addresses, raw fingerprints, OAuth tokens, cookies or secrets. Use the existing hashing helpers and scrubbing.
- Add tests for new behavior, especially failure paths (database unavailable, provider failure, monitoring unavailable).
- Keep Prometheus labels low-cardinality: no Discord IDs, IPs, usernames, URLs with IDs or fingerprints.
- Templates must not use inline `<script>` or `style=` attributes because the CSP is strict (`script-src 'self'; style-src 'self'`).
- Do not modify `vouch/card.py` or `vouch/logging_system.py` output formats unless the change is required and existing tests remain unchanged.
- Use conventional, focused commits and describe why the change is needed.
