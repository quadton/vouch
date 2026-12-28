-- Security hardening migration (additive only; no existing data is deleted).

-- Single-use OAuth state records (stored as keyed hashes, never raw values).
create table if not exists oauth_states (
    state_hash  text primary key,
    created_at  timestamptz not null default now(),
    expires_at  timestamptz not null,
    used_at     timestamptz
);
create index if not exists idx_oauth_states_expires on oauth_states (expires_at);
