-- Vouch initial schema (PostgreSQL 13+, Supabase compatible)
-- Raw IPs, emails and raw device fingerprints never appear in this schema.
-- Only HMAC-SHA256 hashes and coarse data (country, city, ASN, flags) are stored.

create table if not exists guilds (
    id                          bigint primary key,
    name                        text not null default '',
    verified_role_id            bigint,
    verification_channel_id     bigint,
    log_channel_id              bigint,
    review_threshold            integer not null default 25,
    block_threshold             integer not null default 55,
    weights                     jsonb   not null default '{}'::jsonb,
    hash_retention_days         integer not null default 90,
    review_retention_days       integer not null default 30,
    created_at                  timestamptz not null default now(),
    updated_at                  timestamptz not null default now(),
    constraint guilds_thresholds_ok check (review_threshold >= 0 and block_threshold > review_threshold)
);

-- One-time verification links issued by the bot on member join.
create table if not exists verification_tokens (
    token_hash      text primary key,
    guild_id        bigint not null references guilds(id) on delete cascade,
    discord_id      bigint not null,
    invite_code     text,
    join_method     text not null default 'unknown',
    created_at      timestamptz not null default now(),
    expires_at      timestamptz not null,
    used_at         timestamptz
);
create index if not exists idx_tokens_guild_invite
    on verification_tokens (guild_id, invite_code, created_at);
create index if not exists idx_tokens_expires on verification_tokens (expires_at);

-- One row per verification attempt chain (a member can retry within the same row).
create table if not exists verifications (
    id                  uuid primary key default gen_random_uuid(),
    guild_id            bigint not null references guilds(id) on delete cascade,
    discord_id          bigint not null,
    username            text not null default '',
    display_name        text not null default '',
    status              text not null default 'verifying'
                        check (status in ('pending','verifying','approved','review','blocked','retry','banned','expired')),
    verdict             text check (verdict in ('pass','review','block')),
    points              integer not null default 0,
    clean_pct           integer not null default 100,
    card                jsonb,
    invite_code         text,
    join_method         text not null default 'unknown',
    ip_hash             text,
    subnet_hash         text,
    fingerprint_hash    text,
    review_reason       text not null default '',
    attempts            integer not null default 0,
    token_hash          text,
    created_at          timestamptz not null default now(),
    updated_at          timestamptz not null default now(),
    decided_at          timestamptz,
    decided_by          bigint,
    decision_note       text not null default '',
    role_applied_at     timestamptz,
    ban_applied_at      timestamptz,
    log_posted_at       timestamptz,
    coarse_expires_at   timestamptz not null,
    expires_at          timestamptz not null
);
create index if not exists idx_verifications_guild_status on verifications (guild_id, status);
create index if not exists idx_verifications_guild_discord on verifications (guild_id, discord_id, created_at desc);
create index if not exists idx_verifications_expires on verifications (expires_at);
create index if not exists idx_verifications_coarse_expires on verifications (coarse_expires_at);

-- Salted hashes. status 'review' means "held for a moderator"; it becomes
-- 'verified' on approval or 'banned' when a mod confirms an alt.
create table if not exists identity_hashes (
    id                  bigserial primary key,
    guild_id            bigint not null references guilds(id) on delete cascade,
    discord_id          bigint not null,
    discord_name        text not null default '',
    kind                text not null check (kind in ('ip','subnet','fingerprint')),
    hash                text not null,
    status              text not null check (status in ('verified','review','banned')),
    verification_id     uuid references verifications(id) on delete set null,
    created_at          timestamptz not null default now(),
    expires_at          timestamptz not null,
    unique (guild_id, kind, hash, discord_id)
);
create index if not exists idx_hashes_lookup on identity_hashes (guild_id, kind, hash, status);
create index if not exists idx_hashes_discord on identity_hashes (guild_id, discord_id);
create index if not exists idx_hashes_expires on identity_hashes (expires_at);

-- Banned list (confirmed alts and manual additions). Names are kept for similarity checks.
create table if not exists banned_accounts (
    guild_id        bigint not null references guilds(id) on delete cascade,
    discord_id      bigint not null,
    username        text not null default '',
    display_name    text not null default '',
    reason          text not null default '',
    banned_by       bigint,
    banned_at       timestamptz not null default now(),
    primary key (guild_id, discord_id)
);

-- Linked accounts flagged after a mod confirms an alt.
create table if not exists account_flags (
    id                      bigserial primary key,
    guild_id                bigint not null references guilds(id) on delete cascade,
    discord_id              bigint not null,
    discord_name            text not null default '',
    reason                  text not null default '',
    source_discord_id       bigint,
    created_at              timestamptz not null default now(),
    role_removed_at         timestamptz,
    cleared_at              timestamptz,
    cleared_by              bigint
);
create unique index if not exists idx_account_flags_active
    on account_flags (guild_id, discord_id) where cleared_at is null;

create table if not exists appeals (
    id                  uuid primary key default gen_random_uuid(),
    guild_id            bigint not null references guilds(id) on delete cascade,
    discord_id          bigint not null,
    username            text not null default '',
    verification_id     uuid references verifications(id) on delete set null,
    message             text not null,
    status              text not null default 'open' check (status in ('open','approved','denied')),
    created_at          timestamptz not null default now(),
    resolved_at         timestamptz,
    resolved_by         bigint,
    resolution_note     text not null default ''
);
create unique index if not exists idx_appeals_one_open
    on appeals (guild_id, discord_id) where status = 'open';
create index if not exists idx_appeals_guild_status on appeals (guild_id, status, created_at desc);

create table if not exists audit_log (
    id              bigserial primary key,
    guild_id        bigint,
    actor_id        bigint,
    actor_name      text not null default '',
    action          text not null,
    target_type     text not null default '',
    target_id       text not null default '',
    details         jsonb not null default '{}'::jsonb,
    created_at      timestamptz not null default now()
);
create index if not exists idx_audit_guild on audit_log (guild_id, created_at desc);
create index if not exists idx_audit_created on audit_log (created_at);
