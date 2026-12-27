-- CTA Verification upgrade: logging, security settings, exemptions and enforcement metadata.

alter table guilds
    add column if not exists log_categories jsonb not null default '{"verification": true, "security": true, "admin": true}'::jsonb,
    add column if not exists log_retention_days integer not null default 30,
    add column if not exists min_account_age_days integer not null default 0,
    add column if not exists security_settings jsonb not null default '{}'::jsonb;

alter table guilds drop constraint if exists guilds_min_age_ok;
alter table guilds add constraint guilds_min_age_ok check (min_account_age_days >= 0 and min_account_age_days <= 3650);

alter table verifications
    add column if not exists rejection_code text not null default '',
    add column if not exists enforced boolean not null default false;

create index if not exists idx_verifications_guild_discord_created
    on verifications (guild_id, discord_id, created_at desc);

-- Members exempt from automatic verification checks (moderator managed).
create table if not exists verification_exemptions (
    guild_id      bigint not null references guilds(id) on delete cascade,
    discord_id    bigint not null,
    username      text not null default '',
    reason        text not null default '',
    created_by    bigint,
    created_at    timestamptz not null default now(),
    expires_at    timestamptz,
    primary key (guild_id, discord_id)
);
create index if not exists idx_exemptions_guild on verification_exemptions (guild_id, created_at desc);

-- Durable Discord delivery queue for structured log events.
create table if not exists log_events (
    id              bigserial primary key,
    guild_id        bigint not null references guilds(id) on delete cascade,
    category        text not null check (category in ('verification','security','admin')),
    event_type      text not null,
    dedupe_key      text,
    payload         jsonb not null default '{}'::jsonb,
    channel_id      bigint,
    attempts        integer not null default 0,
    max_attempts    integer not null default 5,
    next_attempt_at timestamptz not null default now(),
    delivered_at    timestamptz,
    last_error      text not null default '',
    created_at      timestamptz not null default now()
);
create unique index if not exists idx_log_events_dedupe
    on log_events (guild_id, dedupe_key) where dedupe_key is not null;
create index if not exists idx_log_events_pending
    on log_events (delivered_at, next_attempt_at);
create index if not exists idx_log_events_guild on log_events (guild_id, created_at desc);
