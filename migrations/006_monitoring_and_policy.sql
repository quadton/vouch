-- Operational monitoring storage and server-level anti-alt policy (additive only).
-- No existing rows are removed or rewritten.

-- Configurable server policy for anti-alt correlation decisions.
--   standard          : STRONG blocks, MANUAL_REVIEW holds, SUSPICIOUS/HIGH_RISK advisory
--   high_risk_review  : STRONG blocks, HIGH_RISK and MANUAL_REVIEW hold
--   strict            : STRONG blocks, SUSPICIOUS, HIGH_RISK and MANUAL_REVIEW hold
alter table guilds
    add column if not exists alt_policy text not null default 'standard';
alter table guilds drop constraint if exists guilds_alt_policy_ok;
alter table guilds add constraint guilds_alt_policy_ok
    check (alt_policy in ('standard', 'high_risk_review', 'strict'));

-- Recent operational incidents for the monitoring dashboard history.
create table if not exists operational_incidents (
    id          bigserial primary key,
    kind        text not null,
    severity    text not null default 'warning',
    summary     text not null default '',
    value       double precision not null default 0,
    created_at  timestamptz not null default now()
);
create index if not exists idx_operational_incidents_created
    on operational_incidents (created_at desc);

-- Discord bot heartbeat. Lets the web app report real bot status without
-- guessing. Contains no user data and no secrets.
create table if not exists bot_heartbeats (
    instance_id   text primary key,
    guild_count   integer not null default 0,
    latency_ms    double precision,
    started_at    timestamptz not null default now(),
    last_seen_at  timestamptz not null default now()
);
create index if not exists idx_bot_heartbeats_seen
    on bot_heartbeats (last_seen_at desc);
