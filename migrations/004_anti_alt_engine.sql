-- Provider-independent anti-alt engine schema (additive only).
-- Raw fingerprint inputs and raw network addresses are never stored here.
-- Only purpose-separated HMAC-SHA256 digests and coarse metadata are kept.

-- Track fingerprint algorithm versions so old and new observations are never
-- silently mixed. Existing hashes default to the legacy version.
create table if not exists fingerprint_versions (
    version      text primary key,
    status       text not null default 'active',
    description  text not null default '',
    created_at   timestamptz not null default now()
);
insert into fingerprint_versions (version, status, description) values
    ('1', 'deprecated', 'legacy full-vector fingerprint hash'),
    ('2', 'supported', 'versioned client fingerprint hash'),
    ('3', 'active', 'categorized structured device-signal fingerprint')
on conflict (version) do nothing;

alter table identity_hashes
    add column if not exists fingerprint_version text not null default '';
create index if not exists idx_hashes_version
    on identity_hashes (guild_id, kind, fingerprint_version);

-- Explainable anti-alt decision stored beside the existing verification row.
alter table verifications
    add column if not exists alt_decision text not null default '',
    add column if not exists alt_confidence double precision not null default 0,
    add column if not exists alt_risk integer not null default 0,
    add column if not exists alt_evidence jsonb not null default '[]'::jsonb;
create index if not exists idx_verifications_alt_decision
    on verifications (guild_id, alt_decision);

-- Historical fingerprint observations: one row per check/session.
create table if not exists fingerprint_observations (
    id                 bigserial primary key,
    guild_id           bigint not null references guilds(id) on delete cascade,
    discord_id         bigint not null,
    verification_id    uuid references verifications(id) on delete set null,
    algorithm_version  text not null,
    browser_hash       text not null default '',
    device_hash        text not null default '',
    session_hash       text not null default '',
    signals            jsonb not null default '{}'::jsonb,
    privacy_flags      jsonb not null default '[]'::jsonb,
    automation_flags   jsonb not null default '[]'::jsonb,
    observed_at        timestamptz not null default now(),
    expires_at         timestamptz not null
);
create index if not exists idx_fp_obs_guild_discord
    on fingerprint_observations (guild_id, discord_id, observed_at desc);
create index if not exists idx_fp_obs_device
    on fingerprint_observations (guild_id, device_hash, expires_at);
create index if not exists idx_fp_obs_browser
    on fingerprint_observations (guild_id, browser_hash, expires_at);
create index if not exists idx_fp_obs_version
    on fingerprint_observations (guild_id, algorithm_version, observed_at desc);
create index if not exists idx_fp_obs_expires
    on fingerprint_observations (expires_at);
create unique index if not exists idx_fp_obs_unique_verification
    on fingerprint_observations (guild_id, discord_id, verification_id, algorithm_version, device_hash)
    where verification_id is not null;

-- Lookup index for weighted comparison candidates; avoids full table scans.
create table if not exists fingerprint_signal_index (
    id              bigserial primary key,
    observation_id  bigint not null references fingerprint_observations(id) on delete cascade,
    guild_id        bigint not null references guilds(id) on delete cascade,
    signal_key      text not null,
    digest          text not null,
    unique (observation_id, signal_key)
);
create index if not exists idx_fp_signal_lookup
    on fingerprint_signal_index (guild_id, signal_key, digest, observation_id);
create index if not exists idx_fp_signal_observation
    on fingerprint_signal_index (observation_id);

-- Historical internal network observations (hashes only).
create table if not exists network_observations (
    id              bigserial primary key,
    guild_id        bigint not null references guilds(id) on delete cascade,
    discord_id      bigint not null,
    verification_id uuid references verifications(id) on delete set null,
    ip_hash         text not null default '',
    subnet_hash     text not null default '',
    network_type    text not null default '',
    observed_at     timestamptz not null default now(),
    expires_at      timestamptz not null
);
create index if not exists idx_net_obs_ip
    on network_observations (guild_id, ip_hash, observed_at desc);
create index if not exists idx_net_obs_subnet
    on network_observations (guild_id, subnet_hash, observed_at desc);
create index if not exists idx_net_obs_discord
    on network_observations (guild_id, discord_id, observed_at desc);
create index if not exists idx_net_obs_expires
    on network_observations (expires_at);
create unique index if not exists idx_net_obs_unique_verification
    on network_observations (guild_id, discord_id, verification_id, ip_hash)
    where verification_id is not null;

-- Historical account relationships with confidence, version and repeat counts.
create table if not exists account_relationships (
    id                   bigserial primary key,
    guild_id             bigint not null references guilds(id) on delete cascade,
    discord_id           bigint not null,
    related_discord_id   bigint not null,
    relationship_type    text not null,
    category             text not null default '',
    strength             text not null default 'weak',
    confidence           double precision not null default 0,
    reliability          double precision not null default 0,
    occurrences          integer not null default 1,
    reason               text not null default '',
    fingerprint_version  text not null default '',
    evidence             jsonb not null default '{}'::jsonb,
    verification_id      uuid references verifications(id) on delete set null,
    last_verification_id text not null default '',
    first_seen_at        timestamptz not null default now(),
    last_seen_at         timestamptz not null default now(),
    expires_at           timestamptz not null,
    is_current           boolean not null default true,
    unique (guild_id, discord_id, related_discord_id, relationship_type)
);
create index if not exists idx_rel_related
    on account_relationships (guild_id, related_discord_id, last_seen_at desc);
create index if not exists idx_rel_account
    on account_relationships (guild_id, discord_id, last_seen_at desc);
create index if not exists idx_rel_category
    on account_relationships (guild_id, category, last_seen_at desc);
create index if not exists idx_rel_expires
    on account_relationships (expires_at);

-- Structured detection evidence per verification (internal explainability).
create table if not exists verification_evidence (
    id                     bigserial primary key,
    guild_id               bigint not null references guilds(id) on delete cascade,
    verification_id        uuid references verifications(id) on delete cascade,
    discord_id             bigint not null,
    decision               text not null default 'LOW_RISK',
    primary_category       text not null default '',
    correlation_confidence double precision not null default 0,
    account_risk           integer not null default 0,
    evidence               jsonb not null default '[]'::jsonb,
    created_at             timestamptz not null default now()
);
create index if not exists idx_evidence_verification
    on verification_evidence (verification_id);
create index if not exists idx_evidence_guild_discord
    on verification_evidence (guild_id, discord_id, created_at desc);
create index if not exists idx_evidence_decision
    on verification_evidence (guild_id, decision, created_at desc);
create index if not exists idx_evidence_category
    on verification_evidence (guild_id, primary_category, created_at desc);
create index if not exists idx_evidence_created
    on verification_evidence (guild_id, created_at desc);
