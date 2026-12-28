-- Remove stored location and network-name data from existing cards.
-- CTA Verification keeps only the connection category (VPN, proxy, Tor, hosting).
-- Moderators must not see country, city, network name or organization.

update verifications
set card = card - 'ip_country' - 'ip_city' - 'ip_asn' - 'ip_organization'
where jsonb_typeof(card) = 'object'
  and card ?| array['ip_country', 'ip_city', 'ip_asn', 'ip_organization'];

update audit_log
set details = jsonb_set(
        details,
        '{card}',
        (details -> 'card') - 'ip_country' - 'ip_city' - 'ip_asn' - 'ip_organization'
    )
where jsonb_typeof(details -> 'card') = 'object'
  and (details -> 'card') ?| array['ip_country', 'ip_city', 'ip_asn', 'ip_organization'];
