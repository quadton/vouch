# Privacy policy draft for server owners

Copy this text into your server's privacy channel, rules page or website. Replace the bracketed parts.

---

## Privacy notice for [Server name]

This server uses Vouch to check new members for alt accounts, VPNs, proxies and ban evasion. This notice explains what data Vouch handles and why.

### What Vouch collects when you verify

- Your Discord ID, username, display name and whether you have a custom avatar.
- Keyed HMAC hashes of your IP address, a subnet range (policy depends on network type; default /24 IPv4 or /64 IPv6), and your browser and device fingerprints. A hash cannot be turned back into your IP or fingerprint without the secret pepper key that stays on the server.
- Versioned anti-alt observations: keyed digests of separated browser, device, rendering, session and network signals (for example screen class, platform, browser family, hardware class, Canvas/WebGL presence/context and privacy/automation flags). Each observation has an algorithm version and an expiry. Raw user-agent strings, raw Canvas/WebGL output and raw screen/language/hardware values are not stored in these observations.
- Historical relationship records derived from those observations: related account IDs, relationship category, confidence, occurrence count, first/last seen and expiry, used to check repeated behavior and reassess old evidence. Old evidence decays and is ignored after expiry; an old algorithm version cannot by itself cause a strong alt decision.
- Connection classifications such as VPN, proxy, Tor, hosting, mobile carrier or residential ISP. The lookup provider also returns country, city and network name, but Vouch does not store them; the country is used in memory only for the timezone check.
- If a confirmed VPN, proxy or Tor connection ends verification, no IP, subnet or fingerprint hashes are saved for that attempt.
- Your Discord account age, the invite you used, and whether your browser timezone matches your IP country.

### What Vouch does not collect

Vouch never stores your raw IP address, your email address or your raw browser fingerprint. The raw IP exists in server memory for one check and is then discarded. Vouch uses no analytics or advertising tools. The verify page loads no third-party scripts.

### Why we collect it

To confirm you are a real member, to keep out ban evaders and alt accounts, and to let moderators review held accounts. Legal basis: [legitimate interest in protecting the server / your consent].

### How long we keep it

- Hashes of IP, subnet and device fingerprint, plus anti-alt observations and relationship history: [90] days after your last verification or after the observation expiry, then deleted.
- Review cards and connection classifications: [30] days, then deleted. Audit log card snapshots are removed after 90 days; audit decision rows stay.
- Banned hashes and associated anti-alt evidence: kept for the same retention period; structured verification evidence records (reasons and confidence, not raw signals) are deleted after 180 days. Unreviewed review cards expire automatically.
- Temporary retry states store no hashes; a later successful check can complete them.
- Expired OAuth state records are deleted.
- Audit log: moderator decisions are kept so actions can be checked.

### Who can see it

- Moderators of this server see profile cards (clean percentage, signals, connection classification). They never see your city, country, network name, raw IPs or raw fingerprints.
- Vouch sends your public IP to the network-intelligence providers configured by this server: [IPQualityScore, if enabled] (VPN/proxy/Tor detection), [IPinfo, if enabled, Plus/Max plan] (privacy fields), [MaxMind, if enabled] (anonymizer traits), [IP2Proxy, if enabled] (proxy type), and [ip-api.com, if enabled] for coarse location/network hints. Private, loopback, reserved and documentation addresses are never sent to external providers.
- Local Tor exit-list and hosting/cloud range datasets are bundled with the service and refreshed from the Tor Project, Amazon AWS and Google Cloud published range files.
- Data is stored in a PostgreSQL database hosted by [Supabase, region].

### Your rights

- You can appeal a block or a hold at [your Vouch URL]/appeal. A moderator decides.
- You can ask the moderators to delete your stored hashes early, or to see what is stored about you.
- You can ask questions or complain at [moderator contact / Discord server].

### Security

Only hashed values are stored. Secrets are kept in environment variables, not in the code. The server uses signed one-time links, OAuth sign-in and CSRF protection. For more detail, ask the moderators for the Vouch `SECURITY.md`.

---

Notes for the owner:

- Set the retention numbers to match your dashboard settings.
- Delete each provider mention that is not enabled on your deployment. If `ENABLE_FREE_GEO_LOOKUP=false`, delete the ip-api.com line. If `IPQS_API_KEY`, `IPINFO_TOKEN`, `MAXMIND_*` or `IP2PROXY_API_KEY` is not set, delete that provider line.
- Vouch can use a keyed hash with a previous pepper during a controlled pepper rotation; the old hash still matches until the retention window ends.
- Local data alone cannot confirm a clean connection; without a privacy-capable provider, members are held in a safe retry state, not approved.
- Vouch does not store emails, so this notice never promises email protection it does not need to.
