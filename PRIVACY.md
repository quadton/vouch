# Privacy policy draft for server owners

Copy this text into your server's privacy channel, rules page or website. Replace the bracketed parts.

---

## Privacy notice for [Server name]

This server uses Vouch to check new members for alt accounts, VPNs, proxies and ban evasion. This notice explains what data Vouch handles and why.

### What Vouch collects when you verify

- Your Discord ID, username, display name and whether you have a custom avatar.
- Salted hashes of your IP address, your /24 (IPv4) or /64 (IPv6) subnet and your browser and device fingerprints. A hash cannot be turned back into your IP or fingerprint without a secret key that stays on the server.
- Coarse network data: country, city, network name (ASN) and flags such as VPN, proxy, Tor or datacenter/hosting.
- Your Discord account age, the invite you used, and whether your browser timezone matches your IP country.

### What Vouch does not collect

Vouch never stores your raw IP address, your email address or your raw browser fingerprint. The raw IP exists in server memory for one check and is then discarded. Vouch uses no analytics or advertising tools. The verify page loads no third-party scripts.

### Why we collect it

To confirm you are a real member, to keep out ban evaders and alt accounts, and to let moderators review held accounts. Legal basis: [legitimate interest in protecting the server / your consent].

### How long we keep it

- Hashes of IP, subnet and device fingerprint: [90] days after your last verification, then deleted.
- Review cards and coarse network data: [30] days, then deleted.
- Banned hashes: kept for the same hash retention period. Unreviewed review cards expire automatically.
- Audit log: moderator decisions are kept so actions can be checked.

### Who can see it

- Moderators of this server see profile cards (clean percentage, signals, coarse location). They never see raw IPs or raw fingerprints.
- Vouch sends your IP to [ip-api.com] for coarse location and network flags, and to [IPQualityScore, if enabled] for VPN and proxy flags.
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
- If `ENABLE_FREE_GEO_LOOKUP=false`, delete the ip-api.com line. If `IPQS_API_KEY` is not set, delete the IPQualityScore mention.
- Vouch does not store emails, so this notice never promises email protection it does not need to.
