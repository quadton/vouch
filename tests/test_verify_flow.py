from __future__ import annotations

import datetime as dt
import json
import re
from urllib.parse import parse_qs, urlparse

from fastapi.testclient import TestClient

from tests.fakes import FakeIntel, FakeOAuth, FakeRepo
from vouch.crypto import fingerprint_hash, ip_hashes, token_hash
from vouch.verify_service import DISCORD_EPOCH_MS
from vouch.web.oauth import DiscordUser

UTC = dt.timezone.utc
GUILD_ID = 1001
CLEAN_IP = "203.0.113.9"
OLD_ID = ((int((dt.datetime.now(UTC) - dt.timedelta(days=400)).timestamp() * 1000) - DISCORD_EPOCH_MS) << 22) | 1
FRESH_ID = ((int((dt.datetime.now(UTC) - dt.timedelta(days=2)).timestamp() * 1000) - DISCORD_EPOCH_MS) << 22) | 1

CSRF_RE = re.compile(r'data-csrf="([^"]+)"')
FORM_CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


def user(uid: int = OLD_ID, username: str = "newmember", avatar: str | None = "abc123") -> DiscordUser:
    return DiscordUser(id=uid, username=username, global_name="New Member", avatar=avatar)


async def issue_token(repo: FakeRepo, settings, raw: str, discord_id: int, invite: str | None = "inv1") -> None:
    await repo.ensure_guild(GUILD_ID, "Test Server")
    guild = await repo.get_guild(GUILD_ID)
    if not guild.get("verified_role_id"):
        await repo.update_guild(GUILD_ID, {"verified_role_id": 4242})
    await repo.create_token(
        token_hash=token_hash(settings.session_secret, raw),
        guild_id=GUILD_ID,
        discord_id=discord_id,
        invite_code=invite,
        join_method="invite" if invite else "unknown",
        expires_at=dt.datetime.now(UTC) + dt.timedelta(hours=24),
    )


def oauth_login(
    client: TestClient, oauth: FakeOAuth, code: str, next_url: str, flow: str = "verify", follow: bool = False
):
    resp = client.get(f"/auth/login?flow={flow}&next={next_url}", follow_redirects=False)
    assert resp.status_code == 302, resp.text
    location = resp.headers["location"]
    assert location.startswith("https://discord.com/oauth2/authorize")
    state = parse_qs(urlparse(location).query)["state"][0]
    return client.get(f"/auth/callback?code={code}&state={state}", follow_redirects=follow)


def start_verification(
    client: TestClient,
    oauth: FakeOAuth,
    repo: FakeRepo,
    settings,
    raw: str,
    discord_id: int,
    oauth_user: DiscordUser | None = None,
) -> str:
    oauth.users["code1"] = oauth_user or user(discord_id)
    landing = client.get(f"/verify/{GUILD_ID}/{raw}")
    assert landing.status_code == 200
    assert "Sign in with Discord" in landing.text
    resp = oauth_login(client, oauth, "code1", f"/verify/{GUILD_ID}/{raw}")
    assert resp.status_code == 303, resp.text
    assert resp.headers["location"] == "/verify/check"
    page = client.get("/verify/check")
    assert page.status_code == 200, page.text
    match = CSRF_RE.search(page.text)
    assert match, page.text
    return match.group(1)


def run_check(
    client: TestClient,
    csrf: str,
    ip: str,
    fp: str = "browser-fp-1",
    tz: str = "America/New_York",
    device_fingerprint: str = "",
):
    return client.post(
        "/api/verify/check",
        json={"fingerprint": fp, "device_fingerprint": device_fingerprint, "timezone": tz},
        headers={"X-CSRF-Token": csrf, "X-Forwarded-For": ip},
    )


def mod_login(
    client: TestClient, oauth: FakeOAuth, repo: FakeRepo, discord_id: int = 555, next_url: str | None = None
) -> str:
    oauth.users["modcode"] = DiscordUser(id=discord_id, username="moduser", global_name="Mod", avatar="modavatar")
    oauth.guilds["modcode"] = [{"id": str(GUILD_ID), "permissions": "32", "owner": False}]
    target = next_url or f"/dashboard/guild/{GUILD_ID}/queue"
    resp = oauth_login(client, oauth, "modcode", target, flow="dashboard", follow=True)
    assert resp.status_code == 200, resp.text
    match = FORM_CSRF_RE.search(resp.text)
    assert match, resp.text
    return match.group(1)


# ---------------------------------------------------------------------------


async def test_pass_flow_stores_only_hashes(client, settings, repo: FakeRepo, intel: FakeIntel, oauth: FakeOAuth):
    raw_token = "one-time-pass-token"
    await issue_token(repo, settings, raw_token, OLD_ID)
    csrf = start_verification(client, oauth, repo, settings, raw_token, OLD_ID)

    resp = run_check(client, csrf, CLEAN_IP, fp="raw-browser-fingerprint-xyz")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["status"] == "approved"
    assert data["verdict"] == "pass"
    assert data["points"] == 0
    assert data["clean_pct"] == 100
    assert data["retryable"] is False
    assert data["checks"] == []

    row = await repo.get_verification(data["verification_id"])
    assert row["status"] == "approved"
    assert row["decided_at"] is not None
    assert row["card"]["verdict"] == "pass"
    for field in ("ip_country", "ip_city", "ip_asn", "ip_organization"):
        assert field not in row["card"]

    # Three hashes stored as verified
    stored = [h for h in repo.hashes if h["discord_id"] == OLD_ID]
    assert {h["kind"] for h in stored} == {"ip", "subnet", "fingerprint"}
    assert all(h["status"] == "verified" for h in stored)

    # Raw IP and raw fingerprint must not appear anywhere in stored data
    blob = json.dumps(
        {
            "hashes": repo.hashes,
            "verifications": repo.verifications,
            "audit": repo.audit,
            "tokens": repo.tokens,
        },
        default=str,
    )
    assert CLEAN_IP not in blob
    assert "203.0.113.0" not in blob
    assert "raw-browser-fingerprint-xyz" not in blob
    # The intel provider did see the raw IP (in memory only)
    assert CLEAN_IP in intel.seen_ips

    # Audit log has the decision and the card
    actions = [a["action"] for a in repo.audit]
    assert "verification.passed" in actions
    passed = next(a for a in repo.audit if a["action"] == "verification.passed")
    assert passed["details"]["card"]["clean_pct"] == 100
    for field in ("ip_country", "ip_city", "ip_asn", "ip_organization"):
        assert field not in passed["details"]["card"]

    # Bot queue now contains the role grant for this approval
    grants = await repo.pending_role_grants()
    assert [g["discord_id"] for g in grants] == [OLD_ID]


async def test_vpn_connection_is_rejected_immediately(
    client, settings, repo: FakeRepo, intel: FakeIntel, oauth: FakeOAuth
):
    raw_token = "vpn-token"
    await issue_token(repo, settings, raw_token, OLD_ID)
    csrf = start_verification(client, oauth, repo, settings, raw_token, OLD_ID)

    vpn_ip = "198.51.100.7"
    intel.flags_by_ip[vpn_ip] = {"vpn", "proxy"}

    resp = run_check(client, csrf, vpn_ip, fp="fp-vpn")
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] == "block"
    assert data["status"] == "blocked"
    assert data["retryable"] is False
    assert data["reason_code"] == "prohibited_connection"
    assert data["enforced"] is True
    assert data["points"] == 55
    assert {c["key"] for c in data["checks"]} == {"ip_vpn", "ip_proxy"}
    assert "VPN" in data["message"]
    # No hashes stored and no trusted-member fingerprint registration
    assert [h for h in repo.hashes if h["discord_id"] == OLD_ID] == []
    row = await repo.get_verification(data["verification_id"])
    assert row["status"] == "blocked"
    assert row["attempts"] == 1
    assert row["rejection_code"] == "prohibited_connection"
    assert row["enforced"] is True
    # All links for this member are invalidated, so refreshing or reopening fails
    token_row = await repo.get_token(token_hash(settings.session_secret, raw_token))
    assert token_row["used_at"] is not None
    # Repeated requests return the same blocked result and cannot pass
    intel.flags_by_ip[vpn_ip] = set()
    resp2 = run_check(client, csrf, vpn_ip, fp="fp-vpn")
    assert resp2.status_code == 200
    data2 = resp2.json()
    assert data2["status"] == "blocked"
    assert data2["reason_code"] == "prohibited_connection"
    assert [h for h in repo.hashes if h["discord_id"] == OLD_ID] == []
    assert not await repo.pending_role_grants()
    # Security events were queued for the detection and rejection
    event_types = {e["event_type"] for e in repo.log_events}
    assert {"security.vpn_detected", "security.proxy_detected", "verification.rejected"} <= event_types
    # No raw network value is stored in log payloads
    assert vpn_ip not in json.dumps(repo.log_events, default=str)
    # A prohibited rejection cannot be appealed
    appeal = client.post(
        "/appeal",
        data={"csrf_token": csrf, "guild_id": str(GUILD_ID), "message": "Please let me in despite the network block."},
        follow_redirects=False,
    )
    assert appeal.status_code == 403


async def test_review_band_linked_account_confirm_alt_and_inheritance(
    client, settings, repo: FakeRepo, intel: FakeIntel, oauth: FakeOAuth
):
    shared_ip = "203.0.113.50"
    # Existing verified member "alice" on the shared IP
    alice_ip, alice_subnet = ip_hashes(settings.hash_pepper, shared_ip)
    alice_fp = fingerprint_hash(settings.hash_pepper, "alice-device")
    await repo.ensure_guild(GUILD_ID, "Test Server")
    await repo.upsert_hashes(
        GUILD_ID,
        900,
        "alice",
        "00000000-0000-0000-0000-000000000900",
        {"ip": alice_ip, "subnet": alice_subnet, "fingerprint": alice_fp},
        "verified",
        dt.datetime.now(UTC) + dt.timedelta(days=90),
    )

    bob_id = OLD_ID + 3
    raw_token = "bob-token"
    await issue_token(repo, settings, raw_token, bob_id)
    csrf = start_verification(client, oauth, repo, settings, raw_token, bob_id, user(bob_id, "bob"))
    resp = run_check(client, csrf, shared_ip, fp="bob-device")
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] == "review"
    assert data["status"] == "review"
    assert data["points"] == 25 + 10
    assert data["clean_pct"] == 65
    assert [c["key"] for c in data["checks"]] == ["ip_match_verified", "subnet_match_verified"]
    assert data["retryable"] is False

    verification = await repo.get_verification(data["verification_id"])
    linked = verification["card"]["linked_accounts"]
    assert any(
        link["discord_id"] == 900
        and link["relation"] == "shares network with a verified member"
        and link["status"] == "verified"
        for link in linked
    )
    stored = [h for h in repo.hashes if h["discord_id"] == bob_id]
    assert stored and all(h["status"] == "review" for h in stored)

    # Moderator signs in and confirms the alt
    mod_client = TestClient(client.app)
    mod_csrf = mod_login(mod_client, oauth, repo)
    queue_page = mod_client.get(f"/dashboard/guild/{GUILD_ID}/queue")
    assert queue_page.status_code == 200
    assert "bob" in queue_page.text

    confirm = mod_client.post(
        f"/dashboard/guild/{GUILD_ID}/queue/{data['verification_id']}/confirm-alt",
        data={"csrf_token": mod_csrf, "note": "same ip as alice"},
        follow_redirects=False,
    )
    assert confirm.status_code == 303
    assert confirm.headers["location"].endswith("/queue?saved=alt")

    bob_after = await repo.get_verification(data["verification_id"])
    assert bob_after["status"] == "banned"
    assert bob_after["clean_pct"] == 0
    assert bob_after["card"]["clean_pct"] == 0
    assert bob_after["card"]["verdict"] == "block"
    assert any(b["discord_id"] == bob_id and b["username"] == "bob" for b in repo.banned)
    bob_hashes = [h for h in repo.hashes if h["discord_id"] == bob_id]
    assert bob_hashes and all(h["status"] == "banned" for h in bob_hashes)
    # Alice is flagged because she shares the IP with a confirmed alt
    assert any(f["discord_id"] == 900 for f in repo.flags)
    assert any(a["action"] == "verification.alt_confirmed" for a in repo.audit)

    # Inheritance: a new account on the same IP and device is blocked
    carol_id = OLD_ID + 7
    raw_token2 = "carol-token"
    await issue_token(repo, settings, raw_token2, carol_id)
    client2 = TestClient(client.app)
    csrf2 = start_verification(client2, oauth, repo, settings, raw_token2, carol_id, user(carol_id, "carol"))
    resp2 = run_check(client2, csrf2, shared_ip, fp="bob-device")
    assert resp2.status_code == 200
    data2 = resp2.json()
    assert data2["status"] == "blocked"
    assert data2["verdict"] == "block"
    assert data2["clean_pct"] == 0
    assert data2["retryable"] is False
    fired = {c["key"] for c in data2["checks"]}
    assert {"ip_match_banned", "fingerprint_match_banned", "subnet_match_banned"} <= fired
    refreshed = run_check(client2, csrf2, shared_ip, fp="bob-device").json()
    assert refreshed["status"] == "blocked"
    assert refreshed["clean_pct"] == 0
    # Raw values still absent from stored data
    blob = json.dumps({"h": repo.hashes, "v": repo.verifications}, default=str)
    assert shared_ip not in blob and "bob-device" not in blob


async def test_hard_block_and_appeal_flow(client, settings, repo: FakeRepo, intel: FakeIntel, oauth: FakeOAuth):
    await repo.ensure_guild(GUILD_ID, "Test Server")
    # Banned alt with a known device fingerprint and a similar name
    banned_fp = fingerprint_hash(settings.hash_pepper, "bad-device")
    await repo.upsert_hashes(
        GUILD_ID,
        901,
        "CoolName",
        "00000000-0000-0000-0000-000000000901",
        {"fingerprint": banned_fp},
        "banned",
        dt.datetime.now(UTC) + dt.timedelta(days=90),
    )
    await repo.add_banned_account(GUILD_ID, 901, "CoolName", "", "alt", 555)

    raw_token = "blocked-token"
    await issue_token(repo, settings, raw_token, FRESH_ID)
    csrf = start_verification(
        client, oauth, repo, settings, raw_token, FRESH_ID, user(FRESH_ID, "c00lname", avatar=None)
    )
    resp = run_check(client, csrf, "192.0.2.44", fp="bad-device")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "blocked"
    assert data["verdict"] == "block"
    assert data["retryable"] is False
    fired = {c["key"] for c in data["checks"]}
    assert {"fingerprint_match_banned", "name_similarity_banned", "account_age_lt_7d", "default_avatar"} <= fired
    assert data["points"] >= 55

    # Member submits an appeal from their session
    appeal_page = client.get(f"/appeal?guild_id={GUILD_ID}")
    assert appeal_page.status_code == 200
    assert "Why should a moderator approve you?" in appeal_page.text
    submit = client.post(
        "/appeal",
        data={"csrf_token": csrf, "guild_id": str(GUILD_ID), "message": "I am a real person, please check my account."},
        follow_redirects=False,
    )
    assert submit.status_code == 303, submit.text
    assert any(a["status"] == "open" for a in repo.appeals.values())
    appeal = next(iter(repo.appeals.values()))
    assert appeal["discord_id"] == FRESH_ID

    # Second appeal while one is open is refused politely
    again = client.post(
        "/appeal",
        data={"csrf_token": csrf, "guild_id": str(GUILD_ID), "message": "Another appeal message that is long enough."},
        follow_redirects=False,
    )
    assert again.status_code == 200
    assert "already have an open appeal" in again.text.lower()

    # Moderator approves the appeal: hashes whitelisted, account approved, audit written
    mod_client = TestClient(client.app)
    mod_csrf = mod_login(mod_client, oauth, repo, next_url=f"/dashboard/guild/{GUILD_ID}/appeals")
    decide = mod_client.post(
        f"/dashboard/guild/{GUILD_ID}/appeals/{appeal['id']}/approve",
        data={"csrf_token": mod_csrf, "note": "Verified by video call"},
        follow_redirects=False,
    )
    assert decide.status_code == 303
    assert (await repo.get_appeal(appeal["id"]))["status"] == "approved"
    assert (await repo.get_verification(data["verification_id"]))["status"] == "approved"
    grants = await repo.pending_role_grants()
    assert [g["discord_id"] for g in grants] == [FRESH_ID]
    assert any(a["action"] == "appeal.approved" for a in repo.audit)


async def test_link_is_one_time_and_tied_to_account(
    client, settings, repo: FakeRepo, intel: FakeIntel, oauth: FakeOAuth
):
    raw_token = "single-use-token"
    await issue_token(repo, settings, raw_token, OLD_ID)

    # Another Discord account cannot use this link
    oauth.users["wrong"] = user(OLD_ID + 1, "someoneelse")
    wrong = oauth_login(client, oauth, "wrong", f"/verify/{GUILD_ID}/{raw_token}")
    assert wrong.status_code == 403
    assert "different Discord account" in wrong.text
    token_row = await repo.get_token(token_hash(settings.session_secret, raw_token))
    assert token_row["used_at"] is None  # not consumed by the wrong account

    # The right account can still use it
    fresh_client = TestClient(client.app)
    oauth.users["right"] = user(OLD_ID, "newmember")
    ok = oauth_login(fresh_client, oauth, "right", f"/verify/{GUILD_ID}/{raw_token}")
    assert ok.status_code == 303
    assert ok.headers["location"] == "/verify/check"

    # Reusing the same link shows the "already used" page
    reuse = TestClient(client.app).get(f"/verify/{GUILD_ID}/{raw_token}")
    assert reuse.status_code == 200
    assert "already used" in reuse.text.lower()
    # Replaying the callback with the same code/state is not possible without a new state
    # and the token is consumed in the database.
    assert (await repo.get_token(token_hash(settings.session_secret, raw_token)))["used_at"] is not None


async def test_invalid_expired_and_unknown_tokens(client, settings, repo: FakeRepo, oauth: FakeOAuth):
    resp = client.get(f"/verify/{GUILD_ID}/does-not-exist")
    assert resp.status_code == 200
    assert "Link not valid" in resp.text

    # Expired token
    await repo.ensure_guild(GUILD_ID, "Test Server")
    raw = "expired-token"
    await repo.create_token(
        token_hash=token_hash(settings.session_secret, raw),
        guild_id=GUILD_ID,
        discord_id=OLD_ID,
        invite_code=None,
        join_method="unknown",
        expires_at=dt.datetime.now(UTC) - dt.timedelta(minutes=1),
    )
    resp = client.get(f"/verify/{GUILD_ID}/{raw}")
    assert resp.status_code == 200
    assert "Link expired" in resp.text


async def test_oauth_state_check(client, oauth: FakeOAuth):
    resp = client.get("/auth/callback?code=anything&state=wrong-state")
    assert resp.status_code == 400
    assert "expired" in resp.text.lower()

    # Start login to get a valid state cookie, then call back with a different state
    start = client.get("/auth/login?flow=verify&next=/verify/1/abc", follow_redirects=False)
    assert start.status_code == 302
    resp2 = client.get("/auth/callback?code=anything&state=not-the-same", follow_redirects=False)
    assert resp2.status_code == 400


async def test_check_api_requires_session_csrf_and_limits(
    client, settings, repo: FakeRepo, intel: FakeIntel, oauth: FakeOAuth
):
    # No session at all
    resp = client.post("/api/verify/check", json={"fingerprint": "x", "timezone": "UTC"})
    assert resp.status_code in (401, 403)

    raw_token = "csrf-token"
    await issue_token(repo, settings, raw_token, OLD_ID)
    csrf = start_verification(client, oauth, repo, settings, raw_token, OLD_ID)

    # Wrong CSRF token
    bad = client.post(
        "/api/verify/check",
        json={"fingerprint": "x", "timezone": "UTC"},
        headers={"X-CSRF-Token": "wrong", "X-Forwarded-For": CLEAN_IP},
    )
    assert bad.status_code == 403
    # Missing CSRF token
    missing = client.post(
        "/api/verify/check", json={"fingerprint": "x", "timezone": "UTC"}, headers={"X-Forwarded-For": CLEAN_IP}
    )
    assert missing.status_code == 403

    # Rate limit: 8 check requests per minute per IP (the 2 rejected requests above counted),
    # so drive a VPN retry loop and expect 429 on the 7th request.
    intel.flags_by_ip[CLEAN_IP] = {"vpn", "proxy"}
    statuses = []
    for _ in range(7):
        r = run_check(client, csrf, CLEAN_IP, fp="fp")
        statuses.append(r.status_code)
    assert statuses[:6] == [200] * 6
    assert statuses[6] == 429


async def test_dashboard_requires_mod_permission_and_csrf(client, settings, repo: FakeRepo, oauth: FakeOAuth):
    await repo.ensure_guild(GUILD_ID, "Test Server")
    # Unauthenticated dashboard access redirects to Discord login
    resp = client.get("/dashboard", follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/auth/login?flow=dashboard")

    # Signed in, but no MANAGE_GUILD on this guild
    oauth.users["plain"] = DiscordUser(id=777, username="plainuser", global_name="", avatar=None)
    oauth.guilds["plain"] = [{"id": str(GUILD_ID), "permissions": "0", "owner": False}]
    login = oauth_login(client, oauth, "plain", "/dashboard", flow="dashboard", follow=True)
    assert login.status_code == 200
    assert "No servers yet" in login.text
    blocked = client.get(f"/dashboard/guild/{GUILD_ID}/queue")
    assert blocked.status_code == 403

    # API without session
    anon = TestClient(client.app)
    assert anon.get("/api/health").status_code == 200
    assert anon.get("/api/guilds").status_code == 401
    assert anon.get("/api/guilds/1001/queue").status_code == 401

    # Superadmin can open the guild; settings form works and needs CSRF
    from tests.conftest import make_settings
    from vouch.web.app import create_app

    admin_settings = make_settings(superadmin_ids=frozenset({888}))
    admin_app = create_app(settings=admin_settings, repo=FakeRepo(), intel=FakeIntel(), oauth=FakeOAuth())
    with TestClient(admin_app) as admin_client:
        repo2: FakeRepo = admin_app.state.repo
        await repo2.ensure_guild(GUILD_ID, "Admin Server")
        oauth2: FakeOAuth = admin_app.state.oauth
        oauth2.users["admin"] = DiscordUser(id=888, username="admin", global_name="", avatar=None)
        oauth2.guilds["admin"] = []
        admin_login = oauth_login(admin_client, oauth2, "admin", "/dashboard", flow="dashboard", follow=True)
        assert admin_login.status_code == 200
        assert "Admin Server" in admin_login.text
        settings_page = admin_client.get(f"/dashboard/guild/{GUILD_ID}/settings")
        assert settings_page.status_code == 200
        admin_csrf = FORM_CSRF_RE.search(settings_page.text).group(1)

        # POST without CSRF is rejected
        no_csrf = admin_client.post(f"/dashboard/guild/{GUILD_ID}/settings", data={"review_threshold": "30"})
        assert no_csrf.status_code == 403

        form = {
            "csrf_token": admin_csrf,
            "verified_role_id": "4242",
            "verification_channel_id": "4343",
            "log_channel_id": "",
            "review_threshold": "30",
            "block_threshold": "70",
            "hash_retention_days": "45",
            "review_retention_days": "14",
            "weight_ip_vpn": "0",
            "weight_ip_tor": "80",
        }
        saved = admin_client.post(f"/dashboard/guild/{GUILD_ID}/settings", data=form, follow_redirects=False)
        assert saved.status_code == 303
        guild = await repo2.get_guild(GUILD_ID)
        assert guild["verified_role_id"] == 4242
        assert guild["review_threshold"] == 30 and guild["block_threshold"] == 70
        assert guild["hash_retention_days"] == 45
        assert guild["weights"]["ip_tor"] == 80
        assert guild["weights"]["ip_vpn"] == 0  # zero disables the signal
        assert any(a["action"] == "settings.updated" for a in repo2.audit)

        # Invalid thresholds are rejected with a form error
        bad = admin_client.post(
            f"/dashboard/guild/{GUILD_ID}/settings",
            data={"csrf_token": admin_csrf, "review_threshold": "80", "block_threshold": "70"},
        )
        assert bad.status_code == 400
        assert "Block threshold must be greater" in bad.text

        # JSON API with session + CSRF works
        api_headers = {"X-CSRF-Token": admin_csrf}
        got = admin_client.get(f"/api/guilds/{GUILD_ID}/settings", headers=api_headers)
        assert got.status_code == 200
        put = admin_client.put(
            f"/api/guilds/{GUILD_ID}/settings",
            json={"review_threshold": 20, "block_threshold": 60},
            headers=api_headers,
        )
        assert put.status_code == 200, put.text
        assert put.json()["settings"]["review_threshold"] == 20
        no_header = admin_client.put(f"/api/guilds/{GUILD_ID}/settings", json={"review_threshold": 21})
        assert no_header.status_code == 403


async def test_review_queue_approve_whitelists_hashes(
    client, settings, repo: FakeRepo, intel: FakeIntel, oauth: FakeOAuth
):
    await repo.ensure_guild(GUILD_ID, "Test Server")
    shared_ip = "203.0.113.77"
    ip_h, sub_h = ip_hashes(settings.hash_pepper, shared_ip)
    await repo.upsert_hashes(
        GUILD_ID,
        910,
        "existing",
        "00000000-0000-0000-0000-000000000910",
        {"ip": ip_h, "subnet": sub_h},
        "verified",
        dt.datetime.now(UTC) + dt.timedelta(days=90),
    )
    uid = OLD_ID + 11
    raw_token = "approve-token"
    await issue_token(repo, settings, raw_token, uid)
    csrf = start_verification(client, oauth, repo, settings, raw_token, uid, user(uid, "helduser"))
    data = run_check(client, csrf, shared_ip, fp="held-device").json()
    assert data["status"] == "review"

    mod_client = TestClient(client.app)
    mod_csrf = mod_login(mod_client, oauth, repo)
    approve = mod_client.post(
        f"/dashboard/guild/{GUILD_ID}/queue/{data['verification_id']}/approve",
        data={"csrf_token": mod_csrf, "note": "Real person, same household"},
        follow_redirects=False,
    )
    assert approve.status_code == 303
    row = await repo.get_verification(data["verification_id"])
    assert row["status"] == "approved"
    hashes = [h for h in repo.hashes if h["discord_id"] == uid]
    assert hashes and all(h["status"] == "verified" for h in hashes)
    assert any(a["action"] == "verification.approved" for a in repo.audit)
    grants = await repo.pending_role_grants()
    assert [g["discord_id"] for g in grants] == [uid]


async def test_alt_with_rotated_ipv6_and_same_device_is_caught(
    client, settings, repo: FakeRepo, intel: FakeIntel, oauth: FakeOAuth
):
    await repo.ensure_guild(GUILD_ID, "Test Server")
    main_id = OLD_ID + 21
    raw1 = "main-ipv6-token"
    await issue_token(repo, settings, raw1, main_id)
    csrf = start_verification(client, oauth, repo, settings, raw1, main_id, user(main_id, "mainuser"))
    first = run_check(
        client,
        csrf,
        "2001:db8:1:2::10",
        fp="legacy-fp-main",
        device_fingerprint="stable-device-main",
    )
    assert first.json()["status"] == "approved"

    # The alt gets a new IPv6 address in the same /64 and a new browser
    # fingerprint (for example after a browser update), but the same device.
    alt_id = OLD_ID + 31
    raw2 = "alt-ipv6-token"
    await issue_token(repo, settings, raw2, alt_id)
    client2 = TestClient(client.app)
    csrf2 = start_verification(client2, oauth, repo, settings, raw2, alt_id, user(alt_id, "altuser"))
    second = run_check(
        client2,
        csrf2,
        "2001:db8:1:2::99",
        fp="legacy-fp-changed",
        device_fingerprint="stable-device-main",
    )
    data = second.json()
    assert data["status"] == "review"
    fired = {c["key"] for c in data["checks"]}
    assert {"subnet_match_verified", "fingerprint_match_verified"} <= fired
    # One alt alert event is queued so the bot can ping the configured roles.
    alerts = [
        e
        for e in repo.log_events
        if e["event_type"] == "security.alt_detected" and e["payload"].get("user_id") == alt_id
    ]
    assert len(alerts) == 1
    assert alerts[0]["payload"]["details"]["matches"] == ["shared device", "shared network range"]
    # Both the legacy and the stable device hashes are stored, as hashes only.
    stored = [h for h in repo.hashes if h["discord_id"] == main_id and h["kind"] == "fingerprint"]
    assert len(stored) == 2
    blob = json.dumps({"h": repo.hashes, "v": repo.verifications}, default=str)
    assert "2001:db8:1:2::10" not in blob and "stable-device-main" not in blob


async def test_member_does_not_match_own_hashes_on_reverify(
    client, settings, repo: FakeRepo, intel: FakeIntel, oauth: FakeOAuth
):
    await repo.ensure_guild(GUILD_ID, "Test Server")
    uid = OLD_ID + 41
    await issue_token(repo, settings, "self-token-1", uid)
    csrf = start_verification(client, oauth, repo, settings, "self-token-1", uid, user(uid, "selfuser"))
    first = run_check(client, csrf, "203.0.113.140", fp="self-fp", device_fingerprint="self-device")
    assert first.json()["status"] == "approved"

    # A new link for the same verified member must not match their own hashes.
    client.cookies.clear()
    await issue_token(repo, settings, "self-token-2", uid)
    csrf2 = start_verification(client, oauth, repo, settings, "self-token-2", uid, user(uid, "selfuser"))
    second = run_check(client, csrf2, "203.0.113.140", fp="self-fp", device_fingerprint="self-device")
    data = second.json()
    assert data["status"] == "approved"
    assert data["checks"] == []
