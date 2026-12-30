from __future__ import annotations

import asyncio
import datetime as dt
import re

import pytest

from fastapi.testclient import TestClient
from starlette.requests import Request

from tests.conftest import make_settings
from tests.fakes import FakeIntel, FakeOAuth, FakeRepo
from tests.test_verify_flow import GUILD_ID, OLD_ID, issue_token, mod_login, run_check, start_verification
from vouch.crypto import pkce_challenge
from vouch.models import STATUS_APPROVED, STATUS_BLOCKED, STATUS_REVIEW
from vouch.web.app import create_app
from vouch.web.deps import resolve_client_ip, safe_next, trusted_proxy_networks
from vouch.web.oauth import TOKEN_URL, DiscordOAuth, DiscordOAuthError, DiscordUser

UTC = dt.timezone.utc


def make_request(
    app, headers: dict[str, str] | None = None, *, client=("127.0.0.1", 51000), scheme: str = "http"
) -> Request:
    raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
    return Request(
        {
            "type": "http",
            "http_version": "1.1",
            "method": "GET",
            "path": "/",
            "raw_path": b"/",
            "query_string": b"",
            "root_path": "",
            "scheme": scheme,
            "headers": raw_headers,
            "client": client,
            "server": ("testserver", 80),
            "app": app,
        }
    )


# ---------------------------------------------------------------------------
# Trusted proxy / client IP handling
# ---------------------------------------------------------------------------


def test_forwarded_headers_are_ignored_from_untrusted_peer_and_when_not_configured(settings, repo, intel, oauth):
    app = create_app(settings=settings, repo=repo, intel=intel, oauth=oauth)
    # Peer is not in TRUSTED_PROXY_CIDRS -> forwarding headers ignored.
    untrusted = make_request(
        app,
        {"X-Forwarded-For": "203.0.113.9", "Forwarded": "for=203.0.113.10", "X-Real-IP": "203.0.113.11"},
        client=("198.51.100.55", 51000),
    )
    assert resolve_client_ip(untrusted) == "198.51.100.55"

    # TRUST_PROXY_HEADERS=true with an empty CIDR list must not trust everyone.
    no_cidrs_settings = make_settings(trust_proxy_headers=True, trusted_proxy_cidrs="")
    app2 = create_app(settings=no_cidrs_settings, repo=FakeRepo(), intel=FakeIntel(), oauth=FakeOAuth())
    assert trusted_proxy_networks(no_cidrs_settings) == []
    req = make_request(app2, {"X-Forwarded-For": "203.0.113.9"})
    assert resolve_client_ip(req) == "127.0.0.1"

    # Malformed or all-0 CIDRs fail closed (no trust-all).
    bad = make_settings(trust_proxy_headers=True, trusted_proxy_cidrs="not-a-cidr,0.0.0.0/0,::/0")
    assert trusted_proxy_networks(bad) == []
    app3 = create_app(settings=bad, repo=FakeRepo(), intel=FakeIntel(), oauth=FakeOAuth())
    assert resolve_client_ip(make_request(app3, {"X-Forwarded-For": "203.0.113.9"})) == "127.0.0.1"


def test_trusted_proxy_chain_walk_ignores_spoofed_leftmost_entries(settings, repo, intel, oauth):
    chain_settings = make_settings(trust_proxy_headers=True, trusted_proxy_cidrs="127.0.0.0/8,::1,10.0.0.0/8")
    app = create_app(settings=chain_settings, repo=repo, intel=intel, oauth=oauth)

    # Direct trusted proxy, one client hop.
    assert resolve_client_ip(make_request(app, {"X-Forwarded-For": "203.0.113.9"})) == "203.0.113.9"
    # Spoofed left entry is ignored; the right-most untrusted hop is the client.
    spoofed = make_request(app, {"X-Forwarded-For": "1.2.3.4, 203.0.113.9"})
    assert resolve_client_ip(spoofed) == "203.0.113.9"
    # Two trusted proxies: walk from the right, skip the trusted internal hop.
    multi = make_request(app, {"X-Forwarded-For": "198.51.100.77, 10.0.0.5"})
    assert resolve_client_ip(multi) == "198.51.100.77"
    # Forwarded header is parsed and a port is accepted.
    forwarded = make_request(app, {"Forwarded": "for=198.51.100.77:1234;proto=https, for=10.0.0.5"})
    assert resolve_client_ip(forwarded) == "198.51.100.77"
    # IPv4-mapped IPv6 is normalized.
    mapped = make_request(app, {"X-Forwarded-For": "::ffff:203.0.113.9"})
    assert resolve_client_ip(mapped) == "203.0.113.9"
    # X-Real-IP fallback.
    real = make_request(app, {"X-Real-IP": "198.51.100.42"})
    assert resolve_client_ip(real) == "198.51.100.42"


async def test_malformed_forwarding_chain_is_rejected_and_api_returns_400(client, settings, repo, intel, oauth):
    for bad in ("203.0.113.9, not-an-ip", "", "unknown", "for=;", "[broken"):
        req = make_request(client.app, {"X-Forwarded-For": bad})
        try:
            resolve_client_ip(req)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected ValueError for {bad!r}")

    raw_token = "badchain-token"
    await issue_token(repo, settings, raw_token, OLD_ID)
    csrf = start_verification(client, oauth, repo, settings, raw_token, OLD_ID)
    resp = run_check(client, csrf, "203.0.113.9, not-an-ip")
    assert resp.status_code == 400
    # The verification was not approved by the failed check.
    rows = list(repo.verifications.values())
    assert rows and rows[0]["status"] not in ("approved", "review")


async def test_spoofed_ip_cannot_evade_rate_limit(client, settings, repo, oauth):
    # Peer is loopback, but loopback is not a trusted proxy in this app, so all
    # X-Forwarded-For values are ignored and share one rate-limit bucket.
    s = make_settings(trust_proxy_headers=False, trusted_proxy_cidrs="")
    app = create_app(settings=s, repo=repo, intel=FakeIntel(), oauth=oauth)
    with TestClient(app) as c:
        raw_token = "ratelimit-token"
        await issue_token(repo, s, raw_token, OLD_ID)
        csrf = start_verification(c, oauth, repo, s, raw_token, OLD_ID)
        statuses = []
        for i in range(9):
            r = run_check(c, csrf, f"203.0.113.{i + 1}")
            statuses.append(r.status_code)
        assert statuses[:8] == [200] * 8
        assert statuses[8] == 429


def test_safe_next_rejects_open_redirects():
    assert safe_next("/verify/1/abc") == "/verify/1/abc"
    assert safe_next("/dashboard?x=1") == "/dashboard?x=1"
    for bad in (
        "https://evil.example/",
        "//evil.example/path",
        "/\\evil.example",
        "javascript:alert(1)",
        "/ok\r\nLocation: https://evil.example",
    ):
        assert safe_next(bad, "/dashboard") == "/dashboard"


# ---------------------------------------------------------------------------
# OAuth hardening
# ---------------------------------------------------------------------------


async def test_oauth_uses_pkce_and_single_use_state(client, settings, repo, oauth):
    await repo.ensure_guild(GUILD_ID, "Test Server")
    login = client.get("/auth/login?flow=dashboard&next=/dashboard", follow_redirects=False)
    assert login.status_code == 302
    location = login.headers["location"]
    assert "code_challenge=" in location and "code_challenge_method=S256" in location
    state = re.search(r"state=([^&]+)", location).group(1)
    challenge = re.search(r"code_challenge=([^&]+)", location).group(1)
    state_cookie = client.cookies.get("vouch_oauth_state")
    assert state_cookie

    oauth.users["pkce"] = DiscordUser(id=555, username="moduser", global_name="Mod", avatar="a")
    oauth.guilds["pkce"] = [{"id": str(GUILD_ID), "permissions": "32", "owner": False}]
    first = client.get(f"/auth/callback?code=pkce&state={state}", follow_redirects=False)
    assert first.status_code == 303
    assert oauth.last_code_challenge == challenge
    assert oauth.last_code_verifier
    assert pkce_challenge(oauth.last_code_verifier) == challenge

    # Replaying the same state (even with the original cookie) fails: state is single use.
    client.cookies.set("vouch_oauth_state", state_cookie)
    replay = client.get(f"/auth/callback?code=pkce&state={state}", follow_redirects=False)
    assert replay.status_code == 400
    assert "expired" in replay.text.lower()


def test_discord_oauth_redirect_validation_and_endpoints():
    for bad in (
        "http://evil.example/auth/callback",
        "javascript:alert(1)",
        "http://localhost:8000/auth/callback#frag",
        "http://localhost:8000/auth/other",
    ):
        with pytest.raises(DiscordOAuthError):
            DiscordOAuth("id", "secret", bad).authorize_url("state")
    oauth = DiscordOAuth("id", "secret", "http://localhost:8000/auth/callback")
    url = oauth.authorize_url("state", code_challenge="abc")
    assert url.startswith("https://discord.com/oauth2/authorize?")
    assert "code_challenge=abc" in url and "code_challenge_method=S256" in url
    assert "client_secret" not in url
    assert TOKEN_URL == "https://discord.com/api/oauth2/token"


def test_session_and_state_cookies_are_secure_httponly_samesite():
    s = make_settings(cookie_secure=True)
    app = create_app(settings=s, repo=FakeRepo(), intel=FakeIntel(), oauth=FakeOAuth())
    with TestClient(app) as c:
        resp = c.get("/auth/login?flow=verify&next=/verify/1/abc", follow_redirects=False)
        assert resp.status_code == 302
        cookie = resp.headers.get("set-cookie", "")
        assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite=lax" in cookie


# ---------------------------------------------------------------------------
# Web security headers, request size, API moderation restrictions
# ---------------------------------------------------------------------------


def test_security_headers_hsts_and_request_size():
    s = make_settings(cookie_secure=True)
    app = create_app(settings=s, repo=FakeRepo(), intel=FakeIntel(), oauth=FakeOAuth())
    with TestClient(app) as c:
        resp = c.get("/", headers={"X-Forwarded-Proto": "https"})
        assert resp.status_code == 200
        assert "default-src 'self'" in resp.headers.get("content-security-policy", "")
        assert resp.headers.get("x-frame-options") == "DENY"
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert resp.headers.get("referrer-policy")
        assert "access-control-allow-origin" not in resp.headers
        assert "strict-transport-security" in resp.headers

        # Oversized body is rejected before route handling.
        big = c.post(
            "/api/verify/check",
            content=b'{"fingerprint":"' + b"x" * 140000 + b'"}',
            headers={"Content-Type": "application/json"},
        )
        assert big.status_code == 413


async def test_moderator_cannot_override_prohibited_connection_via_queue_or_api(client, settings, repo, intel, oauth):
    raw_token = "vpn-override-token"
    await issue_token(repo, settings, raw_token, OLD_ID)
    csrf = start_verification(client, oauth, repo, settings, raw_token, OLD_ID)
    vpn_ip = "45.33.32.156"
    intel.flags_by_ip[vpn_ip] = {"vpn"}
    result = run_check(client, csrf, vpn_ip, fp="vpn-fp")
    assert result.status_code == 200
    vid = result.json()["verification_id"]
    assert result.json()["status"] == "blocked"

    mod_client = TestClient(client.app)
    mod_csrf = mod_login(mod_client, oauth, repo)
    approve = mod_client.post(
        f"/dashboard/guild/{GUILD_ID}/queue/{vid}/approve",
        data={"csrf_token": mod_csrf, "note": "override attempt"},
        follow_redirects=False,
    )
    assert approve.status_code in (400, 404, 409)
    row = await repo.get_verification(vid)
    assert row["status"] == STATUS_BLOCKED and row["rejection_code"] == "prohibited_connection"
    assert not await repo.pending_role_grants()

    # Direct repository guard also refuses approval of a prohibited decision.
    assert await repo.approve_verification(vid, 555, "mod", "override") is None
    row = await repo.get_verification(vid)
    assert row["status"] == STATUS_BLOCKED


async def test_moderator_api_strips_hash_fields(client, settings, repo, oauth):
    await repo.ensure_guild(GUILD_ID, "Test Server")
    row = await repo.create_verification(GUILD_ID, 4321, "helduser", "Held", None, "unknown", None, 30)
    await repo.update_verification(
        row["id"],
        {
            "status": STATUS_REVIEW,
            "verdict": "review",
            "card": {"signals": [], "verdict": "review"},
            "ip_hash": "secret-ip-hash",
            "subnet_hash": "secret-subnet-hash",
            "fingerprint_hash": "secret-fp-hash",
            "token_hash": "secret-token-hash",
        },
    )

    mod_client = TestClient(client.app)
    mod_login(mod_client, oauth, repo, next_url=f"/dashboard/guild/{GUILD_ID}/queue")
    api = mod_client.get(f"/api/guilds/{GUILD_ID}/queue")
    assert api.status_code == 200, api.text
    payload = api.text
    for secret in ("secret-ip-hash", "secret-subnet-hash", "secret-fp-hash", "secret-token-hash"):
        assert secret not in payload
    assert (
        "ip_hash" not in payload
        and "subnet_hash" not in payload
        and "fingerprint_hash" not in payload
        and "token_hash" not in payload
    )
    rows = api.json()["queue"]
    assert rows and rows[0]["discord_id"] == 4321


# ---------------------------------------------------------------------------
# Database concurrency / state integrity (repository contract)
# ---------------------------------------------------------------------------


async def test_concurrent_token_consumption_allows_only_one_start(repo: FakeRepo):
    await repo.ensure_guild(GUILD_ID, "Test Server")
    await repo.create_token("tokhash", GUILD_ID, 1234, None, "unknown", dt.datetime.now(UTC) + dt.timedelta(hours=1))
    now = dt.datetime.now(UTC)
    results = await asyncio.gather(
        repo.start_verification_from_token(
            token_hash="tokhash",
            guild_id=GUILD_ID,
            discord_id=1234,
            username="u",
            display_name="",
            now=now,
            review_retention_days=30,
        ),
        repo.start_verification_from_token(
            token_hash="tokhash",
            guild_id=GUILD_ID,
            discord_id=1234,
            username="u",
            display_name="",
            now=now,
            review_retention_days=30,
        ),
    )
    assert sum(1 for r in results if r) == 1
    assert repo.tokens["tokhash"]["used_at"] is not None

    # Expired token cannot start a verification.
    await repo.create_token("oldhash", GUILD_ID, 1234, None, "unknown", now - dt.timedelta(seconds=1))
    assert (
        await repo.start_verification_from_token(
            token_hash="oldhash",
            guild_id=GUILD_ID,
            discord_id=1234,
            username="u",
            display_name="",
            now=now,
            review_retention_days=30,
        )
        is None
    )
    # Cross-user token cannot start a verification.
    await repo.create_token("otherhash", GUILD_ID, 1234, None, "unknown", now + dt.timedelta(hours=1))
    assert (
        await repo.start_verification_from_token(
            token_hash="otherhash",
            guild_id=GUILD_ID,
            discord_id=9999,
            username="u",
            display_name="",
            now=now,
            review_retention_days=30,
        )
        is None
    )


async def test_concurrent_attempt_claim_and_decision_invariants(repo: FakeRepo):
    await repo.ensure_guild(GUILD_ID, "Test Server")
    v = await repo.create_verification(GUILD_ID, 42, "u", "", None, "unknown", None, 30)
    vid = v["id"]
    claimed = await asyncio.gather(
        repo.claim_verification_attempt(vid, 0),
        repo.claim_verification_attempt(vid, 0),
    )
    assert sorted(c for c in claimed if c is not None) == [1]
    assert claimed.count(None) == 1
    # Stale expected attempt cannot claim again.
    assert await repo.claim_verification_attempt(vid, 0) is None
    assert (await repo.get_verification(vid))["attempts"] == 1

    # Only review decisions can be approved; prohibited can never be approved.
    await repo.update_verification(vid, {"status": "blocked", "rejection_code": "prohibited_connection"})
    assert await repo.approve_verification(vid, 1, "mod") is None
    await repo.update_verification(vid, {"status": STATUS_REVIEW, "rejection_code": ""})
    approved = await repo.approve_verification(vid, 1, "mod", "ok")
    assert approved["status"] == STATUS_APPROVED
    assert await repo.approve_verification(vid, 1, "mod", "again") is None

    # A prohibited verification cannot be approved by an appeal.
    v2 = await repo.create_verification(GUILD_ID, 43, "bad", "", None, "unknown", None, 30)
    await repo.update_verification(v2["id"], {"status": STATUS_BLOCKED, "rejection_code": "prohibited_connection"})
    appeal = await repo.create_appeal(GUILD_ID, 43, "bad", v2["id"], "please let me in")
    assert await repo.resolve_appeal(appeal["id"], True, 1, "mod", "ok") is None
    assert (await repo.get_appeal(appeal["id"]))["status"] == "open"

    # Marking a role applied twice is harmless.
    await repo.mark_role_applied(vid)
    first = (await repo.get_verification(vid))["role_applied_at"]
    await repo.mark_role_applied(vid)
    assert (await repo.get_verification(vid))["role_applied_at"] == first
