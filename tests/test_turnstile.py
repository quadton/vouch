"""Cloudflare Turnstile server validation, replay protection and route wiring."""

from __future__ import annotations

import datetime as dt

import httpx
import pytest
from fastapi.testclient import TestClient

from tests.conftest import make_settings
from tests.fakes import FakeIntel, FakeOAuth, FakeRepo
from tests.test_verify_flow import GUILD_ID, OLD_ID, issue_token, start_verification
from vouch.cloudflare.turnstile import (
    MESSAGES,
    TurnstileDecision,
    reset_replay_cache,
    turnstile_enabled,
    verify_turnstile_token,
)
from vouch.web.app import create_app

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 1, 1, 12, 0, 5, tzinfo=UTC)
TOKEN = "0.test-turnstile-token-value"


@pytest.fixture(autouse=True)
def _clear_replay():
    reset_replay_cache()
    yield
    reset_replay_cache()


def ts_settings(**overrides):
    base = dict(
        turnstile_site_key="test-site-key",
        turnstile_secret_key="test-secret-key",
        turnstile_expected_hostname="vouch.example",
        public_base_url="https://vouch.example",
    )
    base.update(overrides)
    return make_settings(**base)


def _response(**overrides):
    data = {
        "success": True,
        "hostname": "vouch.example",
        "action": "verify_check",
        "challenge_ts": "2026-01-01T12:00:00Z",
    }
    data.update(overrides)
    return data


async def _verify(payload=None, *, token=TOKEN, settings=None, action="verify_check", now=NOW, handler=None):
    settings = settings or ts_settings()

    def default_handler(request: httpx.Request) -> httpx.Response:
        assert request.url == "https://challenges.cloudflare.com/turnstile/v0/siteverify"
        body = request.content.decode()
        assert "test-secret-key" in body
        return httpx.Response(200, json=payload if payload is not None else _response())

    transport = httpx.MockTransport(handler or default_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        return await verify_turnstile_token(token, expected_action=action, settings=settings, client=client, now=now)


def test_turnstile_disabled_without_both_keys():
    assert turnstile_enabled(make_settings()) is False
    assert turnstile_enabled(make_settings(turnstile_site_key="site")) is False
    assert turnstile_enabled(make_settings(turnstile_secret_key="secret")) is False
    assert turnstile_enabled(ts_settings()) is True


async def test_valid_token_is_accepted():
    result = await _verify()
    assert result.ok is True
    assert result.outcome == "verified"


async def test_invalid_success_false_is_rejected():
    result = await _verify(_response(success=False, **{"error-codes": ["invalid-input-response"]}))
    assert result.ok is False
    assert result.outcome == "invalid"
    assert result.status_code == 400
    assert result.message == MESSAGES["invalid"]


async def test_expired_challenge_is_rejected():
    old = "2026-01-01T11:50:00Z"
    result = await _verify(_response(challenge_ts=old))
    assert result.ok is False
    assert result.outcome == "expired"


async def test_future_challenge_timestamp_is_rejected():
    future = "2026-01-01T12:10:00Z"
    result = await _verify(_response(challenge_ts=future))
    assert result.ok is False
    assert result.outcome == "invalid"


async def test_reused_token_is_rejected_without_second_network_call():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(200, json=_response())

    settings = ts_settings()
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        first = await verify_turnstile_token(
            TOKEN, expected_action="verify_check", settings=settings, client=client, now=NOW
        )
        second = await verify_turnstile_token(
            TOKEN, expected_action="verify_check", settings=settings, client=client, now=NOW
        )
    assert first.ok is True
    assert second.ok is False
    assert second.outcome == "replay"
    assert calls["n"] == 1


async def test_wrong_hostname_is_rejected():
    result = await _verify(_response(hostname="evil.example"))
    assert result.ok is False
    assert result.outcome == "hostname_mismatch"


async def test_wrong_action_is_rejected():
    result = await _verify(_response(action="appeal"), action="verify_check")
    assert result.ok is False
    assert result.outcome == "action_mismatch"


async def test_missing_action_is_rejected():
    result = await _verify(_response(action=""))
    assert result.ok is False
    assert result.outcome == "action_mismatch"


async def test_timeout_fails_closed_by_default():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("turnstile timeout", request=request)

    result = await _verify(handler=handler)
    assert result.ok is False
    assert result.outcome == "unavailable"
    assert result.status_code == 503
    assert "temporarily unavailable" in result.message


async def test_siteverify_error_status_fails_closed():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="unavailable")

    result = await _verify(handler=handler)
    assert result.ok is False
    assert result.outcome == "unavailable"


async def test_unavailable_can_be_explicitly_allowed():
    settings = ts_settings(turnstile_unavailable_policy="allow")

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline", request=request)

    result = await _verify(settings=settings, handler=handler)
    assert result.ok is True
    assert result.outcome == "unavailable_allowed"


async def test_missing_and_malformed_tokens_are_rejected():
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("network must not be called for a missing token")

    settings = ts_settings()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        missing = await verify_turnstile_token(
            "", expected_action="verify_check", settings=settings, client=client, now=NOW
        )
        malformed = await verify_turnstile_token(
            "bad token with spaces", expected_action="verify_check", settings=settings, client=client, now=NOW
        )
    assert missing.ok is False and missing.outcome == "missing"
    assert malformed.ok is False and malformed.outcome == "invalid"


def _app(settings, repo=None, oauth=None):
    repo = repo or FakeRepo()
    oauth = oauth or FakeOAuth()
    app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)
    return app, repo, oauth


async def test_verify_page_and_api_enforce_turnstile_when_enabled(monkeypatch):
    settings = ts_settings()
    repo = FakeRepo()
    oauth = FakeOAuth()
    app, repo, oauth = _app(settings, repo, oauth)
    await issue_token(repo, settings, "turnstile-route-token", OLD_ID)

    with TestClient(app) as client:
        csrf = start_verification(client, oauth, repo, settings, "turnstile-route-token", OLD_ID)
        page = client.get("/verify/check")
        assert page.status_code == 200
        assert 'id="turnstile-widget"' in page.text
        assert 'data-sitekey="test-site-key"' in page.text
        assert "challenges.cloudflare.com/turnstile/v0/api.js" in page.text
        assert "test-secret-key" not in page.text
        csp = page.headers["content-security-policy"]
        assert "https://challenges.cloudflare.com" in csp
        assert "test-secret-key" not in csp

        # No token: rejected before any verification work runs.
        missing = client.post(
            "/api/verify/check",
            json={"fingerprint": "fp", "timezone": "UTC"},
            headers={"X-CSRF-Token": csrf, "X-Forwarded-For": "203.0.113.9"},
        )
        assert missing.status_code == 400
        assert "security check" in missing.json()["error"].lower()
        assert all(v["status"] != "approved" for v in repo.verifications.values())

        async def unavailable(*args, **kwargs):
            return TurnstileDecision(False, "unavailable", MESSAGES["unavailable"], 503)

        monkeypatch.setattr("vouch.web.routes_verify.verify_turnstile_token", unavailable)
        failed = client.post(
            "/api/verify/check",
            json={"fingerprint": "fp", "timezone": "UTC", "turnstile_token": TOKEN},
            headers={"X-CSRF-Token": csrf, "X-Forwarded-For": "203.0.113.9"},
        )
        assert failed.status_code == 503

        seen: dict[str, str] = {}

        async def accepted(token, *, expected_action, settings):
            seen["token"] = token
            seen["action"] = expected_action
            return TurnstileDecision(True, "verified")

        monkeypatch.setattr("vouch.web.routes_verify.verify_turnstile_token", accepted)
        # Reset the attempt claim is not needed: the rejected requests never claimed it.
        ok = client.post(
            "/api/verify/check",
            json={"fingerprint": "fp", "timezone": "UTC", "turnstile_token": TOKEN},
            headers={"X-CSRF-Token": csrf, "X-Forwarded-For": "203.0.113.9"},
        )
        assert ok.status_code == 200, ok.text
        assert seen == {"token": TOKEN, "action": "verify_check"}


async def test_csp_does_not_allow_cloudflare_when_turnstile_disabled():
    app, _, _ = _app(make_settings())
    with TestClient(app) as client:
        page = client.get("/verify/123/invalid")
        csp = page.headers["content-security-policy"]
        assert "challenges.cloudflare.com" not in csp


async def test_appeal_form_enforces_turnstile_when_enabled():
    settings = ts_settings()
    repo = FakeRepo()
    oauth = FakeOAuth()
    app, repo, oauth = _app(settings, repo, oauth)
    await issue_token(repo, settings, "turnstile-appeal-token", OLD_ID)
    with TestClient(app) as client:
        csrf = start_verification(client, oauth, repo, settings, "turnstile-appeal-token", OLD_ID)
        page = client.get(f"/appeal?guild_id={GUILD_ID}")
        assert page.status_code == 200
        assert 'class="cf-turnstile"' in page.text
        assert 'data-action="appeal"' in page.text
        assert "test-secret-key" not in page.text
        rejected = client.post(
            "/appeal",
            data={
                "csrf_token": csrf,
                "guild_id": str(GUILD_ID),
                "message": "Please review my account, moderators.",
            },
            follow_redirects=False,
        )
        assert rejected.status_code == 400
        assert not repo.appeals
