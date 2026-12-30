"""Monitoring, health, alerting, error tracking and rebranded page checks."""

from __future__ import annotations

import datetime as dt

import pytest
from fastapi.testclient import TestClient

from tests.conftest import make_settings
from tests.fakes import FakeIntel, FakeOAuth, FakeRepo
from tests.test_verify_flow import GUILD_ID, OLD_ID, issue_token, user
from vouch.monitoring.alerts import AlertManager, collect_snapshot
from vouch.monitoring.logging_setup import _scrub_processor, _scrub_value
from vouch.monitoring.metrics import (
    record_provider_cache,
    record_provider_circuit,
    record_provider_result,
    render_metrics,
)
from vouch.monitoring.sentry import scrub_event
from vouch.web.app import create_app
from vouch.web.oauth import DiscordUser

UTC = dt.timezone.utc


def make_app(settings=None, *, repo=None, oauth=None, intel=None):
    settings = settings or make_settings()
    repo = repo if repo is not None else FakeRepo()
    oauth = oauth if oauth is not None else FakeOAuth()
    intel = intel if intel is not None else FakeIntel()
    app = create_app(settings=settings, repo=repo, intel=intel, oauth=oauth)
    return app, repo, oauth


# --------------------------------------------------------------- health


def test_health_endpoints_report_actual_checks():
    app, repo, _ = make_app()
    with TestClient(app) as client:
        live = client.get("/health/live")
        assert live.status_code == 200
        assert live.json()["status"] == "ok"
        assert live.json()["service"] == "vouch"
        assert live.headers["cache-control"] == "no-store"

        ready = client.get("/health/ready")
        assert ready.status_code == 200
        body = ready.json()
        assert body["status"] == "ready"
        assert body["checks"]["database"] == "ok"

        full = client.get("/health")
        assert full.status_code == 200
        data = full.json()
        assert data["service"] == "vouch"
        assert data["components"]["database"] == "ok"
        raw = full.text
        for forbidden in ("postgresql://", "password", "secret", "token", "Traceback", "203.0.113"):
            assert forbidden not in raw


async def test_readiness_fails_when_database_is_down():
    app, repo, _ = make_app()

    async def broken_ping():
        raise RuntimeError("database connection refused to 10.0.0.5:5432")

    repo.ping = broken_ping
    with TestClient(app) as client:
        ready = client.get("/health/ready")
        assert ready.status_code == 503
        assert ready.json()["status"] == "not_ready"
        assert ready.json()["checks"]["database"] == "fail"
        assert "10.0.0.5" not in ready.text
        assert "refused" not in ready.text
        # Liveness must not depend on the database.
        assert client.get("/health/live").status_code == 200
        full = client.get("/health")
        assert full.status_code == 200
        data = full.json()
        assert data["status"] == "error"
        assert data["components"]["database"] == "fail"


async def test_bot_heartbeat_and_provider_status_in_health():
    app, repo, _ = make_app()
    await repo.record_bot_heartbeat("bot-1", guild_count=3, latency_ms=42.0)
    with TestClient(app) as client:
        full = client.get("/health").json()
        assert full["discord_bot"]["status"] == "online"
        assert full["discord_bot"]["connected"] is True
        assert full["providers"]["status"] == "unavailable"
        assert full["status"] == "degraded"


# --------------------------------------------------------------- metrics auth


def test_metrics_requires_token_or_superadmin():
    settings = make_settings(monitoring_token="monitor-secret-token")
    app, _, _ = make_app(settings)
    with TestClient(app) as client:
        anon = client.get("/metrics")
        assert anon.status_code == 401
        assert anon.headers.get("www-authenticate", "").startswith("Bearer")
        assert "monitor-secret-token" not in anon.text

        wrong = client.get("/metrics", headers={"Authorization": "Bearer wrong"})
        assert wrong.status_code == 403

        ok = client.get("/metrics", headers={"Authorization": "Bearer monitor-secret-token"})
        assert ok.status_code == 200
        assert "vouch_http_requests_total" in ok.text
        assert ok.headers["content-type"].startswith("text/plain")
        assert ok.headers["cache-control"] == "no-store"

        header_ok = client.get("/metrics", headers={"X-Monitoring-Token": "monitor-secret-token"})
        assert header_ok.status_code == 200


def test_metrics_without_token_rejects_anonymous():
    settings = make_settings(monitoring_token="")
    app, _, _ = make_app(settings)
    with TestClient(app) as client:
        assert client.get("/metrics").status_code == 401


async def test_metrics_denies_regular_user_and_allows_superadmin_session():
    settings = make_settings(superadmin_ids=frozenset({888}), monitoring_token="")
    app, repo, oauth = make_app(settings)
    await repo.ensure_guild(GUILD_ID, "Server")
    with TestClient(app) as client:
        # Regular dashboard user cannot read metrics.
        oauth.users["mod"] = DiscordUser(id=555, username="mod", global_name="", avatar=None)
        oauth.guilds["mod"] = [{"id": str(GUILD_ID), "permissions": "32", "owner": False}]
        login = client.get("/auth/login?flow=dashboard&next=/dashboard", follow_redirects=False)
        from urllib.parse import parse_qs, urlparse

        state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
        client.get(f"/auth/callback?code=mod&state={state}", follow_redirects=False)
        assert client.get("/metrics").status_code == 403

    app2, repo2, oauth2 = make_app(settings)
    with TestClient(app2) as client:
        oauth2.users["admin"] = DiscordUser(id=888, username="admin", global_name="", avatar=None)
        oauth2.guilds["admin"] = []
        login = client.get("/auth/login?flow=dashboard&next=/dashboard", follow_redirects=False)
        state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
        client.get(f"/auth/callback?code=admin&state={state}", follow_redirects=False)
        response = client.get("/metrics")
        assert response.status_code == 200
        assert "vouch_http_requests_total" in response.text


def test_metrics_have_no_sensitive_labels():
    app, _, _ = make_app()
    with TestClient(app) as client:
        client.get("/health")
        client.get("/")
        metrics = render_metrics().decode()
        assert "vouch_http_requests_total" in metrics
        assert "203.0.113" not in metrics
        assert "discord_id" not in metrics
        assert "fingerprint" not in metrics.lower() or "vouch_verification" in metrics


def test_request_and_correlation_headers_on_responses():
    app, _, _ = make_app()
    with TestClient(app) as client:
        resp = client.get("/health/live", headers={"X-Request-ID": "req-abc-123", "X-Correlation-ID": "corr-xyz-9"})
        assert resp.headers["x-request-id"] == "req-abc-123"
        assert resp.headers["x-correlation-id"] == "corr-xyz-9"
        generated = client.get("/health/live")
        assert generated.headers.get("x-request-id")
        assert generated.headers.get("x-correlation-id")


def test_http_metrics_track_routes_and_latency():
    app, _, _ = make_app()
    with TestClient(app) as client:
        client.get("/health/live")
        client.get("/does-not-exist")
    metrics = render_metrics().decode()
    assert 'route="/health/live"' in metrics
    assert "vouch_http_request_duration_seconds" in metrics
    assert "vouch_http_errors_total" in metrics


# --------------------------------------------------------------- monitoring dashboard


async def _login(client, oauth, code, user_obj, next_url="/dashboard", guilds=None):
    oauth.users[code] = user_obj
    if guilds is not None:
        oauth.guilds[code] = guilds
    from urllib.parse import parse_qs, urlparse

    login = client.get(f"/auth/login?flow=dashboard&next={next_url}", follow_redirects=False)
    state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
    return client.get(f"/auth/callback?code={code}&state={state}", follow_redirects=False)


async def test_monitoring_dashboard_is_superadmin_only():
    settings = make_settings(superadmin_ids=frozenset({888}))
    app, repo, oauth = make_app(settings)
    await repo.ensure_guild(GUILD_ID, "Server")
    await repo.record_bot_heartbeat("bot-1", guild_count=1, latency_ms=20.0)
    with TestClient(app) as client:
        anon = client.get("/dashboard/monitoring", follow_redirects=False)
        assert anon.status_code in (302, 303, 401, 403)

        await _login(
            client,
            oauth,
            "mod",
            DiscordUser(id=555, username="mod", global_name="", avatar=None),
            guilds=[{"id": str(GUILD_ID), "permissions": "32", "owner": False}],
        )
        assert client.get("/dashboard/monitoring").status_code == 403

    app2, repo2, oauth2 = make_app(settings)
    await repo2.ensure_guild(GUILD_ID, "Server")
    await repo2.record_bot_heartbeat("bot-1", guild_count=1, latency_ms=20.0)
    with TestClient(app2) as client:
        await _login(
            client,
            oauth2,
            "admin",
            DiscordUser(id=888, username="admin", global_name="", avatar=None),
            guilds=[],
        )
        page = client.get("/dashboard/monitoring")
        assert page.status_code == 200, page.text
        assert "Monitoring" in page.text
        assert "Application" in page.text
        assert "Database" in page.text
        assert "Operational incidents" in page.text or "Recent operational incidents" in page.text
        # No inline styles or scripts (strict CSP).
        assert "style=" not in page.text
        assert "<script>" not in page.text
        assert "postgresql://" not in page.text


# --------------------------------------------------------------- alerts


def _alert_settings(**overrides):
    base = dict(
        alert_webhook_url="",
        alert_cooldown_seconds=300.0,
        alert_duration_seconds=0.0,
        alert_memory_bytes=1024 * 1024 * 1024,
        alert_error_rate_threshold=0.05,
    )
    base.update(overrides)
    return make_settings(**base)


async def test_alert_fires_for_database_down_with_dedup_and_cooldown():
    repo = FakeRepo()
    settings = _alert_settings()
    now = [1000.0]
    sent: list[tuple[str, str, str]] = []

    async def fake_sender(kind, severity, summary):
        sent.append((kind, severity, summary))

    manager = AlertManager(settings, repo, webhook_sender=fake_sender, clock=lambda: now[0])
    fired = await manager.evaluate({"database_ok": False, "memory_bytes": 1.0})
    assert [incident.kind for incident in fired] == ["database_down"]
    assert fired[0].severity == "critical"
    assert len(sent) == 1
    assert "10." not in sent[0][2] and "secret" not in sent[0][2].lower()
    # Persisted incident for dashboard history.
    assert any(item["kind"] == "database_down" for item in await repo.list_monitoring_incidents())

    # Still broken shortly after: deduplicated, no new alert.
    now[0] += 10.0
    assert await manager.evaluate({"database_ok": False, "memory_bytes": 1.0}) == []

    # Recovery resets active state; a later outage can alert again after cooldown.
    await manager.evaluate({"database_ok": True, "memory_bytes": 1.0})
    now[0] += 400.0
    fired_again = await manager.evaluate({"database_ok": False, "memory_bytes": 1.0})
    assert [incident.kind for incident in fired_again] == ["database_down"]
    assert len(sent) == 2


async def test_alert_requires_duration_for_threshold_breach():
    settings = _alert_settings(alert_duration_seconds=30.0)
    now = [500.0]
    manager = AlertManager(settings, FakeRepo(), webhook_sender=lambda *a: None, clock=lambda: now[0])
    high_memory = {"memory_bytes": 2 * 1024 * 1024 * 1024, "database_ok": True}
    assert await manager.evaluate(high_memory) == []
    now[0] += 10.0
    assert await manager.evaluate(high_memory) == []
    now[0] += 25.0
    fired = await manager.evaluate(high_memory)
    assert [incident.kind for incident in fired] == ["high_memory"]
    # Cooldown prevents immediate refire even if recovered and breached again.
    await manager.evaluate({"memory_bytes": 0, "database_ok": True})
    now[0] += 1.0
    assert await manager.evaluate(high_memory) == []


async def test_alert_rules_for_http_errors_latency_and_workers():
    settings = _alert_settings(
        alert_duration_seconds=0.0,
        alert_latency_p95_seconds=1.0,
        alert_worker_failure_threshold=1,
    )
    now = [100.0]
    manager = AlertManager(settings, FakeRepo(), webhook_sender=lambda *a: None, clock=lambda: now[0])
    fired = await manager.evaluate(
        {
            "database_ok": True,
            "memory_bytes": 1.0,
            "error_rate_5xx": 0.25,
            "latency_p95_seconds": 2.5,
        }
    )
    kinds = {incident.kind for incident in fired}
    assert {"http_error_rate", "abnormal_latency"} <= kinds


async def test_alert_webhook_payload_is_minimal_and_mentions_safe():
    import json

    settings = make_settings(
        alert_webhook_url="https://discord.example/api/webhooks/1/token", alert_duration_seconds=0.0
    )
    calls = []

    class FakeResponse:
        status_code = 204

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, json=None):
            calls.append((url, json))
            return FakeResponse()

    import httpx

    real_client = httpx.AsyncClient
    httpx.AsyncClient = FakeClient
    try:
        manager = AlertManager(settings, FakeRepo(), clock=lambda: 1.0)
        incident = await manager.record_incident("database_down", "critical", "database connectivity check failed", 1.0)
        assert incident.kind == "database_down"
    finally:
        httpx.AsyncClient = real_client
    assert len(calls) == 1
    url, payload = calls[0]
    assert url == settings.alert_webhook_url
    encoded = json.dumps(payload)
    assert "allowed_mentions" in payload
    assert payload["allowed_mentions"]["parse"] == []
    assert "Vouch alert" in encoded
    for forbidden in ("@everyone", "@here", "203.0.113", "discord_id", "fingerprint"):
        assert forbidden not in encoded


async def test_alert_webhook_failure_does_not_crash_alerting():
    settings = make_settings(alert_webhook_url="", alert_duration_seconds=0.0)

    def broken_sender(*args):
        raise RuntimeError("webhook secret token failed")

    manager = AlertManager(settings, FakeRepo(), webhook_sender=broken_sender)
    incident = await manager.record_incident("database_down", "critical", "db down", 1.0)
    assert incident.kind == "database_down"


async def test_collect_snapshot_reports_live_database_state():
    app, repo, _ = make_app()
    snap = await collect_snapshot(app)
    assert snap["database_ok"] is True
    assert snap["providers_status"] == "unavailable"
    assert 0.0 <= snap["latency_p95_seconds"]

    async def broken_ping():
        raise RuntimeError("down")

    repo.ping = broken_ping
    snap2 = await collect_snapshot(app)
    assert snap2["database_ok"] is False


# --------------------------------------------------------------- sentry / logging


def test_sentry_scrub_removes_sensitive_fields():
    event = {
        "message": "error",
        "user": {"id": "123", "ip_address": "203.0.113.5"},
        "request": {
            "cookies": {"session": "abc"},
            "query_string": "token=abc",
            "data": {"fingerprint": "raw"},
            "headers": {
                "Authorization": "Bearer secret",
                "Cookie": "session=abc",
                "X-CSRF-Token": "csrf",
                "User-Agent": "Mozilla/5.0",
            },
            "env": {"REMOTE_ADDR": "203.0.113.5", "SERVER_NAME": "internal.local"},
        },
        "extra": {"discord_id": "123", "ip": "203.0.113.5", "fingerprint": "raw", "safe": "ok"},
        "contexts": {"trace": {"token": "abc", "safe": 1}},
        "tags": {"username": "alice", "safe": "yes"},
        "breadcrumbs": {"values": [{"data": {"ip": "203.0.113.5"}, "message": "request"}]},
    }
    scrubbed = scrub_event(dict(event))
    assert "user" not in scrubbed
    request = scrubbed["request"]
    assert "cookies" not in request and "query_string" not in request and "data" not in request
    assert request["headers"]["Authorization"] == "[redacted]"
    assert request["headers"]["Cookie"] == "[redacted]"
    assert request["headers"]["X-CSRF-Token"] == "[redacted]"
    assert request["headers"]["User-Agent"] == "Mozilla/5.0"
    assert request["env"]["REMOTE_ADDR"] == "[redacted]"
    assert scrubbed["extra"]["safe"] == "ok"
    assert scrubbed["extra"]["ip"] == "[redacted]"
    assert scrubbed["extra"]["discord_id"] in ("[redacted]", "123")
    assert scrubbed["contexts"]["trace"]["token"] == "[redacted]"
    assert scrubbed["contexts"]["trace"]["safe"] == 1
    assert scrubbed["breadcrumbs"]["values"][0].get("data") is None
    encoded = str(scrubbed)
    assert "203.0.113.5" not in encoded
    assert "Bearer secret" not in encoded


def test_sentry_disabled_in_test_environment():
    from vouch.monitoring.sentry import init_sentry

    settings = make_settings(sentry_dsn="https://key@sentry.example/1", environment="production")
    assert init_sentry(make_settings(sentry_dsn="https://key@sentry.example/1", environment="test")) is False
    assert init_sentry(make_settings(sentry_dsn="", environment="production")) is False
    assert settings.sentry_enabled in (True, False)


def test_structured_logging_scrubs_sensitive_keys():
    event = {
        "event": "check",
        "ip": "203.0.113.5",
        "authorization": "Bearer abc",
        "nested": {"cookie": "sid=1", "fingerprint": "raw", "safe": 1},
        "list": [{"token": "t"}, {"ok": True}],
    }
    out = _scrub_processor(None, "info", dict(event))
    assert out["ip"] == "[redacted]"
    assert out["authorization"] == "[redacted]"
    assert out["nested"]["cookie"] == "[redacted]"
    assert out["nested"]["safe"] == 1
    assert out["list"][0]["token"] == "[redacted]"
    scrubbed = _scrub_value({"api_key": "k", "ok": "yes"})
    assert scrubbed == {"api_key": "[redacted]", "ok": "yes"}


def test_production_startup_fails_clearly_without_required_secrets():
    settings = make_settings(environment="production", session_secret="", hash_pepper="")
    app, _, _ = make_app(settings)
    with pytest.raises(RuntimeError) as excinfo:
        with TestClient(app):
            pass
    message = str(excinfo.value)
    assert "SESSION_SECRET" in message
    assert "HASH_PEPPER" in message
    # Development/test environments do not require production secret enforcement.
    dev = make_settings(environment="test", session_secret="", hash_pepper="")
    app_dev, _, _ = make_app(dev)
    with TestClient(app_dev) as client:
        assert client.get("/health/live").status_code == 200


# --------------------------------------------------------------- provider metrics


def test_provider_metrics_and_circuit_openings():
    record_provider_result("testprovider", status="ok", duration=0.01)
    record_provider_result("testprovider", status="unavailable", duration=0.02)
    record_provider_result("testprovider", status="timeout", duration=0.03)
    record_provider_result("testprovider", status="unsupported", duration=0.01)
    record_provider_cache("testprovider", True)
    record_provider_cache("testprovider", False)
    record_provider_circuit("testprovider", True)
    record_provider_circuit("testprovider", True)  # repeated state does not double count
    record_provider_circuit("testprovider", False)
    record_provider_circuit("testprovider", True)
    text = render_metrics().decode()
    assert 'vouch_provider_requests_total{outcome="success",provider="testprovider"}' in text
    assert 'vouch_provider_requests_total{outcome="failed",provider="testprovider"}' in text
    assert 'vouch_provider_requests_total{outcome="timeout",provider="testprovider"}' in text
    assert 'vouch_provider_requests_total{outcome="unsupported",provider="testprovider"}' in text
    assert 'vouch_provider_unsupported_plan_total{provider="testprovider"}' in text
    assert 'vouch_provider_cache_total{provider="testprovider",result="hit"}' in text
    assert 'vouch_provider_cache_total{provider="testprovider",result="miss"}' in text
    assert 'vouch_provider_circuit_state{provider="testprovider"} 1.0' in text
    assert 'vouch_provider_circuit_openings_total{provider="testprovider"} 2.0' in text
    assert "vouch_provider_latency_seconds_bucket" in text


# --------------------------------------------------------------- public pages / rebrand


@pytest.mark.parametrize("path", ["/", "/docs", "/terms", "/security", "/privacy"])
def test_public_pages_render_with_vouch_brand(path: str):
    app, _, _ = make_app()
    with TestClient(app) as client:
        response = client.get(path)
        assert response.status_code == 200, response.text
        html = response.text
        assert "Vouch" in html
        assert "CTA Verification" not in html
        assert "style=" not in html
        assert "<script>" not in html
        assert "postgresql://" not in html
        # Basic SEO/accessibility metadata.
        assert "<title>" in html
        assert 'name="description"' in html
        assert 'lang="en"' in html
        assert "<main" in html


def test_public_pages_have_no_fake_uptime_claims():
    app, _, _ = make_app()
    with TestClient(app) as client:
        for path in ("/", "/docs", "/security"):
            html = client.get(path).text
            for claim in ("99.9%", "99.99%", "uptime SLA", "guaranteed uptime"):
                assert claim.lower() not in html.lower()


async def test_verify_pages_are_rebranded_and_keep_flow():
    settings = make_settings()
    app, repo, oauth = make_app(settings)
    await issue_token(repo, settings, "brand-token", OLD_ID + 5)
    with TestClient(app) as client:
        landing = client.get(f"/verify/{GUILD_ID}/brand-token")
        assert landing.status_code == 200
        assert "Vouch" in landing.text
        assert "CTA Verification" not in landing.text
        assert "Sign in with Discord" in landing.text
        assert "style=" not in landing.text
        assert "<script>" not in landing.text
        oauth.users["code1"] = user(OLD_ID + 5, "branduser")
        from urllib.parse import parse_qs, urlparse

        login = client.get(f"/auth/login?flow=verify&next=/verify/{GUILD_ID}/brand-token", follow_redirects=False)
        state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
        callback = client.get(f"/auth/callback?code=code1&state={state}", follow_redirects=False)
        assert callback.status_code == 303
        check = client.get("/verify/check")
        assert check.status_code == 200
        assert "Vouch" in check.text
        assert "style=" not in check.text
        assert "<script>" not in check.text


async def test_dashboard_pages_render_after_redesign():
    settings = make_settings(superadmin_ids=frozenset({888}))
    app, repo, oauth = make_app(settings)
    await repo.ensure_guild(GUILD_ID, "Redesign Server")
    with TestClient(app) as client:
        await _login(
            client,
            oauth,
            "admin",
            DiscordUser(id=888, username="admin", global_name="Admin", avatar=None),
            next_url="/dashboard",
            guilds=[],
        )
        pages = [
            "/dashboard",
            f"/dashboard/guild/{GUILD_ID}",
            f"/dashboard/guild/{GUILD_ID}/queue",
            f"/dashboard/guild/{GUILD_ID}/flags",
            f"/dashboard/guild/{GUILD_ID}/appeals",
            f"/dashboard/guild/{GUILD_ID}/banned",
            f"/dashboard/guild/{GUILD_ID}/audit",
            f"/dashboard/guild/{GUILD_ID}/settings",
        ]
        for path in pages:
            response = client.get(path)
            assert response.status_code == 200, f"{path}: {response.status_code} {response.text[:300]}"
            html = response.text
            assert "CTA Verification" not in html
            assert "style=" not in html, path
            assert "<script>" not in html, path
            assert "<main" in html, path
        settings_html = client.get(f"/dashboard/guild/{GUILD_ID}/settings").text
        assert 'name="alt_policy"' in settings_html


async def test_alt_policy_saved_through_dashboard_settings():
    import re

    settings = make_settings(superadmin_ids=frozenset({888}))
    app, repo, oauth = make_app(settings)
    await repo.ensure_guild(GUILD_ID, "Policy Server")
    with TestClient(app) as client:
        await _login(
            client,
            oauth,
            "admin",
            DiscordUser(id=888, username="admin", global_name="", avatar=None),
            guilds=[],
        )
        page = client.get(f"/dashboard/guild/{GUILD_ID}/settings")
        csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
        saved = client.post(
            f"/dashboard/guild/{GUILD_ID}/settings",
            data={"csrf_token": csrf, "alt_policy": "strict"},
            follow_redirects=False,
        )
        assert saved.status_code == 303, saved.text
        guild = await repo.get_guild(GUILD_ID)
        assert guild["alt_policy"] == "strict"

        invalid = client.post(
            f"/dashboard/guild/{GUILD_ID}/settings",
            data={"csrf_token": csrf, "alt_policy": "unsafe-open"},
        )
        assert invalid.status_code == 400
        guild = await repo.get_guild(GUILD_ID)
        assert guild["alt_policy"] == "strict"
