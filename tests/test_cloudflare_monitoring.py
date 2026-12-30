"""Cloudflare security-event monitoring, metrics and free-plan rule builders."""

from __future__ import annotations

import datetime as dt

import httpx
import pytest

from tests.conftest import make_settings
from vouch.cloudflare.events import CloudflareEventsMonitor, parse_action_counts
from vouch.cloudflare.rules import (
    RATE_LIMIT_REF,
    build_custom_rules,
    build_rate_limit_rule,
    merge_vouch_rules,
    remove_vouch_rules,
)
from vouch.monitoring.metrics import render_metrics

UTC = dt.timezone.utc
ZONE_ID = "a" * 32


def _graphql_payload(groups=None, *, errors=None):
    if errors is not None:
        return {"data": None, "errors": errors}
    return {
        "data": {
            "viewer": {
                "zones": [
                    {
                        "firewallEventsAdaptiveGroups": groups
                        if groups is not None
                        else [
                            {"count": 3, "dimensions": {"action": "block"}},
                            {"count": 1, "dimensions": {"action": "managed_challenge"}},
                        ]
                    }
                ]
            }
        }
    }


def test_parse_action_counts_validates_and_aggregates():
    payload = _graphql_payload(
        [
            {"count": 2, "dimensions": {"action": "block"}},
            {"count": 5, "dimensions": {"action": "block"}},
            {"count": 1, "dimensions": {"action": "Bad Action!"}},
            {"count": 0, "dimensions": {"action": "log"}},
        ]
    )
    assert parse_action_counts(payload) == {"block": 7, "other": 1}
    for bad in (None, [], {"errors": [{"message": "nope"}]}, {"data": {"viewer": {"zones": []}}}):
        with pytest.raises(ValueError):
            parse_action_counts(bad)


def _events_settings(**overrides):
    base = dict(
        cloudflare_security_events_enabled=True,
        cloudflare_api_token="cf-test-token",
        cloudflare_zone_id=ZONE_ID,
        cloudflare_events_interval_seconds=300,
        cloudflare_events_lookback_seconds=300,
    )
    base.update(overrides)
    return make_settings(**base)


async def test_security_events_poll_records_action_metrics_without_raw_data():
    settings = _events_settings()
    monitor = CloudflareEventsMonitor(settings)
    seen: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url == "https://api.cloudflare.com/client/v4/graphql"
        assert request.headers["authorization"] == "Bearer cf-test-token"
        payload = __import__("json").loads(request.content)
        seen["variables"] = payload["variables"]
        seen["query"] = payload["query"]
        return httpx.Response(200, json=_graphql_payload())

    now = dt.datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        counts = await monitor.run_once(client=client, now=now)
    assert counts == {"block": 3, "managed_challenge": 1}
    assert monitor.last_success_at == now
    assert seen["variables"]["zoneTag"] == ZONE_ID
    assert seen["variables"]["start"].endswith("Z") and seen["variables"]["end"].endswith("Z")
    # Query asks only for aggregate action counts, never paths or addresses.
    query = str(seen["query"])
    assert "firewallEventsAdaptiveGroups" in query
    assert "action" in query
    assert "clientIP" not in query and "clientRequestPath" not in query
    metrics = render_metrics().decode()
    assert 'vouch_cloudflare_security_events_total{action="block"}' in metrics
    assert 'vouch_cloudflare_security_events_total{action="managed_challenge"}' in metrics
    assert "cf-test-token" not in metrics


async def test_security_events_poll_failure_is_bounded_and_silent():
    settings = _events_settings()
    monitor = CloudflareEventsMonitor(settings)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"errors": [{"message": "boom"}]})

    before = render_metrics().decode().count("vouch_cloudflare_security_events_poll_failures_total")
    now = dt.datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await monitor.run_once(client=client, now=now) is None
    assert monitor.last_success_at is None
    metrics = render_metrics().decode()
    assert metrics.count("vouch_cloudflare_security_events_poll_failures_total") >= before
    assert "cf-test-token" not in metrics


async def test_security_events_disabled_does_not_poll():
    monitor = CloudflareEventsMonitor(make_settings())

    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("disabled monitor must not call the API")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await monitor.run_once(client=client) is None


def test_free_plan_rule_builders_are_specific_and_non_conflicting():
    enforced = build_custom_rules()
    staging = build_custom_rules(staging=True)
    assert len(enforced) == 5
    assert [rule["ref"] for rule in enforced] == [
        "vouch_sensitive_files",
        "vouch_sqli_patterns",
        "vouch_xss_patterns",
        "vouch_malformed_requests",
        "vouch_scanner_user_agents",
    ]
    assert all(rule["ref"].startswith("vouch_") for rule in enforced)
    assert all(rule["expression"] for rule in enforced)
    assert {rule["action"] for rule in enforced} <= {"block", "managed_challenge"}
    assert all(rule["action"] == "log" for rule in staging)

    # The sensitive-file pattern must not target real Vouch routes.
    sensitive_expr = enforced[0]["expression"]
    assert "verify" not in sensitive_expr
    assert "dashboard" not in sensitive_expr
    assert "auth" not in sensitive_expr

    rate = build_rate_limit_rule()
    assert rate["ref"] == RATE_LIMIT_REF
    for route in ("/auth/login", "/auth/callback", "/appeal", "/api/verify/check"):
        assert route in rate["expression"]
    assert rate["ratelimit"] == {
        "characteristics": ["ip.src"],
        "period": 60,
        "requests_per_period": 40,
        "mitigation_timeout": 60,
    }
    assert rate["action"] == "managed_challenge"


def test_merge_rules_preserves_existing_and_is_idempotent():
    existing = [
        {
            "id": "abc",
            "ref": "legacy-rule",
            "expression": 'http.host eq "other.example"',
            "action": "block",
            "enabled": False,
        },
        {"id": "def", "ref": "vouch_sqli_patterns", "expression": "old", "action": "log", "enabled": True},
    ]
    first = merge_vouch_rules(existing, build_custom_rules())
    assert len(first) == 6
    assert first[0] == {
        "ref": "legacy-rule",
        "expression": 'http.host eq "other.example"',
        "action": "block",
        "enabled": False,
    }
    assert [rule["ref"] for rule in first].count("vouch_sqli_patterns") == 1
    second = merge_vouch_rules(first, build_custom_rules())
    assert second == first
    removed = remove_vouch_rules(first)
    assert removed == [first[0]]
