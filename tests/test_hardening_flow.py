from __future__ import annotations

import copy
import datetime as dt
import json

from fastapi.testclient import TestClient

from tests.conftest import make_settings
from tests.fakes import FakeIntel, FakeOAuth, FakeRepo
from tests.test_verify_flow import GUILD_ID, OLD_ID, issue_token, run_check, start_verification, user
from vouch.crypto import fingerprint_hash, ip_hashes, versioned_fingerprint_hash
from vouch.intel.base import (
    CLASS_PROBABLE_PROXY,
    EVIDENCE_BEHAVIORAL,
    STATUS_OK,
    STATUS_UNAVAILABLE,
    Evidence,
    ProviderResult,
)
from vouch.intel.ipqs import parse_ipqs_response
from vouch.intel.local import LocalProvider
from vouch.intel.service import IntelService
from vouch.verify_service import CheckInput, perform_check
from vouch.web.app import create_app

UTC = dt.timezone.utc
PUBLIC_IP = "8.8.8.8"


class StaticProvider:
    name = "static"
    dataset_family = "static"

    def __init__(self, result: ProviderResult, *, family: str = "static") -> None:
        self.result = result
        self.dataset_family = family

    async def lookup_result(self, ip: str, context=None) -> ProviderResult:
        return copy.deepcopy(self.result)

    async def close(self) -> None:
        return None

    def health(self):
        return {"provider": self.name, "status": "ok"}


def clean_result(**overrides) -> ProviderResult:
    base = dict(
        provider="static",
        dataset_family="static",
        status=STATUS_OK,
        vpn=False,
        proxy=False,
        tor=False,
        privacy_available=True,
        country="US",
        timezone="America/New_York",
    )
    base.update(overrides)
    return ProviderResult(**base)


def make_flow(*, intel_obj, provider_result: ProviderResult | None = None, **settings_overrides):
    repo = FakeRepo()
    oauth = FakeOAuth()
    settings = make_settings(**settings_overrides)
    if provider_result is not None:
        intel_obj = IntelService([StaticProvider(provider_result)])
    app = create_app(settings=settings, repo=repo, intel=intel_obj, oauth=oauth)
    return app, repo, oauth, settings


async def begin(app, repo, oauth, settings, *, raw="flow-token", uid=OLD_ID, username="member", avatar="abc123"):
    await issue_token(repo, settings, raw, uid)
    client = TestClient(app)
    csrf = start_verification(client, oauth, repo, settings, raw, uid, user(uid, username, avatar))
    return client, csrf


# ---------------------------------------------------------------------------
# Provider failure policy
# ---------------------------------------------------------------------------


async def test_provider_outage_enters_retry_without_accusation_or_hashes_then_recovers():
    unavailable = ProviderResult(
        provider="static",
        dataset_family="static",
        status=STATUS_UNAVAILABLE,
        error="timeout",
        privacy_available=True,
    )
    app, repo, oauth, settings = make_flow(intel_obj=None, provider_result=unavailable)
    intel_service: IntelService = app.state.intel
    provider: StaticProvider = intel_service.providers[0]
    client, csrf = await begin(app, repo, oauth, settings, raw="retry-token")

    resp = run_check(client, csrf, PUBLIC_IP, fp="retry-fp")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["status"] == "retry"
    assert data["verdict"] == "review"
    assert data["reason_code"] == "intel_unavailable"
    assert data["retryable"] is True
    assert data["enforced"] is False
    assert "VPN" not in data["message"]
    row = await repo.get_verification(data["verification_id"])
    assert row["status"] == "retry"
    assert row["ip_hash"] is None and row["subnet_hash"] is None and row["fingerprint_hash"] is None
    assert [h for h in repo.hashes if h["discord_id"] == OLD_ID] == []
    assert await repo.pending_role_grants() == []
    assert row["card"]["rejection_code"] != "prohibited_connection"
    event_types = {e["event_type"] for e in repo.log_events}
    assert "verification.failed" in event_types
    assert not ({"security.vpn_detected", "security.proxy_detected", "security.tor_detected"} & event_types)
    blob = json.dumps({"v": repo.verifications, "h": repo.hashes, "e": repo.log_events}, default=str)
    assert PUBLIC_IP not in blob
    assert not any(t.get("used_at") is None for t in repo.tokens.values())  # token consumed, not reusable

    # Same session can retry (refresh is not a bypass: it cannot reuse a prohibited
    # decision, but a temporary retry may complete once intelligence is available).
    provider.result = clean_result()
    resp2 = run_check(client, csrf, PUBLIC_IP, fp="retry-fp")
    assert resp2.status_code == 200, resp2.text
    data2 = resp2.json()
    assert data2["status"] == "approved"
    assert data2["reason_code"] == "approved"
    row2 = await repo.get_verification(data2["verification_id"])
    assert row2["status"] == "approved"
    stored = [h for h in repo.hashes if h["discord_id"] == OLD_ID]
    assert {h["kind"] for h in stored} == {"ip", "subnet", "fingerprint"}
    assert [g["discord_id"] for g in await repo.pending_role_grants()] == [OLD_ID]


async def test_intel_failure_policies_review_and_block_never_grant_role():
    for policy, expected_status in (("review", "review"), ("block", "blocked")):
        unavailable = ProviderResult(
            provider="static",
            dataset_family="static",
            status=STATUS_UNAVAILABLE,
            error="outage",
            privacy_available=True,
        )
        app, repo, oauth, settings = make_flow(
            intel_obj=None,
            provider_result=unavailable,
            intel_failure_policy=policy,
        )
        client, csrf = await begin(app, repo, oauth, settings, raw=f"policy-{policy}")
        resp = run_check(client, csrf, PUBLIC_IP, fp="policy-fp")
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["status"] == expected_status
        assert data["reason_code"] == "intel_unavailable"
        assert data["retryable"] is False
        assert "VPN" not in data["message"]
        row = await repo.get_verification(data["verification_id"])
        assert row["ip_hash"] is None and row["subnet_hash"] is None and row["fingerprint_hash"] is None
        assert [h for h in repo.hashes if h["discord_id"] == OLD_ID] == []
        assert await repo.pending_role_grants() == []


async def test_unknown_or_missing_privacy_fields_never_approved():
    unknown = ProviderResult(
        provider="static",
        dataset_family="static",
        status=STATUS_OK,
        privacy_available=False,
    )
    app, repo, oauth, settings = make_flow(intel_obj=None, provider_result=unknown)
    client, csrf = await begin(app, repo, oauth, settings, raw="unknown-token")
    data = run_check(client, csrf, PUBLIC_IP, fp="unknown-fp").json()
    assert data["status"] == "retry"
    assert data["reason_code"] == "intel_unavailable"
    assert await repo.pending_role_grants() == []


# ---------------------------------------------------------------------------
# Mandatory prohibited-connection enforcement
# ---------------------------------------------------------------------------


async def test_zero_weights_and_exemption_cannot_override_confirmed_vpn():
    app, repo, oauth, settings = make_flow(
        intel_obj=None,
        provider_result=clean_result(vpn=True),
        intel_failure_policy="block",
    )
    await repo.ensure_guild(GUILD_ID, "Test Server")
    await repo.update_guild(GUILD_ID, {"weights": {"ip_vpn": 0, "ip_proxy": 0, "ip_tor": 0}})
    await issue_token(repo, settings, "vpn-zero-token", OLD_ID)
    await repo.add_exemption(GUILD_ID, OLD_ID, "member", "trusted member", created_by=None)
    client = TestClient(app)
    csrf = start_verification(client, oauth, repo, settings, "vpn-zero-token", OLD_ID, user(OLD_ID, "member"))

    resp = run_check(client, csrf, PUBLIC_IP, fp="vpn-zero-fp")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["status"] == "blocked"
    assert data["verdict"] == "block"
    assert data["reason_code"] == "prohibited_connection"
    assert data["enforced"] is True
    assert data["retryable"] is False
    row = await repo.get_verification(data["verification_id"])
    assert row["status"] == "blocked" and row["enforced"] is True
    assert row["ip_hash"] is None and row["subnet_hash"] is None and row["fingerprint_hash"] is None
    assert [h for h in repo.hashes if h["discord_id"] == OLD_ID] == []
    assert await repo.pending_role_grants() == []
    assert any(e["event_type"] == "security.vpn_detected" for e in repo.log_events)
    # All live links for this member are invalidated.
    assert all(t["used_at"] is not None for t in repo.tokens.values())


async def test_conflicting_providers_still_reject_confirmed_vpn():
    vpn_provider = StaticProvider(clean_result(provider="p1", dataset_family="p1", vpn=True), family="p1")
    clean_provider = StaticProvider(clean_result(provider="p2", dataset_family="p2", vpn=False), family="p2")
    intel_obj = IntelService([vpn_provider, clean_provider])
    app, repo, oauth, settings = make_flow(intel_obj=intel_obj)
    client, csrf = await begin(app, repo, oauth, settings, raw="conflict-token")
    data = run_check(client, csrf, PUBLIC_IP, fp="conflict-fp").json()
    assert data["status"] == "blocked"
    assert data["reason_code"] == "prohibited_connection"
    assert data["enforced"] is True
    assert [h for h in repo.hashes if h["discord_id"] == OLD_ID] == []
    assert await repo.pending_role_grants() == []


async def test_prohibited_connection_cannot_be_reused_or_refreshed(client, settings, repo, intel, oauth):
    raw = "refresh-vpn-token"
    await issue_token(repo, settings, raw, OLD_ID)
    csrf = start_verification(client, oauth, repo, settings, raw, OLD_ID)
    ip = "45.33.32.156"
    intel.flags_by_ip[ip] = {"tor"}
    first = run_check(client, csrf, ip, fp="tor-fp").json()
    assert first["status"] == "blocked" and first["reason_code"] == "prohibited_connection"

    # Turn off the flag and try again in the same session: stored decision holds.
    intel.flags_by_ip[ip] = set()
    second = run_check(client, csrf, ip, fp="tor-fp").json()
    assert second["status"] == "blocked"
    assert second["reason_code"] == "prohibited_connection"
    assert second["verification_id"] == first["verification_id"]
    # Landing page now reports the link as used, not reusable.
    landing = client.get(f"/verify/{GUILD_ID}/{raw}")
    assert landing.status_code == 200
    assert "already used" in landing.text.lower()
    assert [h for h in repo.hashes if h["discord_id"] == OLD_ID] == []
    assert await repo.pending_role_grants() == []


async def test_high_fraud_score_only_is_review_not_vpn_rejection():
    risky = parse_ipqs_response(
        {
            "success": True,
            "vpn": False,
            "proxy": False,
            "tor": False,
            "fraud_score": 99,
            "recent_abuse": True,
            "bot_status": True,
        }
    )
    app, repo, oauth, settings = make_flow(intel_obj=None, provider_result=risky)
    client, csrf = await begin(app, repo, oauth, settings, raw="fraud-token")
    resp = run_check(client, csrf, PUBLIC_IP, fp="fraud-fp")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["status"] == "review"
    assert data["reason_code"] == "review"
    assert data["enforced"] is False
    assert "prohibited" not in data["reason_code"]
    assert "VPN" not in data["message"]
    row = await repo.get_verification(data["verification_id"])
    assert row["rejection_code"] == ""
    assert "vpn" not in row["card"]["ip_flags"]
    assert not any(e["event_type"] == "security.vpn_detected" for e in repo.log_events)
    assert await repo.pending_role_grants() == []


async def test_free_geo_proxy_hint_is_advisory_not_a_review_hold():
    hint = ProviderResult(
        provider="local",
        dataset_family="local",
        status=STATUS_OK,
        privacy_available=False,
        evidence=[
            Evidence(
                category=CLASS_PROBABLE_PROXY,
                source="ip-api",
                provider_family="ip-api:free",
                confidence=0.5,
                reliability=0.5,
                evidence_type=EVIDENCE_BEHAVIORAL,
                detail="ip-api free proxy hint",
            )
        ],
    )
    app, repo, oauth, settings = make_flow(intel_obj=None, provider_result=hint)
    client, csrf = await begin(app, repo, oauth, settings, raw="free-hint-token")
    data = run_check(client, csrf, PUBLIC_IP, fp="free-hint-fp").json()
    assert data["status"] == "approved", data
    assert data["reason_code"] == "approved"
    assert data["points"] == 0
    assert data["clean_pct"] == 100
    assert data["checks"] == []
    assert [g["discord_id"] for g in await repo.pending_role_grants()] == [OLD_ID]


async def test_local_only_deployment_approves_instead_of_retry():
    provider = LocalProvider(enable_free_geo=False)
    app, repo, oauth, settings = make_flow(intel_obj=IntelService([provider]))
    client, csrf = await begin(app, repo, oauth, settings, raw="local-only-token")
    data = run_check(client, csrf, PUBLIC_IP, fp="local-only-fp").json()
    assert data["status"] == "approved", data
    assert data["reason_code"] == "approved"
    row = await repo.get_verification(data["verification_id"])
    assert row["status"] == "approved"
    assert [g["discord_id"] for g in await repo.pending_role_grants()] == [OLD_ID]


async def test_unsupported_privacy_plan_falls_back_to_local_only():
    from vouch.intel.base import STATUS_UNSUPPORTED

    unsupported = ProviderResult(
        provider="ipinfo",
        dataset_family="ipinfo",
        status=STATUS_UNSUPPORTED,
        error="privacy fields not included",
        privacy_available=False,
    )
    intel_obj = IntelService(
        [
            LocalProvider(enable_free_geo=False),
            StaticProvider(unsupported, family="ipinfo"),
        ]
    )
    app, repo, oauth, settings = make_flow(intel_obj=intel_obj)
    client, csrf = await begin(app, repo, oauth, settings, raw="unsupported-plan-token")
    data = run_check(client, csrf, PUBLIC_IP, fp="unsupported-plan-fp").json()
    assert data["status"] == "approved", data
    assert data["reason_code"] == "approved"


async def test_unsupported_plan_with_outage_still_retries():
    from vouch.intel.base import STATUS_UNSUPPORTED

    unsupported = ProviderResult(
        provider="ipinfo",
        dataset_family="ipinfo",
        status=STATUS_UNSUPPORTED,
        error="privacy fields not included",
        privacy_available=False,
    )
    unavailable = ProviderResult(
        provider="ipqs",
        dataset_family="ipqs",
        status=STATUS_UNAVAILABLE,
        error="timeout",
        privacy_available=True,
    )
    intel_obj = IntelService(
        [
            LocalProvider(enable_free_geo=False),
            StaticProvider(unsupported, family="ipinfo"),
            StaticProvider(unavailable, family="ipqs"),
        ]
    )
    app, repo, oauth, settings = make_flow(intel_obj=intel_obj)
    client, csrf = await begin(app, repo, oauth, settings, raw="mixed-plan-token")
    data = run_check(client, csrf, PUBLIC_IP, fp="mixed-plan-fp").json()
    assert data["status"] == "retry", data
    assert data["reason_code"] == "intel_unavailable"


async def test_local_tor_dataset_full_flow_rejects_without_hashes(tmp_path):
    lines = ["8.8.8.8"]
    for i in range(600):
        lines.append(f"11.{i // 250 + 1}.{i % 250 + 1}.5")
    cache_dir = tmp_path / "intel-cache"
    cache_dir.mkdir()
    (cache_dir / "tor_exits.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    meta = {"name": "tor", "last_success": dt.datetime.now(UTC).isoformat(timespec="seconds")}
    (cache_dir / "tor.meta.json").write_text(json.dumps(meta), encoding="utf-8")

    provider = LocalProvider(enable_free_geo=False, cache_dir=str(cache_dir))
    intel_obj = IntelService([provider])
    app, repo, oauth, settings = make_flow(intel_obj=intel_obj)
    client, csrf = await begin(app, repo, oauth, settings, raw="local-tor-token")
    data = run_check(client, csrf, PUBLIC_IP, fp="local-tor-fp").json()
    assert data["status"] == "blocked"
    assert data["reason_code"] == "prohibited_connection"
    assert data["enforced"] is True
    assert "Tor" in data["message"]
    row = await repo.get_verification(data["verification_id"])
    assert row["ip_hash"] is None and row["subnet_hash"] is None and row["fingerprint_hash"] is None
    assert [h for h in repo.hashes if h["discord_id"] == OLD_ID] == []
    assert await repo.pending_role_grants() == []
    assert any(e["event_type"] == "security.tor_detected" for e in repo.log_events)


# ---------------------------------------------------------------------------
# Network / alt-detection behavior in the real verification flow
# ---------------------------------------------------------------------------


async def test_mobile_carrier_shared_ip_never_creates_alt_match():
    mobile = clean_result(mobile_carrier=True)
    app, repo, oauth, settings = make_flow(intel_obj=None, provider_result=mobile)
    await repo.ensure_guild(GUILD_ID, "Test Server")
    await issue_token(repo, settings, "mobile-token", OLD_ID)
    ip_hash, subnet_hash = ip_hashes(settings.hash_pepper, PUBLIC_IP)
    await repo.upsert_hashes(
        GUILD_ID,
        777,
        "banneduser",
        "00000000-0000-0000-0000-000000000777",
        {"ip": ip_hash, "subnet": subnet_hash},
        "banned",
        dt.datetime.now(UTC) + dt.timedelta(days=90),
    )
    client = TestClient(app)
    csrf = start_verification(client, oauth, repo, settings, "mobile-token", OLD_ID, user(OLD_ID, "newmobile"))
    data = run_check(client, csrf, PUBLIC_IP, fp="mobile-fp").json()
    assert data["status"] == "approved"
    assert data["checks"] == []
    assert not any(c["key"] in ("ip_match_banned", "subnet_match_banned", "ip_match_verified") for c in data["checks"])
    assert [g["discord_id"] for g in await repo.pending_role_grants()] == [OLD_ID]


async def test_weak_network_only_block_is_downgraded_to_review():
    app, repo, oauth, settings = make_flow(intel_obj=None, provider_result=clean_result())
    await repo.ensure_guild(GUILD_ID, "Test Server")
    await issue_token(repo, settings, "weaknet-token", OLD_ID)
    ip_hash, subnet_hash = ip_hashes(settings.hash_pepper, PUBLIC_IP)
    await repo.upsert_hashes(
        GUILD_ID,
        778,
        "oldbanned",
        "00000000-0000-0000-0000-000000000778",
        {"ip": ip_hash, "subnet": subnet_hash},
        "banned",
        dt.datetime.now(UTC) + dt.timedelta(days=90),
    )
    client = TestClient(app)
    csrf = start_verification(client, oauth, repo, settings, "weaknet-token", OLD_ID, user(OLD_ID, "unrelatedname"))
    data = run_check(client, csrf, PUBLIC_IP, fp="unrelated-device").json()
    assert data["status"] == "review"
    assert data["verdict"] == "review"
    fired = {c["key"] for c in data["checks"]}
    assert {"ip_match_banned", "subnet_match_banned"} <= fired
    assert await repo.pending_role_grants() == []
    row = await repo.get_verification(data["verification_id"])
    assert row["status"] == "review"
    assert any(link["discord_id"] == 778 for link in row["card"]["linked_accounts"])


# ---------------------------------------------------------------------------
# Privacy: pepper rotation, fingerprint versioning, raw data never stored
# ---------------------------------------------------------------------------


async def test_pepper_rotation_matches_old_hashes_and_versioned_fingerprint_is_stored():
    old_pepper = "old-pepper-value-for-tests-1234567890"
    new_pepper = "new-pepper-value-for-tests-0987654321"
    app, repo, oauth, settings = make_flow(
        intel_obj=FakeIntel(),
        hash_pepper=new_pepper,
        hash_pepper_previous=old_pepper,
    )
    await repo.ensure_guild(GUILD_ID, "Test Server")
    await issue_token(repo, settings, "rotation-token", OLD_ID)
    fp = "rotating-browser-fp"
    old_ip, old_subnet = ip_hashes(old_pepper, PUBLIC_IP)
    old_fp = fingerprint_hash(old_pepper, fp)
    await repo.upsert_hashes(
        GUILD_ID,
        880,
        "oldmember",
        "00000000-0000-0000-0000-000000000880",
        {"ip": old_ip, "subnet": old_subnet, "fingerprint": old_fp},
        "verified",
        dt.datetime.now(UTC) + dt.timedelta(days=90),
    )
    client = TestClient(app)
    csrf = start_verification(client, oauth, repo, settings, "rotation-token", OLD_ID, user(OLD_ID, "newmember2"))
    resp = client.post(
        "/api/verify/check",
        json={
            "fingerprint": fp,
            "device_fingerprint": "stable-dev",
            "timezone": "America/New_York",
            "fingerprint_version": "2",
        },
        headers={"X-CSRF-Token": csrf, "X-Forwarded-For": PUBLIC_IP},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    # Old-pepper hashes still match during rotation, so this is linked and held.
    assert data["status"] == "review"
    fired = {c["key"] for c in data["checks"]}
    assert {"ip_match_verified", "subnet_match_verified", "fingerprint_match_verified"} <= fired

    stored_rows = [h for h in repo.hashes if h["discord_id"] == OLD_ID]
    fp_values = {h["hash"] for h in stored_rows if h["kind"] == "fingerprint"}
    versioned = versioned_fingerprint_hash(new_pepper, fp, "2")
    assert versioned in fp_values
    assert fingerprint_hash(new_pepper, fp) in fp_values
    assert old_fp not in fp_values  # new writes never use the old pepper
    blob = json.dumps({"v": repo.verifications, "h": repo.hashes}, default=str)
    assert PUBLIC_IP not in blob and fp not in blob and old_pepper not in blob and new_pepper not in blob


async def test_direct_invalid_input_check_stores_no_hashes_or_role():
    repo = FakeRepo()
    settings = make_settings()
    await repo.ensure_guild(GUILD_ID, "Test Server")
    guild = await repo.get_guild(GUILD_ID)
    verification = await repo.create_verification(GUILD_ID, OLD_ID, "member", "", None, "unknown", None, 30)
    outcome = await perform_check(
        repo=repo,
        settings=settings,
        intel=IntelService([StaticProvider(clean_result())]),
        verification=verification,
        guild=guild,
        user={"id": OLD_ID, "username": "member", "global_name": "", "avatar": "abc"},
        inp=CheckInput(raw_ip="not-an-ip", fingerprint="fp", browser_timezone="UTC"),
        claimed_attempt=1,
    )
    assert outcome.status == "blocked"
    assert outcome.reason_code == "invalid_input"
    assert outcome.retryable is False
    row = await repo.get_verification(verification["id"])
    assert row["ip_hash"] is None and row["subnet_hash"] is None and row["fingerprint_hash"] is None
    assert repo.hashes == []
    assert await repo.pending_role_grants() == []
    assert not any(e["event_type"] == "security.vpn_detected" for e in repo.log_events)
