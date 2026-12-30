from __future__ import annotations

import asyncio
import datetime as dt
import json

import pytest
from fastapi.testclient import TestClient

from tests.conftest import make_settings
from tests.fakes import FakeIntel, FakeOAuth, FakeRepo
from tests.test_verify_flow import GUILD_ID, OLD_ID, issue_token, start_verification, user
from vouch.anti_alt.fingerprint import build_fingerprint_observation, parse_fingerprint_payload
from vouch.anti_alt.models import NetworkObservation
from vouch.crypto import fingerprint_hash, ip_hashes
from vouch.intel.base import STATUS_UNAVAILABLE, ProviderResult
from vouch.intel.service import IntelService
from vouch.web.app import create_app

UTC = dt.timezone.utc
UA_IPHONE = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1"
)
UA_DESKTOP = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) " "Chrome/126.0.0.0 Safari/537.36"


class UnavailableProvider:
    name = "unavailable"
    dataset_family = "unavailable"

    async def lookup_result(self, ip: str, context=None) -> ProviderResult:
        return ProviderResult(
            provider="unavailable",
            dataset_family="unavailable",
            status=STATUS_UNAVAILABLE,
            error="provider outage",
            privacy_available=True,
        )

    async def close(self) -> None:
        return None

    def health(self):
        return {"provider": self.name, "status": "unavailable"}


def iphone_payload(**overrides):
    payload = {
        "version": "3",
        "browser": {"platform": "iPhone", "languages": ["en-US"], "timezone": "America/New_York"},
        "device": {
            "screen": "390x844",
            "pixel_ratio": 3,
            "color_depth": 32,
            "hardware_concurrency": 6,
            "device_memory": 0,
            "max_touch_points": 5,
            "orientation": "portrait",
        },
        "rendering": {
            "canvas_hash": "a" * 64,
            "webgl_hash": "b" * 64,
            "webgl_renderer": "Apple GPU",
            "canvas_available": True,
            "webgl_available": True,
        },
        "session": {
            "viewport": "390x664",
            "timezone": "America/New_York",
            "languages": ["en-US"],
            "touch_points": 5,
        },
        "privacy": {"protections": ["safari"]},
        "automation": {"webdriver": False, "headless": False},
    }
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(payload.get(key), dict):
            payload[key] = {**payload[key], **value}
        else:
            payload[key] = value
    return payload


def desktop_payload(**overrides):
    payload = {
        "version": "3",
        "browser": {"platform": "Linux x86_64", "languages": ["xx-rare"], "timezone": "Asia/Kathmandu"},
        "device": {
            "screen": "1512x982",
            "pixel_ratio": 1.25,
            "color_depth": 30,
            "hardware_concurrency": 10,
            "device_memory": 32,
            "max_touch_points": 7,
            "orientation": "landscape",
        },
        "rendering": {
            "canvas_hash": "c" * 64,
            "webgl_hash": "d" * 64,
            "webgl_renderer": "Unusual GPU 9000",
            "canvas_available": True,
            "webgl_available": True,
        },
        "session": {
            "viewport": "1512x900",
            "timezone": "Asia/Kathmandu",
            "languages": ["xx-rare"],
            "touch_points": 7,
        },
        "privacy": {"protections": []},
        "automation": {"webdriver": False, "headless": False},
    }
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(payload.get(key), dict):
            payload[key] = {**payload[key], **value}
        else:
            payload[key] = value
    return payload


def run_structured_check(client, csrf, ip, payload, *, ua, fp="legacy-fp", version="3"):
    return client.post(
        "/api/verify/check",
        json={
            "fingerprint": fp,
            "device_fingerprint": "legacy-device",
            "timezone": "America/New_York",
            "fingerprint_version": version,
            "fingerprint_data": payload,
        },
        headers={
            "X-CSRF-Token": csrf,
            "X-Forwarded-For": ip,
            "User-Agent": ua,
        },
    )


async def seed_observation(
    repo: FakeRepo,
    settings,
    *,
    discord_id: int,
    payload,
    ua: str,
    ip: str,
    observed_at: dt.datetime | None = None,
    expires_at: dt.datetime | None = None,
    version: str = "3",
    banned: bool = True,
):
    now = dt.datetime.now(UTC)
    observed = observed_at or (now - dt.timedelta(hours=1))
    expires = expires_at or (now + dt.timedelta(days=90))
    parsed = parse_fingerprint_payload(payload, user_agent=ua, fingerprint_version=version)
    observation = build_fingerprint_observation(
        settings.hash_pepper,
        parsed,
        discord_id=discord_id,
        observed_at=observed,
        expires_at=expires,
    )
    ip_hash, subnet_hash = ip_hashes(settings.hash_pepper, ip)
    network = NetworkObservation(
        discord_id=discord_id,
        ip_hash=ip_hash,
        subnet_hash=subnet_hash,
        network_type="",
        observed_at=observed,
        expires_at=expires,
    )
    await repo.record_anti_alt_result(
        guild_id=GUILD_ID,
        discord_id=discord_id,
        verification_id=None,
        fingerprint_observation=observation,
        network_observation=network,
        relationships=[],
        decision="LOW_RISK",
        correlation_confidence=0.0,
        account_risk=0,
        evidence=[],
        now=now,
    )
    if banned:
        await repo.add_banned_account(GUILD_ID, discord_id, "bannedalt", "", "alt", None)
    return observation


async def begin(app, repo, oauth, settings, *, raw, uid, username="member", avatar="abc123"):
    await issue_token(repo, settings, raw, uid)
    client = TestClient(app)
    csrf = start_verification(client, oauth, repo, settings, raw, uid, user(uid, username, avatar))
    return client, csrf


async def test_v3_unrelated_iphones_with_identical_signals_are_not_strong_or_blocked():
    settings = make_settings()
    repo = FakeRepo()
    oauth = FakeOAuth()
    app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)

    client1, csrf1 = await begin(app, repo, oauth, settings, raw="iphone-a", uid=OLD_ID + 50, username="iphonea")
    first = run_structured_check(client1, csrf1, "8.8.8.8", iphone_payload(), ua=UA_IPHONE)
    assert first.status_code == 200, first.text
    assert first.json()["status"] == "approved"

    client2, csrf2 = await begin(app, repo, oauth, settings, raw="iphone-b", uid=OLD_ID + 51, username="iphoneb")
    second = run_structured_check(client2, csrf2, "1.1.1.1", iphone_payload(), ua=UA_IPHONE)
    assert second.status_code == 200, second.text
    data = second.json()
    assert data["status"] == "approved"
    assert data["verdict"] == "pass"
    row = await repo.get_verification(data["verification_id"])
    assert row["alt_decision"] == "LOW_RISK"
    assert await repo.pending_role_grants()  # both approved, no alt block

    # Observations are stored as digests only; raw signals never appear.
    assert len(repo.fingerprint_observations) == 2
    blob = json.dumps(
        {
            "obs": repo.fingerprint_observations,
            "net": repo.network_observations,
            "evidence": repo.verification_evidence,
            "v": repo.verifications,
            "h": repo.hashes,
        },
        default=str,
    )
    for raw_value in ("390x844", UA_IPHONE, "a" * 64, "8.8.8.8", "1.1.1.1"):
        assert raw_value not in blob
    # Structured v3 fingerprints are not placed in the exact legacy hash index.
    assert [h for h in repo.hashes if h["kind"] == "fingerprint"] == []


async def test_v3_clean_same_device_different_ip_is_approved_not_reviewed():
    settings = make_settings()
    repo = FakeRepo()
    oauth = FakeOAuth()
    app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)

    client1, csrf1 = await begin(app, repo, oauth, settings, raw="device-a", uid=OLD_ID + 60, username="devicea")
    first = run_structured_check(client1, csrf1, "8.8.8.8", desktop_payload(), ua=UA_DESKTOP)
    assert first.json()["status"] == "approved"

    client2, csrf2 = await begin(app, repo, oauth, settings, raw="device-b", uid=OLD_ID + 61, username="deviceb")
    second = run_structured_check(client2, csrf2, "1.1.1.1", desktop_payload(), ua=UA_DESKTOP)
    assert second.status_code == 200, second.text
    data = second.json()
    assert data["status"] == "approved"
    assert data["verdict"] == "pass"
    assert data["retryable"] is False
    # A clean score is approved even when the engine records correlation-only
    # device evidence. The evidence is still stored for moderators and audit,
    # and the card is not shown as 100% clean because correlation exists.
    assert 0 < data["clean_pct"] < 100
    assert data["checks"] == []
    assert data["review_reason"] == ""
    row = await repo.get_verification(data["verification_id"])
    assert row["alt_decision"] == "HIGH_RISK"
    assert row["alt_confidence"] > 0
    assert row["alt_risk"] > 0
    assert any(e["evidence_type"] == "device_signal_similarity" for e in row["alt_evidence"])
    assert sorted(g["discord_id"] for g in await repo.pending_role_grants()) == [OLD_ID + 60, OLD_ID + 61]
    assert any(r["discord_id"] == OLD_ID + 61 for r in repo.account_relationships)

    # A refresh returns the stored approval without a hold reason.
    repeat = run_structured_check(client2, csrf2, "1.1.1.1", desktop_payload(), ua=UA_DESKTOP)
    assert repeat.status_code == 200
    repeat_data = repeat.json()
    assert repeat_data["status"] == "approved"
    assert repeat_data["review_reason"] == ""
    assert repeat_data["clean_pct"] == data["clean_pct"]


async def test_v3_strong_independent_evidence_blocks_even_without_provider():
    settings = make_settings(intel_failure_policy="retry")
    repo = FakeRepo()
    oauth = FakeOAuth()
    intel = IntelService([UnavailableProvider()])
    app = create_app(settings=settings, repo=repo, intel=intel, oauth=oauth)

    banned_id = OLD_ID + 900
    await seed_observation(
        repo,
        settings,
        discord_id=banned_id,
        payload=desktop_payload(),
        ua=UA_DESKTOP,
        ip="8.8.8.8",
    )

    client, csrf = await begin(app, repo, oauth, settings, raw="strong-alt", uid=OLD_ID + 70, username="newalt")
    resp = run_structured_check(client, csrf, "8.8.8.8", desktop_payload(), ua=UA_DESKTOP)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["status"] == "blocked"
    assert data["verdict"] == "block"
    assert data["reason_code"] == "blocked"
    assert data["retryable"] is False
    assert data["enforced"] is False
    assert data["clean_pct"] == 0
    assert "VPN" not in data["message"]
    row = await repo.get_verification(data["verification_id"])
    assert row["status"] == "blocked"
    assert row["clean_pct"] == 0
    assert row["card"]["clean_pct"] == 0
    assert row["alt_decision"] == "STRONG_ALT_EVIDENCE"
    # Refreshing the decided result keeps 0% clean, not 100%.
    repeat = run_structured_check(client, csrf, "8.8.8.8", desktop_payload(), ua=UA_DESKTOP)
    assert repeat.json()["clean_pct"] == 0
    assert any(
        e["evidence_type"] == "device_signal_similarity" and e["related_account_id"] == banned_id
        for e in row["alt_evidence"]
    )
    assert any(
        e["evidence_type"] == "network_exact_shared" and e["related_account_id"] == banned_id
        for e in row["alt_evidence"]
    )
    assert row["ip_hash"] is None and row["subnet_hash"] is None and row["fingerprint_hash"] is None
    assert [h for h in repo.hashes if h["discord_id"] == OLD_ID + 70] == []
    assert await repo.pending_role_grants() == []
    assert any(
        e["verification_id"] == str(data["verification_id"]) and e["decision"] == "STRONG_ALT_EVIDENCE"
        for e in repo.verification_evidence
    )
    # The core decision is provider-independent: no provider result was needed.
    assert not any(event["event_type"] == "security.vpn_detected" for event in repo.log_events)


async def test_v3_manipulated_signals_are_manual_review_not_auto_block():
    settings = make_settings()
    repo = FakeRepo()
    oauth = FakeOAuth()
    app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)

    banned_id = OLD_ID + 901
    await seed_observation(
        repo,
        settings,
        discord_id=banned_id,
        payload=desktop_payload(),
        ua=UA_DESKTOP,
        ip="8.8.4.4",
    )

    manipulated = desktop_payload(automation={"webdriver": True, "headless": True})
    client, csrf = await begin(app, repo, oauth, settings, raw="manipulated", uid=OLD_ID + 71, username="manip")
    data = run_structured_check(client, csrf, "1.1.1.1", manipulated, ua=UA_DESKTOP).json()
    assert data["status"] == "review"
    row = await repo.get_verification(data["verification_id"])
    assert row["alt_decision"] == "MANUAL_REVIEW"
    assert any(e["evidence_type"] == "manipulation_or_inconsistency" for e in row["alt_evidence"])
    assert await repo.pending_role_grants() == []


async def test_v3_expired_or_old_version_evidence_does_not_condemn():
    settings = make_settings()
    now = dt.datetime.now(UTC)

    # Expired observation: ignored, account is approved.
    repo = FakeRepo()
    oauth = FakeOAuth()
    app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)
    await seed_observation(
        repo,
        settings,
        discord_id=OLD_ID + 902,
        payload=desktop_payload(),
        ua=UA_DESKTOP,
        ip="8.8.8.8",
        observed_at=now - dt.timedelta(days=100),
        expires_at=now - dt.timedelta(days=10),
    )
    client, csrf = await begin(app, repo, oauth, settings, raw="expired-ev", uid=OLD_ID + 72, username="expired")
    data = run_structured_check(client, csrf, "8.8.8.8", desktop_payload(), ua=UA_DESKTOP).json()
    assert data["status"] == "approved"
    row = await repo.get_verification(data["verification_id"])
    assert row["alt_decision"] == "LOW_RISK"

    # Old algorithm version observation: never mixed with v3 signals.
    repo2 = FakeRepo()
    oauth2 = FakeOAuth()
    app2 = create_app(settings=settings, repo=repo2, intel=FakeIntel(), oauth=oauth2)
    await seed_observation(
        repo2,
        settings,
        discord_id=OLD_ID + 903,
        payload={**desktop_payload(), "version": "2"},
        ua=UA_DESKTOP,
        ip="8.8.4.4",
        version="2",
    )
    client2, csrf2 = await begin(app2, repo2, oauth2, settings, raw="old-version", uid=OLD_ID + 73, username="oldver")
    data2 = run_structured_check(client2, csrf2, "1.1.1.1", desktop_payload(), ua=UA_DESKTOP).json()
    assert data2["status"] == "approved"
    row2 = await repo2.get_verification(data2["verification_id"])
    assert row2["alt_decision"] == "LOW_RISK"
    assert not any(e["confidence"] > 0 and e["related_account_id"] == OLD_ID + 903 for e in row2["alt_evidence"])


async def test_v3_malformed_oversized_and_invalid_version_payloads_are_safe():
    settings = make_settings()
    cases = [
        "not-a-dict",
        ["unexpected", "list"],
        {"version": "3", "device": {"screen": {"width": "bad", "height": []}}},
        {"version": "3", "blob": "x" * 12000},
        {**desktop_payload(), "version": "999"},
    ]
    for index, payload in enumerate(cases):
        repo = FakeRepo()
        oauth = FakeOAuth()
        app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)
        uid = OLD_ID + 80 + index
        client, csrf = await begin(
            app, repo, oauth, settings, raw=f"bad-payload-{index}", uid=uid, username=f"bad{index}"
        )
        version = "999" if isinstance(payload, dict) and payload.get("version") == "999" else "3"
        resp = run_structured_check(client, csrf, "8.8.8.8", payload, ua=UA_DESKTOP, version=version)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["status"] != "blocked"
        assert data["status"] in ("approved", "review")
        row = await repo.get_verification(data["verification_id"])
        assert row["alt_decision"] in ("LOW_RISK", "SUSPICIOUS", "HIGH_RISK", "MANUAL_REVIEW")
        assert row["alt_decision"] != "STRONG_ALT_EVIDENCE"
        assert "not-a-dict" not in json.dumps(row, default=str)
        assert "x" * 200 not in json.dumps(row, default=str)


async def test_v3_storage_failure_rolls_back_and_does_not_crash_check():
    settings = make_settings()
    repo = FakeRepo()
    oauth = FakeOAuth()
    app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)
    client, csrf = await begin(app, repo, oauth, settings, raw="storage-fail", uid=OLD_ID + 90, username="storagefail")
    repo.fail_next_anti_alt_record = True
    resp = run_structured_check(client, csrf, "8.8.8.8", desktop_payload(), ua=UA_DESKTOP)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["status"] == "approved"
    row = await repo.get_verification(data["verification_id"])
    assert row["status"] == "approved"
    assert row["alt_decision"] == "LOW_RISK"
    # Transaction rolled back: no partial observation, index, network or evidence rows.
    assert repo.fingerprint_observations == []
    assert repo.fingerprint_signal_index == []
    assert repo.network_observations == []
    assert repo.account_relationships == []
    assert repo.verification_evidence == []
    assert [g["discord_id"] for g in await repo.pending_role_grants()] == [OLD_ID + 90]


async def test_v3_ignores_client_supplied_legacy_fingerprint_for_identity():
    settings = make_settings()
    repo = FakeRepo()
    oauth = FakeOAuth()
    app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)
    banned_id = OLD_ID + 910
    banned_fp = fingerprint_hash(settings.hash_pepper, "bad-device")
    await repo.upsert_hashes(
        GUILD_ID,
        banned_id,
        "CoolName",
        "",
        {"fingerprint": banned_fp},
        "banned",
        dt.datetime.now(UTC) + dt.timedelta(days=90),
    )
    await repo.add_banned_account(GUILD_ID, banned_id, "CoolName", "", "alt", 555)

    client, csrf = await begin(app, repo, oauth, settings, raw="legacy-spoof", uid=OLD_ID + 91, username="legitsperson")
    # Even if a client submits the legacy fingerprint string of a banned account,
    # structured v3 payloads are correlated by validated server-side signals only.
    data = run_structured_check(client, csrf, "1.1.1.1", desktop_payload(), ua=UA_DESKTOP, fp="bad-device").json()
    assert data["status"] == "approved"
    row = await repo.get_verification(data["verification_id"])
    assert row["alt_decision"] == "LOW_RISK"
    assert "fingerprint_match_banned" not in {c["key"] for c in data["checks"]}


async def test_v3_clean_shared_ipv6_subnet_is_approved_not_blocked():
    settings = make_settings()
    repo = FakeRepo()
    oauth = FakeOAuth()
    app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)
    banned_id = OLD_ID + 911
    await seed_observation(
        repo,
        settings,
        discord_id=banned_id,
        payload=iphone_payload(),
        ua=UA_IPHONE,
        ip="2001:db8:abcd:1::10",
    )
    client, csrf = await begin(app, repo, oauth, settings, raw="ipv6-subnet", uid=OLD_ID + 92, username="ipv6user")
    data = run_structured_check(client, csrf, "2001:db8:abcd:1::20", desktop_payload(), ua=UA_DESKTOP).json()
    assert data["status"] == "approved"
    assert data["verdict"] == "pass"
    assert 0 < data["clean_pct"] < 100
    row = await repo.get_verification(data["verification_id"])
    assert row["clean_pct"] == data["clean_pct"]
    assert row["card"]["clean_pct"] == data["clean_pct"]
    assert row["alt_decision"] == "SUSPICIOUS"
    assert row["alt_decision"] != "STRONG_ALT_EVIDENCE"
    assert any(
        e["evidence_type"] == "network_subnet_shared" and e["related_account_id"] == banned_id
        for e in row["alt_evidence"]
    )
    assert [g["discord_id"] for g in await repo.pending_role_grants()] == [OLD_ID + 92]


async def test_atomic_storage_dedupes_concurrent_requests_and_rolls_back_failure():
    repo = FakeRepo()
    settings = make_settings()
    now = dt.datetime.now(UTC)
    parsed = parse_fingerprint_payload(desktop_payload(), user_agent=UA_DESKTOP, fingerprint_version="3")
    observation = build_fingerprint_observation(
        settings.hash_pepper,
        parsed,
        discord_id=OLD_ID,
        verification_id="11111111-1111-1111-1111-111111111111",
        observed_at=now,
        expires_at=now + dt.timedelta(days=30),
    )
    network = NetworkObservation(
        discord_id=OLD_ID,
        verification_id="11111111-1111-1111-1111-111111111111",
        ip_hash="ip-hash",
        subnet_hash="subnet-hash",
        observed_at=now,
        expires_at=now + dt.timedelta(days=30),
    )
    relationships = [
        {
            "guild_id": GUILD_ID,
            "discord_id": OLD_ID,
            "related_discord_id": OLD_ID + 999,
            "relationship_type": "device_signal_similarity",
            "category": "device",
            "strength": "moderate",
            "confidence": 0.6,
            "reliability": 0.65,
            "reason": "weighted",
            "fingerprint_version": "3",
            "evidence": {"matched_signals": ["screen_profile"]},
            "occurrences": 1,
            "first_seen_at": now,
            "last_seen_at": now,
            "expires_at": now + dt.timedelta(days=30),
            "is_current": True,
            "verification_id": "11111111-1111-1111-1111-111111111111",
        }
    ]

    async def record():
        await repo.record_anti_alt_result(
            guild_id=GUILD_ID,
            discord_id=OLD_ID,
            verification_id="11111111-1111-1111-1111-111111111111",
            fingerprint_observation=observation,
            network_observation=network,
            relationships=relationships,
            decision="HIGH_RISK",
            correlation_confidence=0.6,
            account_risk=54,
            evidence=[],
            now=now,
        )

    await asyncio.gather(record(), record())
    assert len(repo.fingerprint_observations) == 1
    assert len(repo.network_observations) == 1
    assert len(repo.account_relationships) == 1
    assert repo.account_relationships[0]["occurrences"] == 1
    assert len(repo.fingerprint_signal_index) == len(observation.signals)

    snapshot = (
        len(repo.fingerprint_observations),
        len(repo.fingerprint_signal_index),
        len(repo.network_observations),
        len(repo.account_relationships),
        len(repo.verification_evidence),
    )
    repo.fail_next_anti_alt_record = True
    with pytest.raises(RuntimeError):
        await record()
    assert (
        len(repo.fingerprint_observations),
        len(repo.fingerprint_signal_index),
        len(repo.network_observations),
        len(repo.account_relationships),
        len(repo.verification_evidence),
    ) == snapshot
