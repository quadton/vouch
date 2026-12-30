"""Anti-alt evidence retrieval failures must never become clean approvals."""

from __future__ import annotations

import datetime as dt

import pytest

from tests.conftest import make_settings
from tests.fakes import FakeIntel, FakeOAuth, FakeRepo
from tests.test_anti_alt_flow import UA_DESKTOP, begin, desktop_payload, run_structured_check, seed_observation
from tests.test_verify_flow import GUILD_ID, OLD_ID
from vouch.web.app import create_app

UTC = dt.timezone.utc

ALL_SOURCES = [
    "hash_matches",
    "banned_names",
    "recent_ip_accounts",
    "invite_activity",
    "banned_accounts",
    "account_history",
    "fingerprint_candidates",
    "network_history",
    "relationships",
    "account_statuses",
]


@pytest.mark.parametrize("source", ALL_SOURCES)
async def test_source_failure_never_approves_or_stores_hashes(source: str):
    settings = make_settings(anti_alt_retrieval_failure_policy="retry")
    repo = FakeRepo()
    oauth = FakeOAuth()
    app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)
    repo.fail_anti_alt_sources.add(source)
    if source == "account_statuses":
        # Account statuses are only queried when another related account exists.
        await seed_observation(
            repo,
            settings,
            discord_id=OLD_ID + 699,
            payload=desktop_payload(),
            ua=UA_DESKTOP,
            ip="198.51.100.4",
        )

    uid = OLD_ID + 700
    client, csrf = await begin(app, repo, oauth, settings, raw=f"fail-{source}", uid=uid, username="cleanmember")
    response = run_structured_check(client, csrf, "203.0.113.9", desktop_payload(), ua=UA_DESKTOP)
    assert response.status_code == 200, response.text
    data = response.json()

    assert data["status"] == "retry"
    assert data["verdict"] == "review"
    assert data["reason_code"] == "anti_alt_unavailable"
    assert data["retryable"] is True
    assert await repo.pending_role_grants() == []
    assert [h for h in repo.hashes if h["discord_id"] == uid] == []
    row = await repo.get_verification(data["verification_id"])
    assert row["status"] != "approved"
    assert row["alt_decision"] == "MANUAL_REVIEW"
    # Public message does not reveal which database query failed.
    assert source not in response.text

    from vouch.monitoring.metrics import render_metrics

    metrics = render_metrics().decode()
    assert f'vouch_anti_alt_retrieval_failures_total{{source="{source}"}}' in metrics
    assert f'vouch_anti_alt_degraded_assessments_total{{source="{source}"}}' in metrics


async def test_review_policy_holds_degraded_assessment_for_manual_review():
    settings = make_settings(anti_alt_retrieval_failure_policy="review")
    repo = FakeRepo()
    oauth = FakeOAuth()
    app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)
    repo.fail_anti_alt_sources.add("fingerprint_candidates")

    uid = OLD_ID + 710
    client, csrf = await begin(app, repo, oauth, settings, raw="degraded-review", uid=uid, username="reviewmember")
    data = run_structured_check(client, csrf, "203.0.113.10", desktop_payload(), ua=UA_DESKTOP).json()

    assert data["status"] == "review"
    assert data["reason_code"] == "anti_alt_unavailable"
    assert data["retryable"] is False
    assert await repo.pending_role_grants() == []
    assert [h for h in repo.hashes if h["discord_id"] == uid] == []


async def test_degraded_check_does_not_bypass_exemption():
    settings = make_settings(anti_alt_retrieval_failure_policy="retry")
    repo = FakeRepo()
    oauth = FakeOAuth()
    app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)
    repo.fail_anti_alt_sources.add("relationships")
    uid = OLD_ID + 720
    client, csrf = await begin(app, repo, oauth, settings, raw="degraded-exempt", uid=uid, username="exemptmember")
    await repo.add_exemption(GUILD_ID, uid, "exemptmember", "trusted", 1)

    data = run_structured_check(client, csrf, "203.0.113.11", desktop_payload(), ua=UA_DESKTOP).json()
    assert data["status"] != "approved"
    assert data["reason_code"] == "anti_alt_unavailable"


async def test_strong_alt_evidence_still_blocks_when_retrieval_degrades():
    settings = make_settings(anti_alt_retrieval_failure_policy="retry")
    repo = FakeRepo()
    oauth = FakeOAuth()
    app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)

    banned_id = OLD_ID + 730
    await seed_observation(
        repo,
        settings,
        discord_id=banned_id,
        payload=desktop_payload(),
        ua=UA_DESKTOP,
        ip="8.8.8.8",
    )
    # A non-evidence query fails, but independent strong evidence (network
    # history + device correlation) is still available and must still block.
    repo.fail_anti_alt_sources.add("banned_names")

    client, csrf = await begin(app, repo, oauth, settings, raw="degraded-strong", uid=OLD_ID + 731, username="newalt")
    data = run_structured_check(client, csrf, "8.8.8.8", desktop_payload(), ua=UA_DESKTOP).json()
    assert data["status"] == "blocked"
    assert data["reason_code"] == "blocked"


async def test_degraded_verification_does_not_auto_ban():
    settings = make_settings(anti_alt_retrieval_failure_policy="retry")
    repo = FakeRepo()
    oauth = FakeOAuth()
    app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)
    repo.fail_anti_alt_sources.update(ALL_SOURCES)

    uid = OLD_ID + 740
    client, csrf = await begin(app, repo, oauth, settings, raw="degraded-noban", uid=uid, username="member")
    data = run_structured_check(client, csrf, "203.0.113.13", desktop_payload(), ua=UA_DESKTOP).json()
    assert data["status"] == "retry"
    banned = [row for row in repo.banned if row.get("discord_id") == uid]
    assert banned == []


def test_retrieval_outcome_combine_and_degraded_sources():
    from vouch.anti_alt.retrieval import RetrievalOutcome, combine, degraded_sources

    ok = RetrievalOutcome(source="x", status="ok_matches", count=1)
    empty = RetrievalOutcome(source="x", status="ok_no_matches")
    partial = RetrievalOutcome(source="x", status="partial_failure", error_type="TimeoutError")
    failed = RetrievalOutcome(source="x", status="complete_failure", error_type="RuntimeError")

    assert not ok.failed and not ok.degraded and ok.status == "ok_matches"
    assert not empty.failed and not empty.degraded and empty.status == "ok_no_matches"
    assert partial.degraded and partial.failed
    assert failed.degraded and failed.failed
    assert degraded_sources([ok, empty, partial, failed]) == ["x"]
    assert combine("x", [ok, ok]).status == "ok_matches"
    assert combine("x", [empty, partial]).status == "partial_failure"
    assert combine("x", [failed, failed]).status == "complete_failure"
    assert combine("x", [ok, failed]).status == "partial_failure"
    assert combine("x", []).status == "ok_no_matches"


async def test_concurrent_verification_attempts_are_serialized_safely():
    from concurrent.futures import ThreadPoolExecutor

    settings = make_settings()
    repo = FakeRepo()
    oauth = FakeOAuth()
    app = create_app(settings=settings, repo=repo, intel=FakeIntel(), oauth=oauth)
    uid = OLD_ID + 750
    client, csrf = await begin(app, repo, oauth, settings, raw="concurrent-token", uid=uid, username="racer")

    def one(_):
        return run_structured_check(client, csrf, "203.0.113.50", desktop_payload(), ua=UA_DESKTOP)

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(one, range(2)))

    assert {r.status_code for r in responses}.issubset({200, 409})
    ok = [r for r in responses if r.status_code == 200]
    # Either the second request is rejected as in-progress (409) or it sees the
    # already-decided row and returns the same result. It must never create a
    # second verification decision, attempt, or role grant.
    ids = {r.json()["verification_id"] for r in ok}
    assert len(ids) == 1
    for response in ok:
        assert response.json()["status"] == "approved"
    grants = await repo.pending_role_grants()
    assert len(grants) == 1
    row = await repo.get_verification(next(iter(ids)))
    assert row["attempts"] == 1
    assert all(r.status_code in (200, 409) for r in responses)
