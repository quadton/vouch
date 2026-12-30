from __future__ import annotations

import datetime as dt
import json

import pytest

from vouch.intel.base import CLASS_CONFIRMED_TOR, CLASS_HOSTING, STATE_CONFIRMED_PROHIBITED, STATE_UNKNOWN
from vouch.intel.classify import classify_results
from vouch.intel.local import (
    CIDRSet,
    DatasetManager,
    LocalProvider,
    parse_aws_ranges,
    parse_cidr_text_list,
    parse_gcp_ranges,
    parse_tor_exit_list,
)


def _tor_lines(start_third: int = 1, count: int = 550) -> list[str]:
    entries = []
    for i in range(count):
        second = (i // 254) + start_third
        third = (i % 254) + 1
        entries.append(f"11.{second}.{third}.7")
    return entries


def test_parsers_validate_reject_malformed_and_deduplicate():
    raw = "\n".join(
        [
            "# comment",
            "100.42.29.161",
            "100.42.29.161",  # duplicate
            "2001:4860:4860::8888",
            "",
        ]
    ).encode()
    entries = parse_tor_exit_list(raw)
    assert entries == {"100.42.29.161", "2001:4860:4860::8888"}
    with pytest.raises(ValueError):
        parse_tor_exit_list(b"100.42.29.161\nnot-an-ip\n")
    with pytest.raises(ValueError):
        parse_tor_exit_list(b"10.0.0.1\n")  # non-public rejected

    cidrs = parse_cidr_text_list(b"3.0.0.0/15\n3.0.0.0/15\n2001:db8::/32\n")
    assert cidrs == {"3.0.0.0/15", "2001:db8::/32"}
    with pytest.raises(ValueError):
        parse_cidr_text_list(b"3.0.0.0/15\nbad-cidr\n")

    aws = parse_aws_ranges(
        json.dumps(
            {
                "prefixes": [{"ip_prefix": "3.0.0.0/15"}],
                "ipv6_prefixes": [{"ipv6_prefix": "2600:1f00::/24"}],
            }
        ).encode()
    )
    assert aws == {"3.0.0.0/15", "2600:1f00::/24"}
    with pytest.raises(ValueError):
        parse_aws_ranges(b"{}")
    gcp = parse_gcp_ranges(
        json.dumps({"prefixes": [{"ipv4Prefix": "34.64.0.0/10"}, {"ipv6Prefix": "2600:1900::/28"}]}).encode()
    )
    assert gcp == {"34.64.0.0/10", "2600:1900::/28"}


def test_cidr_set_merges_duplicates_and_handles_ipv4_ipv6_and_mapped_addresses():
    raw = "\n".join(
        [
            "3.5.0.0/16",
            "3.5.0.0/16",
            "3.5.1.0/24",
            "3.6.0.0/16",
            "2001:db8:1::/48",
            "2001:db8:1::/64",
        ]
    )
    cidrs = CIDRSet.from_text(raw, allow_addresses=False)
    assert "3.5.0.1" in cidrs
    assert "3.5.1.50" in cidrs
    assert "3.6.1.1" in cidrs
    assert "3.7.0.1" not in cidrs
    assert "2001:db8:1:2::5" in cidrs
    assert "2001:db8:2::5" not in cidrs
    assert "::ffff:3.5.0.1" in cidrs  # IPv4-mapped IPv6 normalized
    assert "not-an-ip" not in cidrs
    assert cidrs.invalid_lines == 0


def _write_dataset(directory, name: str, filename: str, lines: list[str], *, last_success: dt.datetime | None = None):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / filename).write_text("\n".join(lines) + "\n", encoding="utf-8")
    meta = {
        "name": name,
        "last_success": (last_success or dt.datetime.now(dt.timezone.utc)).isoformat(timespec="seconds"),
    }
    (directory / f"{name}.meta.json").write_text(json.dumps(meta), encoding="utf-8")


def test_corrupt_short_and_expired_datasets_are_not_trusted(tmp_path):
    # Corrupt file is rejected as a whole, not partially loaded.
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "tor_exits.txt").write_text("100.42.29.161\nnot-an-ip\n", encoding="utf-8")
    manager = DatasetManager(bad_dir, None)
    health = manager.load(force=True)["tor"].health
    assert health.loaded is False and "corrupt" in health.last_error
    assert manager.is_match("tor", "100.42.29.161") == (False, "unknown")

    # Too few entries (truncated/empty update) is rejected.
    short_dir = tmp_path / "short"
    _write_dataset(short_dir, "tor", "tor_exits.txt", ["100.42.29.161"])
    manager2 = DatasetManager(short_dir, None)
    health2 = manager2.load(force=True)["tor"].health
    assert health2.loaded is False and "minimum" in health2.last_error

    # Stale data is flagged; expired data is not used for matches.
    stale_dir = tmp_path / "stale"
    old = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=3)
    _write_dataset(stale_dir, "tor", "tor_exits.txt", _tor_lines(), last_success=old)
    manager3 = DatasetManager(stale_dir, None)
    manager3.load(force=True)
    assert manager3.get("tor").health.freshness() == "stale"
    assert manager3.is_match("tor", "11.1.1.7")[0] is True

    expired_dir = tmp_path / "expired"
    very_old = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30)
    _write_dataset(expired_dir, "tor", "tor_exits.txt", _tor_lines(), last_success=very_old)
    manager4 = DatasetManager(expired_dir, None)
    manager4.load(force=True)
    assert manager4.get("tor").health.freshness() == "expired"
    assert manager4.is_match("tor", "11.1.1.7") == (False, "expired")


class _FakeHTTPResponse:
    def __init__(self, status: int, content: bytes = b""):
        self.status_code = status
        self.content = content


class _FakeAsyncClient:
    responses: list[_FakeHTTPResponse] = []
    calls: list[str] = []

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def get(self, url, *args, **kwargs):
        _FakeAsyncClient.calls.append(url)
        return _FakeAsyncClient.responses.pop(0)


async def test_failed_update_keeps_last_known_good_and_successful_update_replaces(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    _write_dataset(data_dir, "tor", "tor_exits.txt", _tor_lines(), last_success=dt.datetime.now(dt.timezone.utc))
    manager = DatasetManager(data_dir, None)
    manager.load(force=True)
    before = manager.health()["tor"]
    assert before["loaded"] is True

    monkeypatch.setattr("vouch.intel.local.httpx.AsyncClient", _FakeAsyncClient)
    # Failed download (HTTP 503) must not replace the valid dataset.
    _FakeAsyncClient.responses = [_FakeHTTPResponse(503)]
    _FakeAsyncClient.calls = []
    assert await manager.refresh_one("tor") is False
    health = manager.health()["tor"]
    assert health["loaded"] is True and health["entries"] == before["entries"]
    assert health["update_failures"] == 1 and "update failed" in health["last_error"]

    # Malformed update is rejected and last known good remains.
    _FakeAsyncClient.responses = [_FakeHTTPResponse(200, b"100.42.29.161\nnot-an-ip\n")]
    assert await manager.refresh_one("tor") is False
    assert manager.health()["tor"]["loaded"] is True
    assert manager.health()["tor"]["entries"] == before["entries"]

    # Empty/short update is rejected.
    _FakeAsyncClient.responses = [_FakeHTTPResponse(200, b"100.42.29.161\n")]
    assert await manager.refresh_one("tor") is False
    assert manager.health()["tor"]["entries"] == before["entries"]

    # Valid update with duplicates is deduplicated and loaded.
    new_lines = _tor_lines(start_third=4, count=550)
    payload = ("\n".join(new_lines + new_lines) + "\n").encode()
    _FakeAsyncClient.responses = [_FakeHTTPResponse(200, payload)]
    assert await manager.refresh_one("tor") is True
    health = manager.health()["tor"]
    assert health["loaded"] is True and health["loaded_from"] == "download"
    assert health["last_error"] == "" and health["update_failures"] == 3
    assert manager.is_match("tor", "11.4.1.7")[0] is True


async def test_local_provider_tor_match_is_confirmed_but_hosting_is_not_vpn(tmp_path):
    tor_cache = tmp_path / "tor_cache"
    _write_dataset(tor_cache, "tor", "tor_exits.txt", _tor_lines())
    provider = LocalProvider(enable_free_geo=False, cache_dir=str(tor_cache))
    result = await provider.lookup_result("11.1.1.7", {})
    assert result.status == "ok" and result.tor is True
    assert CLASS_CONFIRMED_TOR in {e.category for e in result.evidence}
    assessment = classify_results([result])
    assert assessment.state == STATE_CONFIRMED_PROHIBITED
    assert "tor" in assessment.flags
    # Local-only data without privacy fields is not confirmed clean for a normal IP.
    clean = await provider.lookup_result("8.8.8.8", {})
    assert classify_results([clean]).state == STATE_UNKNOWN

    host_cache = tmp_path / "host_cache"
    filler = [f"12.{a}.{b}.0/24" for a in range(5) for b in range(240)]
    _write_dataset(host_cache, "hosting", "hosting_cidrs.txt", ["3.5.0.0/16", "3.5.0.0/16", "2600:1f00::/24"] + filler)
    host_provider = LocalProvider(enable_free_geo=False, cache_dir=str(host_cache))
    hosted = await host_provider.lookup_result("3.5.0.1", {})
    assert hosted.hosting is True and hosted.vpn is None and hosted.proxy is None
    assert CLASS_HOSTING in {e.category for e in hosted.evidence}
    hosted_assessment = classify_results([hosted])
    assert hosted_assessment.state != STATE_CONFIRMED_PROHIBITED
    assert "vpn" not in hosted_assessment.flags and "hosting" in hosted_assessment.flags
    ipv6_host = await host_provider.lookup_result("2600:1f00:1::5", {})
    assert ipv6_host.hosting is True
    assert (await host_provider.lookup_result("10.0.0.1", {})).status == "invalid_input"
