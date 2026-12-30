"""Cloudflare trusted client-IP extraction and verified IP range handling."""

from __future__ import annotations

import httpx
import pytest
from starlette.requests import Request

from tests.conftest import make_settings
from tests.fakes import FakeIntel, FakeOAuth, FakeRepo
from vouch.cloudflare.ip_ranges import (
    cloudflare_networks,
    is_cloudflare_ip,
    parse_ip_ranges,
    refresh_cloudflare_ip_ranges,
    reset_refreshed_ranges,
)
from vouch.web.app import create_app
from vouch.web.deps import resolve_client_ip

CF_V4 = "173.245.48.10"
CF_V6 = "2606:4700::1"


@pytest.fixture(autouse=True)
def _clear_refreshed():
    reset_refreshed_ranges()
    yield
    reset_refreshed_ranges()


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


def _app(settings):
    return create_app(settings=settings, repo=FakeRepo(), intel=FakeIntel(), oauth=FakeOAuth())


def test_cf_connecting_ip_is_trusted_only_from_verified_cf_peer():
    settings = make_settings(trust_cloudflare_headers=True)
    app = _app(settings)

    via_cf = make_request(
        app,
        {"CF-Connecting-IP": "203.0.113.9", "X-Forwarded-For": "1.2.3.4"},
        client=(CF_V4, 51000),
    )
    assert resolve_client_ip(via_cf) == "203.0.113.9"

    # Direct origin request: peer is not Cloudflare, so CF headers are ignored.
    direct = make_request(
        app,
        {"CF-Connecting-IP": "203.0.113.9", "X-Forwarded-For": "203.0.113.10"},
        client=("198.51.100.55", 51000),
    )
    assert resolve_client_ip(direct) == "198.51.100.55"

    # CF peer without CF-Connecting-IP: never trust X-Forwarded-For from CF.
    no_header = make_request(app, {"X-Forwarded-For": "203.0.113.11"}, client=(CF_V4, 51000))
    assert resolve_client_ip(no_header) == CF_V4

    # Feature flag off: even a real CF peer uses the socket address.
    off = _app(make_settings(trust_cloudflare_headers=False))
    untrusted = make_request(
        off,
        {"CF-Connecting-IP": "203.0.113.9", "X-Forwarded-For": "203.0.113.8"},
        client=(CF_V4, 51000),
    )
    assert resolve_client_ip(untrusted) == CF_V4


def test_cf_ipv6_and_ipv4_mapped_values_are_normalized():
    settings = make_settings(trust_cloudflare_headers=True)
    app = _app(settings)
    ipv6 = make_request(app, {"CF-Connecting-IP": "2001:0db8:0000:0000:0000:0000:0000:0005"}, client=(CF_V6, 51000))
    assert resolve_client_ip(ipv6) == "2001:db8::5"
    mapped = make_request(app, {"CF-Connecting-IP": "::ffff:203.0.113.9"}, client=(CF_V4, 51000))
    assert resolve_client_ip(mapped) == "203.0.113.9"


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "   ",
        "203.0.113.9, 198.51.100.1",
        "203.0.113.9:1234",
        "[2606:4700::1]",
        "not-an-ip",
        "1.2.3.999",
        "203.0.113.9\r\nX-Injected: 1",
        "<script>",
    ],
)
def test_malformed_cf_connecting_ip_is_rejected(bad):
    settings = make_settings(trust_cloudflare_headers=True)
    app = _app(settings)
    req = make_request(app, {"CF-Connecting-IP": bad}, client=(CF_V4, 51000))
    with pytest.raises(ValueError):
        resolve_client_ip(req)


def test_direct_peer_cannot_spoof_cf_header_or_chain():
    settings = make_settings(trust_cloudflare_headers=True, trusted_proxy_cidrs="")
    app = _app(settings)
    req = make_request(
        app,
        {
            "CF-Connecting-IP": "203.0.113.9",
            "X-Forwarded-For": "203.0.113.10, 198.51.100.1",
            "Forwarded": "for=203.0.113.11",
            "X-Real-IP": "203.0.113.12",
        },
        client=("198.51.100.55", 51000),
    )
    assert resolve_client_ip(req) == "198.51.100.55"


def test_bundled_cloudflare_ranges_and_validation(tmp_path):
    settings = make_settings(trust_cloudflare_headers=True)
    assert is_cloudflare_ip(CF_V4, settings)
    assert is_cloudflare_ip("173.245.48.0", settings)
    assert is_cloudflare_ip(CF_V6, settings)
    assert is_cloudflare_ip("::ffff:173.245.48.10", settings)
    assert not is_cloudflare_ip("8.8.8.8", settings)
    assert not is_cloudflare_ip("2001:db8::1", settings)
    assert not is_cloudflare_ip("not-an-ip", settings)
    assert not is_cloudflare_ip("", settings)
    assert len(cloudflare_networks(settings)) == 22

    for bad in ("", "not-a-cidr", "0.0.0.0/0", "::/0", "10.0.0.0/4", "1.2.3.4/2"):
        with pytest.raises(ValueError):
            parse_ip_ranges(bad)

    custom = tmp_path / "cf-ranges.txt"
    custom.write_text("198.51.100.0/24\n2001:db8:1::/48\n", encoding="ascii")
    override = make_settings(trust_cloudflare_headers=True, cloudflare_ip_ranges_file=str(custom))
    assert is_cloudflare_ip("198.51.100.7", override)
    assert is_cloudflare_ip("2001:db8:1::9", override)
    assert not is_cloudflare_ip(CF_V4, override)

    invalid = tmp_path / "bad-ranges.txt"
    invalid.write_text("0.0.0.0/0\n", encoding="ascii")
    fallback = make_settings(trust_cloudflare_headers=True, cloudflare_ip_ranges_file=str(invalid))
    assert is_cloudflare_ip(CF_V4, fallback)


async def test_range_refresh_validates_and_keeps_previous_on_failure():
    settings = make_settings(trust_cloudflare_headers=True)
    good = {
        "https://www.cloudflare.com/ips-v4": "192.0.2.0/24\n",
        "https://www.cloudflare.com/ips-v6": "2001:db8:2::/48\n",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=good[str(request.url)])

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        assert await refresh_cloudflare_ip_ranges(settings, client=client) is True
    assert is_cloudflare_ip("192.0.2.7", settings)
    assert is_cloudflare_ip("2001:db8:2::7", settings)
    assert not is_cloudflare_ip(CF_V4, settings)

    def bad_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="0.0.0.0/0\n")

    async with httpx.AsyncClient(transport=httpx.MockTransport(bad_handler)) as client:
        assert await refresh_cloudflare_ip_ranges(settings, client=client) is False
    # Previous validated list is kept.
    assert is_cloudflare_ip("192.0.2.7", settings)


async def test_cloudflare_only_guard_rejects_direct_origin_peers():
    settings = make_settings(cloudflare_only=True)
    app = _app(settings)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("198.51.100.55", 1234)),
        base_url="http://test",
    ) as client:
        rejected = await client.get("/health/live")
        assert rejected.status_code == 403
        assert "198.51.100.55" not in rejected.text

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=(CF_V4, 1234)),
        base_url="http://test",
    ) as client:
        allowed = await client.get("/health/live")
        assert allowed.status_code == 200

    # Loopback is allowed for local platform health checks.
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 1234)),
        base_url="http://test",
    ) as client:
        assert (await client.get("/health/live")).status_code == 200
