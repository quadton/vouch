from __future__ import annotations

import json

import httpx
import pytest

from vouch.intel.base import (
    CLASS_CONFIRMED_PROXY,
    CLASS_CONFIRMED_TOR,
    CLASS_CONFIRMED_VPN,
    CLASS_HOSTING,
    CLASS_RESIDENTIAL_PROXY_SUSPICION,
    STATE_CONFIRMED_CLEAN,
    STATE_CONFIRMED_PROHIBITED,
    STATE_SUSPICIOUS,
    STATE_UNAVAILABLE,
    STATE_UNKNOWN,
    STATUS_ERROR,
    STATUS_INVALID_INPUT,
    STATUS_OK,
    STATUS_TIMEOUT,
    STATUS_UNAVAILABLE,
    STATUS_UNSUPPORTED,
    ProviderResult,
)
from vouch.intel.classify import classify_results
from vouch.intel.ip2proxy import parse_ip2proxy_response
from vouch.intel.ipinfo import IPinfoProvider, parse_ipinfo_response
from vouch.intel.ipqs import IPQSProvider, parse_ipqs_response
from vouch.intel.local import LocalProvider
from vouch.intel.maxmind import MaxMindProvider, parse_maxmind_insights
from vouch.intel.resilience import RetrySettings
from vouch.intel.service import IntelService


class FakeResponse:
    def __init__(self, status_code: int, payload=None, *, bad_json: bool = False) -> None:
        self.status_code = status_code
        self._payload = payload
        self._bad_json = bad_json
        self.request = httpx.Request("GET", "https://example.invalid/")

    def json(self):
        if self._bad_json:
            raise ValueError("bad json")
        return self._payload


def client_for(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_ipqs_response_parsing_confirmed_flags_and_missing_fields():
    vpn = parse_ipqs_response(
        {
            "success": True,
            "vpn": True,
            "active_vpn": True,
            "proxy": False,
            "tor": False,
            "fraud_score": 92,
            "recent_abuse": True,
            "bot_status": False,
            "ASN": 64500,
            "organization": "Example",
            "ISP": "Example ISP",
            "country_code": "us",
            "city": "Ashburn",
            "timezone": "America/New_York",
            "connection_type": "Hosting",
            "mobile": False,
        }
    )
    assert vpn.status == STATUS_OK and vpn.vpn is True and vpn.proxy is False and vpn.tor is False
    assert vpn.asn == "AS64500" and vpn.country == "US" and vpn.hosting is True
    assert [e.category for e in vpn.evidence if e.category == CLASS_CONFIRMED_VPN] == [CLASS_CONFIRMED_VPN]
    # Hosting is classified separately and is never turned into VPN.
    assert CLASS_HOSTING in {e.category for e in vpn.evidence}

    proxy = parse_ipqs_response({"success": True, "proxy": True, "residential_proxy": True, "vpn": False, "tor": False})
    cats = {e.category for e in proxy.evidence}
    assert CLASS_CONFIRMED_PROXY in cats and CLASS_RESIDENTIAL_PROXY_SUSPICION in cats

    tor = parse_ipqs_response({"success": True, "tor": True, "active_tor": True})
    assert CLASS_CONFIRMED_TOR in {e.category for e in tor.evidence}

    # Missing fields stay None, never False.
    missing = parse_ipqs_response({"success": True})
    assert missing.vpn is None and missing.proxy is None and missing.tor is None
    assert missing.privacy_available is False

    # High fraud score alone is not a VPN confirmation, only weak behavioral evidence.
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
    assert risky.vpn is False and risky.proxy is False and risky.tor is False
    assert CLASS_CONFIRMED_VPN not in {e.category for e in risky.evidence}
    assert classify_results([risky]).state == STATE_SUSPICIOUS

    with pytest.raises(ValueError):
        parse_ipqs_response(["not", "an", "object"])


async def test_ipqs_http_contract_headers_strictness_public_points_and_errors():
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"success": True, "vpn": True, "proxy": False, "tor": False, "fraud_score": 10})

    provider = IPQSProvider(
        "secret-key", strictness=0, allow_public_access_points=False, retry=RetrySettings(retries=0, cache_ttl=0)
    )
    provider._client = client_for(handler)
    result = await provider.lookup_result("8.8.8.8", {"user_agent": "Browser/1.0", "accept_language": "en-US,en"})
    assert result.status == STATUS_OK and result.vpn is True
    request = seen[0]
    assert request.url.host == "ipqualityscore.com"
    assert "/api/json/ip/secret-key/8.8.8.8" in request.url.path
    assert request.url.params["strictness"] == "0"
    assert request.url.params["allow_public_access_points"] == "false"
    assert request.headers["user-agent"] == "Browser/1.0"
    assert request.headers["accept-language"] == "en-US,en"
    # Credentials never appear in the normalized result/error.
    assert "secret-key" not in json.dumps(result.to_dict())

    # Invalid JSON is an explicit error, not a clean result.
    provider._client = client_for(lambda req: httpx.Response(200, text="not json"))
    bad = await provider.lookup_result("8.8.4.4", {})
    assert bad.status == STATUS_ERROR and bad.error == "invalid JSON response"

    # Non-public addresses are rejected locally and never sent to the provider.
    calls = []

    def should_not_run(request):
        calls.append(request)
        return httpx.Response(200, json={})

    provider._client = client_for(should_not_run)
    private = await provider.lookup_result("10.0.0.1", {})
    invalid = await provider.lookup_result("not-an-ip", {})
    assert private.status == STATUS_INVALID_INPUT and invalid.status == STATUS_INVALID_INPUT
    assert calls == []


async def test_provider_timeout_outage_circuit_and_bounded_retries():
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        raise httpx.ReadTimeout("slow", request=request)

    provider = IPQSProvider(
        "k",
        retry=RetrySettings(
            timeout=0.1,
            retries=1,
            backoff_base=0.001,
            backoff_max=0.002,
            circuit_failure_threshold=2,
            circuit_reset_seconds=60,
        ),
    )
    provider._client = client_for(handler)
    first = await provider.lookup_result("8.8.8.8", {})
    assert first.status == STATUS_TIMEOUT
    assert attempts["n"] == 2  # bounded retries: 1 initial + 1 retry
    health = provider.health()
    assert health["failures"] == 1 and health["last_error"]

    second = await provider.lookup_result("1.1.1.1", {})
    assert second.status == STATUS_TIMEOUT
    assert provider.health()["status"] == "open"
    before = attempts["n"]
    third = await provider.lookup_result("9.9.9.9", {})
    assert third.status == STATUS_UNAVAILABLE
    assert attempts["n"] == before  # circuit breaker stops new requests
    # Outage was never cached as a clean result.
    assert provider._cache == {}


async def test_ipinfo_requires_privacy_subscription_and_parses_fields():
    full = parse_ipinfo_response(
        {
            "ip": "8.8.8.8",
            "country": "US",
            "city": "Mountain View",
            "timezone": "America/Los_Angeles",
            "org": "AS15169 Google LLC",
            "asn": {"asn": "AS15169", "name": "Google LLC", "type": "hosting"},
            "company": {"name": "Google LLC", "type": "hosting"},
            "privacy": {
                "vpn": True,
                "proxy": False,
                "tor": False,
                "hosting": True,
                "residential_proxy": False,
                "anycast": True,
            },
        }
    )
    assert full.status == STATUS_OK and full.vpn is True and full.hosting is True
    assert full.asn == "AS15169" and full.anycast is True and full.privacy_available is True
    assert CLASS_CONFIRMED_VPN in {e.category for e in full.evidence}
    assert CLASS_HOSTING in {e.category for e in full.evidence}

    residential = parse_ipinfo_response(
        {"privacy": {"vpn": False, "proxy": False, "tor": False, "residential_proxy": True}}
    )
    assert CLASS_CONFIRMED_PROXY in {e.category for e in residential.evidence}
    assert CLASS_RESIDENTIAL_PROXY_SUSPICION in {e.category for e in residential.evidence}

    lite = parse_ipinfo_response({"ip": "8.8.8.8", "country": "US", "org": "AS15169 Google LLC"})
    assert lite.status == STATUS_UNSUPPORTED
    assert lite.privacy_available is False
    assert "Plus or Max" in lite.error
    # Unsupported privacy is never treated as clean.
    assessment = classify_results([lite])
    assert assessment.state == STATE_UNAVAILABLE


async def test_ipinfo_http_provider_contract():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={
                "privacy": {"vpn": False, "proxy": False, "tor": False, "hosting": False},
                "asn": {"asn": "AS13335", "name": "Cloudflare", "type": "hosting"},
            },
        )

    provider = IPinfoProvider("token123", retry=RetrySettings(retries=0, cache_ttl=0))
    provider._client = client_for(handler)
    result = await provider.lookup_result("1.1.1.1", {})
    assert result.status == STATUS_OK and result.country == ""
    assert result.privacy_available and result.vpn is False
    assert seen[0].url.host == "ipinfo.io" and seen[0].url.params["token"] == "token123"
    assert "token123" not in json.dumps(result.to_dict())


async def test_maxmind_provider_parses_anonymizer_traits_and_never_hosting_as_vpn():
    data = {
        "country": {"iso_code": "DE"},
        "city": {"names": {"en": "Berlin"}},
        "location": {"time_zone": "Europe/Berlin"},
        "traits": {
            "is_anonymous_vpn": True,
            "is_hosting_provider": True,
            "is_public_proxy": False,
            "is_residential_proxy": False,
            "is_tor_exit_node": False,
            "anonymizer_confidence": 95,
            "autonomous_system_number": 64500,
            "autonomous_system_organization": "Example VPN Hosting",
            "isp": "Example ISP",
            "connection_type": "Corporate",
        },
    }
    parsed = parse_maxmind_insights(data)
    assert parsed.status == STATUS_OK and parsed.vpn is True and parsed.hosting is True
    assert parsed.asn == "AS64500" and parsed.country == "DE" and parsed.timezone == "Europe/Berlin"
    assert parsed.confidence == pytest.approx(0.95)

    hosting_only = parse_maxmind_insights(
        {
            "traits": {
                "is_anonymous_vpn": False,
                "is_hosting_provider": True,
                "is_public_proxy": False,
                "is_residential_proxy": False,
                "is_tor_exit_node": False,
            }
        }
    )
    assert hosting_only.vpn is False and CLASS_HOSTING in {e.category for e in hosting_only.evidence}
    assert not classify_results([hosting_only]).confirmed_prohibited

    residential = parse_maxmind_insights(
        {
            "traits": {
                "is_residential_proxy": True,
                "is_anonymous_vpn": False,
                "is_public_proxy": False,
                "is_tor_exit_node": False,
            }
        }
    )
    assert CLASS_RESIDENTIAL_PROXY_SUSPICION in {e.category for e in residential.evidence}

    tor = parse_maxmind_insights({"traits": {"is_tor_exit_node": True}})
    assert CLASS_CONFIRMED_TOR in {e.category for e in tor.evidence}


async def test_maxmind_http_provider_uses_fixed_endpoint_and_basic_auth():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={
                "traits": {
                    "is_anonymous_vpn": True,
                    "is_hosting_provider": False,
                    "is_public_proxy": False,
                    "is_residential_proxy": False,
                    "is_tor_exit_node": False,
                }
            },
        )

    provider = MaxMindProvider("acc123", "lic456", retry=RetrySettings(retries=0, cache_ttl=0))
    provider._client = client_for(handler)
    result = await provider.lookup_result("8.8.8.8", {})
    assert result.status == STATUS_OK and result.vpn is True
    request = seen[0]
    assert request.url.host == "geoip.maxmind.com"
    assert request.url.path == "/geoip/v2.1/insights/8.8.8.8"
    assert request.headers["authorization"].startswith("Basic ")


def test_ip2proxy_parsing_types_and_hosting_not_vpn():
    vpn = parse_ip2proxy_response(
        {"response": "200", "proxy_type": "VPN", "country_code": "US", "asn": "64500", "as_name": "Example"}
    )
    assert vpn.status == STATUS_OK and vpn.vpn is True and vpn.asn == "AS64500"
    tor = parse_ip2proxy_response({"proxy_type": "TOR"})
    assert CLASS_CONFIRMED_TOR in {e.category for e in tor.evidence}
    res = parse_ip2proxy_response({"proxy_type": "RES"})
    assert CLASS_CONFIRMED_PROXY in {e.category for e in res.evidence}
    dch = parse_ip2proxy_response({"proxy_type": "DCH"})
    assert dch.vpn is False and dch.hosting is True
    assert not classify_results([dch]).confirmed_prohibited
    err = parse_ip2proxy_response({"response": "denied", "error": "bad key"})
    assert err.status == STATUS_UNAVAILABLE


async def test_intel_service_runs_providers_concurrently_and_preserves_failures():
    class GoodProvider:
        name = "good"
        dataset_family = "good"

        def lookup_result(self, ip, context=None):
            async def _r():
                return ProviderResult(
                    provider="good",
                    dataset_family="good",
                    status=STATUS_OK,
                    vpn=False,
                    proxy=False,
                    tor=False,
                    privacy_available=True,
                    country="US",
                )

            return _r()

        async def close(self):
            return None

        def health(self):
            return {"provider": "good", "status": "ok"}

    class BadProvider:
        name = "bad"
        dataset_family = "bad"

        async def lookup_result(self, ip, context=None):
            return ProviderResult(
                provider="bad", dataset_family="bad", status=STATUS_TIMEOUT, error="timeout", privacy_available=True
            )

        async def close(self):
            return None

    good = classify_results(
        [
            ProviderResult(
                provider="good",
                dataset_family="good",
                status=STATUS_OK,
                vpn=False,
                proxy=False,
                tor=False,
                privacy_available=True,
            )
        ]
    )
    assert good.state == STATE_CONFIRMED_CLEAN

    service = IntelService([GoodProvider(), BadProvider()])
    assessment = await service.assess("8.8.8.8")
    assert assessment.state == STATE_CONFIRMED_CLEAN
    assert assessment.providers_failed and any("bad" in item for item in assessment.providers_failed)
    assert "good" in assessment.providers_ok
    await service.close()


async def test_unknown_and_unavailable_states_are_not_clean():
    no_privacy = ProviderResult(provider="local", dataset_family="local", status=STATUS_OK, privacy_available=False)
    assert classify_results([no_privacy]).state == STATE_UNKNOWN
    down = ProviderResult(provider="ipqs", dataset_family="ipqs", status=STATUS_UNAVAILABLE, privacy_available=True)
    assert classify_results([down]).state == STATE_UNAVAILABLE
    timeout = ProviderResult(provider="ipqs", dataset_family="ipqs", status=STATUS_TIMEOUT, privacy_available=True)
    assert classify_results([timeout]).state == STATE_UNAVAILABLE
    # Missing fields from a usable provider are unknown, not clean.
    partial = ProviderResult(
        provider="ipqs",
        dataset_family="ipqs",
        status=STATUS_OK,
        vpn=None,
        proxy=None,
        tor=None,
        privacy_available=False,
    )
    assert classify_results([partial]).state == STATE_UNKNOWN
    # An explicit clean requires all three prohibited fields to be False.
    missing_tor = parse_ipqs_response({"success": True, "vpn": False, "proxy": False})
    assert missing_tor.tor is None and missing_tor.privacy_available is True
    assert classify_results([missing_tor]).state == STATE_UNKNOWN


async def test_low_confidence_explicit_vpn_is_suspicious_review_not_rejection():
    low = parse_maxmind_insights(
        {
            "traits": {
                "is_anonymous_vpn": True,
                "is_hosting_provider": False,
                "is_public_proxy": False,
                "is_residential_proxy": False,
                "is_tor_exit_node": False,
                "anonymizer_confidence": 50,
            }
        }
    )
    assert low.privacy_available is True
    assessment = classify_results([low])
    assert assessment.state == STATE_SUSPICIOUS
    assert not assessment.confirmed_prohibited
    assert "vpn" not in assessment.flags
    assert "probable_vpn" in assessment.classifications
    # Thresholds are configurable; lowering the confirmed threshold changes the
    # decision, but weak evidence types still cannot become a strict rejection.
    raised = classify_results([low], confirmed_min_confidence=0.4, probable_min_confidence=0.2)
    assert raised.state == STATE_CONFIRMED_PROHIBITED
    asn_only = ProviderResult(
        provider="x",
        dataset_family="x",
        status=STATUS_OK,
        connection_type="hosting",
        asn_org="Example Hosting",
        privacy_available=False,
    )
    assert not classify_results(
        [asn_only], confirmed_min_confidence=0.0, probable_min_confidence=0.0
    ).confirmed_prohibited


async def test_free_ip_api_is_context_only_never_clean_or_confirmed_proxy():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "status": "success",
                "countryCode": "US",
                "city": "Somewhere",
                "as": "AS64500 Example ISP",
                "isp": "Example ISP",
                "timezone": "America/New_York",
                "proxy": True,
                "hosting": False,
                "mobile": False,
            },
        )

    provider = LocalProvider(enable_free_geo=True, timeout=0.2)
    provider._client = client_for(handler)
    hinted = await provider.lookup_result("1.2.3.4", {})
    assert hinted.privacy_available is False and hinted.proxy is None and hinted.vpn is None
    assessment = classify_results([hinted])
    assert assessment.state == STATE_SUSPICIOUS
    assert not assessment.confirmed_prohibited

    def clean_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "status": "success",
                "countryCode": "US",
                "city": "Somewhere",
                "as": "AS64500 Example ISP",
                "isp": "Example ISP",
                "timezone": "America/New_York",
                "proxy": False,
                "hosting": False,
                "mobile": False,
            },
        )

    provider._client = client_for(clean_handler)
    clean = await provider.lookup_result("1.2.3.5", {})
    assert clean.privacy_available is False
    assert classify_results([clean]).state == STATE_UNKNOWN


async def test_ip2proxy_clean_and_missing_fields():
    clean = parse_ip2proxy_response({"response": "200", "proxy_type": "", "asn": "64500", "as_name": "Example"})
    assert clean.status == STATUS_OK and clean.privacy_available is True
    assert clean.vpn is False and clean.proxy is False and clean.tor is False
    assert classify_results([clean]).state == STATE_CONFIRMED_CLEAN
    # Official Web API camelCase aliases are accepted too.
    camel = parse_ip2proxy_response(
        {
            "response": "200",
            "proxyType": "VPN",
            "countryCode": "us",
            "regionName": "Virginia",
            "cityName": "Ashburn",
            "asn": "14618",
            "asName": "Amazon",
        }
    )
    assert camel.status == STATUS_OK and camel.vpn is True and camel.country == "US"
    assert camel.city == "Ashburn" and camel.asn == "AS14618" and camel.asn_org == "Amazon"
    missing = parse_ip2proxy_response({"response": "200"})
    assert missing.privacy_available is False
    assert classify_results([missing]).state == STATE_UNKNOWN


def test_conflicting_providers_disagreement_and_independence():
    vpn_a = ProviderResult(
        provider="ipqs",
        dataset_family="ipqs",
        status=STATUS_OK,
        vpn=True,
        proxy=False,
        tor=False,
        privacy_available=True,
    )
    vpn_b = ProviderResult(
        provider="ipinfo",
        dataset_family="ipinfo",
        status=STATUS_OK,
        vpn=False,
        proxy=False,
        tor=False,
        privacy_available=True,
    )
    assessment = classify_results([vpn_a, vpn_b])
    assert assessment.state == STATE_CONFIRMED_PROHIBITED
    assert assessment.provider_disagreement is True
    assert "vpn" in assessment.flags
    vpn_evidence = [e for e in assessment.evidence if e.category == CLASS_CONFIRMED_VPN]
    assert vpn_evidence and vpn_evidence[0].corroborated is False

    # Two endpoints on the same dataset family do not corroborate each other.
    same_a = ProviderResult(
        provider="ipqs-a", dataset_family="ipqs", status=STATUS_OK, vpn=True, privacy_available=True
    )
    same_b = ProviderResult(
        provider="ipqs-b", dataset_family="ipqs", status=STATUS_OK, vpn=True, privacy_available=True
    )
    same = classify_results([same_a, same_b])
    assert [e for e in same.evidence if e.category == CLASS_CONFIRMED_VPN][0].corroborated is False

    # Different dataset families reporting the same category corroborate.
    other = ProviderResult(
        provider="maxmind", dataset_family="maxmind", status=STATUS_OK, vpn=True, privacy_available=True
    )
    distinct = classify_results([vpn_a, other])
    assert all(e.corroborated for e in distinct.evidence if e.category == CLASS_CONFIRMED_VPN)

    # Zero risk score does not cancel a confirmed VPN.
    zero = ProviderResult(
        provider="ipqs", dataset_family="ipqs", status=STATUS_OK, vpn=True, risk_score=0.0, privacy_available=True
    )
    assert classify_results([zero]).state == STATE_CONFIRMED_PROHIBITED
