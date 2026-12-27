from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from tests.fakes import FakeIntel, FakeOAuth, FakeRepo
from vouch.config import Settings
from vouch.web.app import create_app


def make_settings(**overrides) -> Settings:
    base = dict(
        discord_client_id="1234567890",
        discord_client_secret="secret",
        discord_bot_token="bot-token",
        oauth_redirect_url="http://localhost:8000/auth/callback",
        public_base_url="http://localhost:8000",
        database_url="postgresql://unused",
        session_secret="test-session-secret-please-change",
        hash_pepper="test-hash-pepper-please-change",
        trust_proxy_headers=True,
        cookie_secure=False,
        ipqs_api_key="",
        enable_free_geo_lookup=False,
        superadmin_ids=frozenset(),
        hash_retention_days=90,
        review_retention_days=30,
        token_ttl_minutes=1440,
    )
    base.update(overrides)
    return Settings(**base)


@pytest.fixture
def settings() -> Settings:
    return make_settings()


@pytest.fixture
def repo() -> FakeRepo:
    return FakeRepo()


@pytest.fixture
def intel() -> FakeIntel:
    return FakeIntel()


@pytest.fixture
def oauth() -> FakeOAuth:
    return FakeOAuth()


@pytest.fixture
def app(settings, repo, intel, oauth):
    return create_app(settings=settings, repo=repo, intel=intel, oauth=oauth)


@pytest.fixture
def client(app):
    with TestClient(app) as c:
        yield c
