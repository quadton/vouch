"""Discord OAuth2 client (authorization code flow with PKCE S256).

Uses fixed Discord endpoints only. Access tokens stay in server memory for the
duration of the callback and are never put in URLs, logs or browser-visible
application data.
"""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlencode, urlparse

import httpx

AUTHORIZE_URL = "https://discord.com/oauth2/authorize"
TOKEN_URL = "https://discord.com/api/oauth2/token"
ME_URL = "https://discord.com/api/users/@me"
GUILDS_URL = "https://discord.com/api/users/@me/guilds"
MANAGE_GUILD = 0x20  # permission bit
ALLOWED_FLOWS = frozenset({"verify", "dashboard", "appeal"})


@dataclass
class DiscordUser:
    id: int
    username: str
    global_name: str = ""
    avatar: str | None = None


class DiscordOAuthError(Exception):
    pass


def validate_redirect_url(redirect_url: str) -> str:
    """Validate the configured OAuth redirect URI (no open redirects)."""
    value = (redirect_url or "").strip()
    parsed = urlparse(value)
    if parsed.scheme not in ("https", "http"):
        raise DiscordOAuthError("redirect URL must use http or https")
    if not parsed.netloc or parsed.username or parsed.password:
        raise DiscordOAuthError("redirect URL host is invalid")
    if parsed.fragment:
        raise DiscordOAuthError("redirect URL must not contain a fragment")
    if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise DiscordOAuthError("plain http redirect is only allowed for localhost")
    if parsed.path != "/auth/callback":
        raise DiscordOAuthError("redirect URL path must be /auth/callback")
    return value


class DiscordOAuth:
    def __init__(self, client_id: str, client_secret: str, redirect_url: str, timeout: float = 8.0) -> None:
        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_url = redirect_url
        self.timeout = timeout
        self._client: httpx.AsyncClient | None = None

    def _http(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.timeout, connect=3.0),
                follow_redirects=False,
                limits=httpx.Limits(max_connections=15, max_keepalive_connections=8),
            )
        return self._client

    async def close(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
        self._client = None

    def authorize_url(
        self,
        state: str,
        scopes: str = "identify",
        *,
        code_challenge: str | None = None,
        code_challenge_method: str = "S256",
    ) -> str:
        validate_redirect_url(self.redirect_url)
        params = {
            "client_id": self.client_id,
            "redirect_uri": self.redirect_url,
            "response_type": "code",
            "scope": scopes,
            "state": state,
            "prompt": "consent",
        }
        if code_challenge:
            params["code_challenge"] = code_challenge
            params["code_challenge_method"] = "S256" if code_challenge_method != "plain" else "S256"
        return f"{AUTHORIZE_URL}?{urlencode(params)}"

    async def exchange_code(self, code: str, code_verifier: str | None = None) -> str:
        validate_redirect_url(self.redirect_url)
        data = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect_url,
        }
        if code_verifier:
            data["code_verifier"] = code_verifier
        try:
            resp = await self._http().post(
                TOKEN_URL, data=data, headers={"Accept": "application/json"}
            )
        except httpx.HTTPError as exc:
            raise DiscordOAuthError("token request failed") from exc
        if resp.status_code != 200:
            raise DiscordOAuthError("token exchange rejected")
        try:
            payload = resp.json()
        except ValueError as exc:
            raise DiscordOAuthError("invalid token response") from exc
        token = payload.get("access_token") if isinstance(payload, dict) else None
        if not token:
            raise DiscordOAuthError("no access token in response")
        return str(token)

    async def get_user(self, access_token: str) -> DiscordUser:
        try:
            resp = await self._http().get(
                ME_URL,
                headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            )
        except httpx.HTTPError as exc:
            raise DiscordOAuthError("user request failed") from exc
        if resp.status_code != 200:
            raise DiscordOAuthError("user request rejected")
        try:
            data = resp.json()
        except ValueError as exc:
            raise DiscordOAuthError("invalid user response") from exc
        try:
            return DiscordUser(
                id=int(data["id"]),
                username=str(data.get("username") or ""),
                global_name=str(data.get("global_name") or ""),
                avatar=data.get("avatar"),
            )
        except (KeyError, ValueError, TypeError, AttributeError) as exc:
            raise DiscordOAuthError("unexpected user payload") from exc

    async def get_user_guilds(self, access_token: str) -> list[dict]:
        try:
            resp = await self._http().get(
                GUILDS_URL,
                headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            )
        except httpx.HTTPError as exc:
            raise DiscordOAuthError("guild request failed") from exc
        if resp.status_code != 200:
            raise DiscordOAuthError("guild request rejected")
        try:
            data = resp.json()
        except ValueError as exc:
            raise DiscordOAuthError("invalid guild response") from exc
        return data if isinstance(data, list) else []
