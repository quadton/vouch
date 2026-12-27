"""Minimal Discord OAuth2 client (authorization code flow)."""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlencode

import httpx

AUTHORIZE_URL = "https://discord.com/oauth2/authorize"
TOKEN_URL = "https://discord.com/api/oauth2/token"
ME_URL = "https://discord.com/api/users/@me"
GUILDS_URL = "https://discord.com/api/users/@me/guilds"
MANAGE_GUILD = 0x20  # permission bit


@dataclass
class DiscordUser:
    id: int
    username: str
    global_name: str = ""
    avatar: str | None = None


class DiscordOAuthError(Exception):
    pass


class DiscordOAuth:
    def __init__(self, client_id: str, client_secret: str, redirect_url: str, timeout: float = 8.0) -> None:
        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_url = redirect_url
        self.timeout = timeout

    def authorize_url(self, state: str, scopes: str = "identify") -> str:
        params = {
            "client_id": self.client_id,
            "redirect_uri": self.redirect_url,
            "response_type": "code",
            "scope": scopes,
            "state": state,
            "prompt": "consent",
        }
        return f"{AUTHORIZE_URL}?{urlencode(params)}"

    async def exchange_code(self, code: str) -> str:
        data = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect_url,
        }
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.post(
                    TOKEN_URL, data=data, headers={"Accept": "application/json"}
                )
        except httpx.HTTPError as exc:
            raise DiscordOAuthError("token request failed") from exc
        if resp.status_code != 200:
            raise DiscordOAuthError("token exchange rejected")
        payload = resp.json()
        token = payload.get("access_token")
        if not token:
            raise DiscordOAuthError("no access token in response")
        return str(token)

    async def get_user(self, access_token: str) -> DiscordUser:
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(
                    ME_URL,
                    headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
                )
        except httpx.HTTPError as exc:
            raise DiscordOAuthError("user request failed") from exc
        if resp.status_code != 200:
            raise DiscordOAuthError("user request rejected")
        data = resp.json()
        try:
            return DiscordUser(
                id=int(data["id"]),
                username=str(data.get("username") or ""),
                global_name=str(data.get("global_name") or ""),
                avatar=data.get("avatar"),
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise DiscordOAuthError("unexpected user payload") from exc

    async def get_user_guilds(self, access_token: str) -> list[dict]:
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(
                    GUILDS_URL,
                    headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
                )
        except httpx.HTTPError as exc:
            raise DiscordOAuthError("guild request failed") from exc
        if resp.status_code != 200:
            raise DiscordOAuthError("guild request rejected")
        data = resp.json()
        return data if isinstance(data, list) else []
