"""Optional Cloudflare security-event polling (free GraphQL Analytics API).

Disabled by default. When enabled, one bounded GraphQL request runs at a fixed
interval (minimum 60 seconds) and only aggregate action counts are recorded as
low-cardinality Prometheus counters. Raw request fields, paths, user agents and
client addresses are never requested or stored. If the zone or token is absent
or the API rejects the query, polling stops logging only the error type and
the rest of Vouch keeps working.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

from ..monitoring.logging_setup import get_logger
from ..monitoring.metrics import record_cloudflare_event, record_cloudflare_poll

log = get_logger("vouch.cloudflare.events")

GRAPHQL_URL = "https://api.cloudflare.com/client/v4/graphql"
QUERY = """
query VouchSecurityEvents($zoneTag: string, $start: Time!, $end: Time!) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      firewallEventsAdaptiveGroups(
        limit: 100
        filter: {datetime_geq: $start, datetime_lt: $end}
      ) {
        count
        dimensions { action }
      }
    }
  }
}
"""
UTC = dt.timezone.utc


def _iso(value: dt.datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_action_counts(payload: Any) -> dict[str, int]:
    """Extract low-cardinality action totals from a GraphQL response.

    Raises ValueError for malformed or errored responses.
    """
    if not isinstance(payload, dict):
        raise ValueError("GraphQL response is not an object")
    if payload.get("errors"):
        raise ValueError("GraphQL returned errors")
    data = payload.get("data")
    if not isinstance(data, dict):
        raise ValueError("GraphQL response has no data")
    viewer = data.get("viewer")
    if not isinstance(viewer, dict):
        raise ValueError("GraphQL response has no viewer")
    zones = viewer.get("zones")
    if not isinstance(zones, list) or not zones:
        raise ValueError("GraphQL response has no zone")
    groups = zones[0].get("firewallEventsAdaptiveGroups") if isinstance(zones[0], dict) else None
    if groups is None:
        groups = []
    if not isinstance(groups, list):
        raise ValueError("GraphQL groups are malformed")
    counts: dict[str, int] = {}
    for group in groups:
        if not isinstance(group, dict):
            continue
        raw_action = group.get("action")
        if raw_action is None and isinstance(group.get("dimensions"), dict):
            raw_action = group["dimensions"].get("action")
        action = str(raw_action or "unknown").strip().lower()
        if not action or len(action) > 32 or not all(ch.isalnum() or ch == "_" for ch in action):
            action = "other"
        try:
            count = int(group.get("count") or 0)
        except (TypeError, ValueError):
            count = 0
        if count > 0:
            counts[action] = counts.get(action, 0) + count
    return counts


class CloudflareEventsMonitor:
    """Polls aggregate firewall event actions for one zone."""

    def __init__(self, settings: Any) -> None:
        self.settings = settings
        self._last_end: dt.datetime | None = None
        self.last_success_at: dt.datetime | None = None
        self.last_error_type: str = ""

    @property
    def enabled(self) -> bool:
        return bool(
            getattr(self.settings, "cloudflare_security_events_enabled", False)
            and str(getattr(self.settings, "cloudflare_api_token", "") or "").strip()
            and str(getattr(self.settings, "cloudflare_zone_id", "") or "").strip()
        )

    async def run_once(self, *, client: Any | None = None, now: dt.datetime | None = None) -> dict[str, int] | None:
        if not self.enabled:
            return None
        current = (now or dt.datetime.now(UTC)).astimezone(UTC)
        interval = max(60, int(getattr(self.settings, "cloudflare_events_interval_seconds", 300) or 300))
        lookback = max(60, int(getattr(self.settings, "cloudflare_events_lookback_seconds", 300) or 300))
        start = self._last_end or (current - dt.timedelta(seconds=min(lookback, interval)))
        end = current
        if end <= start:
            start = end - dt.timedelta(seconds=min(lookback, interval))
        token = str(getattr(self.settings, "cloudflare_api_token", "")).strip()
        zone = str(getattr(self.settings, "cloudflare_zone_id", "")).strip()
        url = str(getattr(self.settings, "cloudflare_graphql_url", GRAPHQL_URL) or GRAPHQL_URL)
        timeout = max(1.0, float(getattr(self.settings, "cloudflare_events_timeout_seconds", 5.0) or 5.0))
        owned = client is None
        try:
            import httpx

            if owned:
                client = httpx.AsyncClient(
                    timeout=httpx.Timeout(timeout, connect=3.0),
                    follow_redirects=False,
                    limits=httpx.Limits(max_connections=2, max_keepalive_connections=1),
                )
            assert client is not None
            try:
                response = await client.post(
                    url,
                    json={
                        "query": QUERY,
                        "variables": {"zoneTag": zone, "start": _iso(start), "end": _iso(end)},
                    },
                    headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                )
            finally:
                if owned:
                    await client.aclose()
            if response.status_code != 200:
                raise ValueError("GraphQL request failed")
            counts = parse_action_counts(response.json())
        except Exception as exc:
            self.last_error_type = type(exc).__name__
            record_cloudflare_poll(False)
            log.warning("cloudflare_security_events_poll_failed", error_type=type(exc).__name__)
            return None
        for action, count in counts.items():
            record_cloudflare_event(action, count)
        self._last_end = end
        self.last_success_at = current
        self.last_error_type = ""
        record_cloudflare_poll(True)
        return counts

    async def run_forever(self) -> None:
        import asyncio

        interval = max(60, int(getattr(self.settings, "cloudflare_events_interval_seconds", 300) or 300))
        while True:
            try:
                await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # pragma: no cover - run_once guards
                log.warning("cloudflare_security_events_loop_failed", error_type=type(exc).__name__)
            await asyncio.sleep(interval)
