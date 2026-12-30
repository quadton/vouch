"""Rate limiting and abuse protection.

Uses Redis (shared, async) when ``REDIS_URL`` is configured and the optional
``redis`` package is installed. Otherwise it falls back to an in-memory
sliding window suitable for a single-process deployment. Progressive cooldowns
slow repeated abuse without permanently banning a shared public address.
"""

from __future__ import annotations

import logging
import time
from collections import defaultdict, deque
from typing import Any

log = logging.getLogger("vouch.ratelimit")


class RateLimiter:
    def __init__(self, *, redis_url: str = "", namespace: str = "vouch") -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._denials: dict[str, int] = defaultdict(int)
        self._blocked_until: dict[str, float] = {}
        self._last_prune = time.monotonic()
        self._redis: Any = None
        self._redis_url = redis_url
        self.namespace = namespace
        self.backend = "memory"
        if redis_url:
            try:
                import redis.asyncio as redis_asyncio  # type: ignore

                self._redis = redis_asyncio.from_url(
                    redis_url,
                    encoding="utf-8",
                    decode_responses=True,
                    socket_timeout=1.5,
                    socket_connect_timeout=1.5,
                )
                self.backend = "redis"
            except Exception:
                log.warning("Redis rate-limit backend unavailable; using in-memory limiter")
                self._redis = None

    def allow(self, key: str, limit: int, window_seconds: float) -> bool:
        """In-memory sliding window with progressive cooldown."""
        now = time.monotonic()
        self._prune(now)
        blocked = self._blocked_until.get(key)
        if blocked is not None:
            if blocked > now:
                return False
            self._blocked_until.pop(key, None)
            self._denials.pop(key, None)
        bucket = self._hits[key]
        cutoff = now - window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= max(1, int(limit)):
            self._denials[key] += 1
            denials = self._denials[key]
            if denials >= 3:
                # Progressive cooldown: 1x, 2x, 4x the base window, capped.
                multiplier = min(4, 2 ** ((denials - 3) // 2))
                self._blocked_until[key] = now + window_seconds * multiplier
            return False
        bucket.append(now)
        return True

    async def allow_async(self, key: str, limit: int, window_seconds: float) -> bool:
        if self._redis is not None:
            try:
                return await self._allow_redis(key, limit, window_seconds)
            except Exception:
                log.warning("Redis rate-limit check failed; falling back to memory for one request")
        return self.allow(key, limit, window_seconds)

    async def _allow_redis(self, key: str, limit: int, window_seconds: float) -> bool:
        full_key = f"{self.namespace}:rl:{key}"
        window = max(1, int(window_seconds * 1000))
        # Atomic sliding-window counter via a sorted set.
        script = """
        local now = tonumber(ARGV[1])
        local window = tonumber(ARGV[2])
        local limit = tonumber(ARGV[3])
        redis.call('ZREMRANGEBYSCORE', KEYS[1], 0, now - window)
        local count = redis.call('ZCARD', KEYS[1])
        if count >= limit then
            return 0
        end
        redis.call('ZADD', KEYS[1], now, ARGV[4])
        redis.call('PEXPIRE', KEYS[1], window + 1000)
        return 1
        """
        member = f"{time.time_ns()}:{id(self)}"
        result = await self._redis.eval(
            script, 1, full_key, int(time.time() * 1000), window, max(1, int(limit)), member
        )
        return bool(result)

    def _prune(self, now: float) -> None:
        if now - self._last_prune < 300:
            return
        cutoff = now - 86400
        for key in list(self._hits.keys()):
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if not bucket:
                del self._hits[key]
        for key in list(self._blocked_until.keys()):
            if self._blocked_until[key] <= now:
                self._blocked_until.pop(key, None)
                self._denials.pop(key, None)
        active = set(self._hits) | set(self._blocked_until)
        for key in list(self._denials.keys()):
            if key not in active:
                self._denials.pop(key, None)
        self._last_prune = now

    async def close(self) -> None:
        if self._redis is not None:
            try:
                await self._redis.aclose()
            except Exception:
                pass
            self._redis = None
