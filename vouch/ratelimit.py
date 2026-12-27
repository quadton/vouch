"""Small in-memory sliding-window rate limiter (single process, no Redis)."""
from __future__ import annotations

import time
from collections import defaultdict, deque


class RateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._last_prune = time.monotonic()

    def allow(self, key: str, limit: int, window_seconds: float) -> bool:
        now = time.monotonic()
        self._prune(now)
        bucket = self._hits[key]
        cutoff = now - window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= limit:
            return False
        bucket.append(now)
        return True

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
        self._last_prune = now
