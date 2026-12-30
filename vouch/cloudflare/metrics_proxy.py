"""Small indirection so Cloudflare modules can record metrics without cycles."""

from __future__ import annotations

from ..monitoring.metrics import record_turnstile_result

__all__ = ["record_turnstile_result"]
