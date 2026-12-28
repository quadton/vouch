"""Cryptographic helpers.

Rules enforced here:
- Raw IPs, raw /24 subnets and raw browser fingerprints are NEVER stored.
  They are HMAC-SHA256 hashed with the server-side HASH_PEPPER before they
  reach the database or the audit log.
- One-time verification tokens and session cookies are signed with keys
  derived from SESSION_SECRET using domain separation.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import secrets
import time
from typing import Any


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _derive(secret: str, purpose: str) -> bytes:
    """Domain-separated key derivation from one secret."""
    return hmac.new(secret.encode(), purpose.encode(), hashlib.sha256).digest()


# --------------------------------------------------------------------------
# Hashing (peppered HMAC-SHA256)
# --------------------------------------------------------------------------


def hmac_hash(pepper: str, value: str, purpose: str = "generic") -> str:
    """Return a hex HMAC-SHA256. `purpose` separates hash namespaces."""
    if not pepper:
        raise ValueError("HASH_PEPPER is not configured")
    msg = f"{purpose}:{value}".encode()
    return hmac.new(pepper.encode(), msg, hashlib.sha256).hexdigest()


def normalize_ip(raw_ip: str) -> str:
    """Canonical text form of an IP address. Raises ValueError if invalid."""
    ip = ipaddress.ip_address(raw_ip.strip())
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip)


def ip_subnet_text(raw_ip: str, prefix_v4: int = 24, prefix_v6: int = 64) -> str:
    """Return the network text for the /24 (IPv4) or /64 (IPv6) subnet."""
    ip = ipaddress.ip_address(normalize_ip(raw_ip))
    prefix = prefix_v4 if ip.version == 4 else prefix_v6
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def ip_hashes(pepper: str, raw_ip: str) -> tuple[str, str]:
    """Return (exact IP hash, subnet hash). The raw IP is not kept."""
    ip_text = normalize_ip(raw_ip)
    exact = hmac_hash(pepper, ip_text, "ip")
    subnet = hmac_hash(pepper, ip_subnet_text(ip_text), "subnet")
    return exact, subnet


def fingerprint_hash(pepper: str, fingerprint: str) -> str:
    """Hash a browser fingerprint string."""
    return hmac_hash(pepper, fingerprint.strip(), "fingerprint")


def device_fingerprint_hash(pepper: str, fingerprint: str) -> str:
    """Hash the stable device fingerprint (separate namespace from the legacy one)."""
    return hmac_hash(pepper, fingerprint.strip(), "device-fingerprint")


def token_hash(session_secret: str, token: str) -> str:
    """Hash a one-time verification token for storage/lookup."""
    return hmac.new(_derive(session_secret, "token-lookup"), token.encode(), hashlib.sha256).hexdigest()


def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


# --------------------------------------------------------------------------
# Signed values (cookies, OAuth state, one-time tokens)
# --------------------------------------------------------------------------


def sign_value(secret: str, purpose: str, payload: dict[str, Any], ttl_seconds: int) -> str:
    """Create a compact signed token: base64(payload).base64(hmac)."""
    body = dict(payload)
    body["exp"] = int(time.time()) + ttl_seconds
    raw = json.dumps(body, separators=(",", ":"), sort_keys=True).encode()
    key = _derive(secret, purpose)
    sig = hmac.new(key, raw, hashlib.sha256).digest()
    return f"{_b64e(raw)}.{_b64e(sig)}"


def verify_value(secret: str, purpose: str, token: str) -> dict[str, Any] | None:
    """Verify signature and expiry. Returns the payload or None."""
    if not token or "." not in token:
        return None
    raw_b64, sig_b64 = token.rsplit(".", 1)
    try:
        raw = _b64d(raw_b64)
        sig = _b64d(sig_b64)
    except Exception:
        return None
    key = _derive(secret, purpose)
    expected = hmac.new(key, raw, hashlib.sha256).digest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        payload = json.loads(raw)
    except Exception:
        return None
    if not isinstance(payload, dict) or int(payload.get("exp", 0)) < int(time.time()):
        return None
    return payload


def verify_signed_value_ignore_expiry(secret: str, purpose: str, token: str) -> dict[str, Any] | None:
    """Like verify_value but ignores expiry (used when an action carries its own expiry)."""
    if not token or "." not in token:
        return None
    raw_b64, sig_b64 = token.rsplit(".", 1)
    try:
        raw = _b64d(raw_b64)
        sig = _b64d(sig_b64)
    except Exception:
        return None
    key = _derive(secret, purpose)
    expected = hmac.new(key, raw, hashlib.sha256).digest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        payload = json.loads(raw)
    except Exception:
        return None
    return payload if isinstance(payload, dict) else None


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())
