from __future__ import annotations

import time

import pytest

from vouch.crypto import (
    constant_time_equals,
    fingerprint_hash,
    hmac_hash,
    ip_hashes,
    ip_subnet_text,
    new_token,
    normalize_ip,
    sign_value,
    token_hash,
    verify_value,
    verify_signed_value_ignore_expiry,
)

SECRET = "unit-test-secret"


def test_hashes_are_stable_and_peppered():
    a = hmac_hash("pepper-a", "value", "ip")
    b = hmac_hash("pepper-a", "value", "ip")
    c = hmac_hash("pepper-b", "value", "ip")
    d = hmac_hash("pepper-a", "value", "subnet")
    assert a == b
    assert a != c
    assert a != d
    assert len(a) == 64
    assert "value" not in a
    with pytest.raises(ValueError):
        hmac_hash("", "value")


def test_ip_hashes_normalize_and_split_subnet():
    ip_hash, subnet_hash = ip_hashes(SECRET, "203.0.113.5")
    mapped_hash, mapped_subnet = ip_hashes(SECRET, "::ffff:203.0.113.5")
    other_ip, same_subnet = ip_hashes(SECRET, "203.0.113.200")
    assert ip_hash == mapped_hash
    assert subnet_hash == mapped_subnet
    assert ip_hash != other_ip
    assert subnet_hash == same_subnet
    assert "203.0.113" not in ip_hash and "203.0.113" not in subnet_hash
    assert normalize_ip(" 203.0.113.5 ") == "203.0.113.5"
    assert normalize_ip("::ffff:203.0.113.5") == "203.0.113.5"
    assert ip_subnet_text("198.51.100.77") == "198.51.100.0/24"
    assert ip_subnet_text("2001:db8:1:2:3:4:5:6") == "2001:db8:1:2::/64"
    with pytest.raises(ValueError):
        normalize_ip("not-an-ip")


def test_fingerprint_hash_never_contains_raw_value():
    raw = "Mozilla/5.0 secret device string"
    hashed = fingerprint_hash(SECRET, raw)
    assert len(hashed) == 64
    assert "Mozilla" not in hashed
    assert fingerprint_hash(SECRET, raw) == hashed


def test_token_hash_and_new_token():
    t1, t2 = new_token(), new_token()
    assert t1 != t2
    assert token_hash(SECRET, t1) != token_hash(SECRET, t2)
    assert token_hash(SECRET, t1) == token_hash(SECRET, t1)
    assert len(token_hash(SECRET, t1)) == 64
    assert t1 not in token_hash(SECRET, t1)


def test_signed_values_roundtrip_and_tamper():
    token = sign_value(SECRET, "session", {"uid": 42, "csrf": "abc"}, ttl_seconds=60)
    payload = verify_value(SECRET, "session", token)
    assert payload is not None
    assert payload["uid"] == 42 and payload["csrf"] == "abc"
    # Wrong purpose, wrong secret, tampered body and tampered signature all fail
    assert verify_value(SECRET, "other", token) is None
    assert verify_value("another-secret", "session", token) is None
    body, sig = token.rsplit(".", 1)
    assert verify_value(SECRET, "session", body + "x." + sig) is None
    assert verify_value(SECRET, "session", body + "." + sig[:-2] + "AA") is None
    assert verify_value(SECRET, "session", "garbage") is None


def test_signed_value_expiry():
    expired = sign_value(SECRET, "session", {"uid": 1}, ttl_seconds=-5)
    assert verify_value(SECRET, "session", expired) is None
    # Ignoring expiry still verifies the signature
    data = verify_signed_value_ignore_expiry(SECRET, "session", expired)
    assert data is not None and data["uid"] == 1
    live = sign_value(SECRET, "session", {"uid": 2}, ttl_seconds=30)
    time.sleep(0.01)
    assert verify_value(SECRET, "session", live)["uid"] == 2


def test_constant_time_equals():
    assert constant_time_equals("abc", "abc") is True
    assert constant_time_equals("abc", "abd") is False
