"""Guild settings validation shared by the dashboard forms and the JSON API."""

from __future__ import annotations

from typing import Any

from ..logging_system import CATEGORIES, normalize_log_categories
from ..scoring import DEFAULT_WEIGHTS


def _opt_int(value: Any, name: str, errors: list[str], minimum: int = 0, maximum: int = 10**20) -> int | None:
    if value is None or str(value).strip() == "":
        return None
    try:
        num = int(str(value).strip())
    except ValueError:
        errors.append(f"{name} must be a whole number")
        return None
    if num < minimum or num > maximum:
        errors.append(f"{name} must be between {minimum} and {maximum}")
        return None
    return num


def parse_settings(raw: dict[str, Any], current: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Return (fields_to_update, errors). Missing keys keep their current value."""
    errors: list[str] = []

    def get(key: str, default: Any = None) -> Any:
        return raw[key] if key in raw else current.get(key, default)

    fields: dict[str, Any] = {}
    for key, label in (
        ("verified_role_id", "Verified role ID"),
        ("verification_channel_id", "Verification channel ID"),
        ("log_channel_id", "Log channel ID"),
    ):
        fields[key] = _opt_int(get(key), label, errors)

    review_at = _opt_int(get("review_threshold", 25), "Review threshold", errors, 0, 1000)
    block_at = _opt_int(get("block_threshold", 55), "Block threshold", errors, 1, 2000)
    if review_at is not None:
        fields["review_threshold"] = review_at
    if block_at is not None:
        fields["block_threshold"] = block_at
    if review_at is not None and block_at is not None and block_at <= review_at:
        errors.append("Block threshold must be greater than the review threshold")

    for key, label in (
        ("hash_retention_days", "Hash retention (days)"),
        ("review_retention_days", "Review card retention (days)"),
        ("log_retention_days", "Log retention (days)"),
    ):
        default = 90 if key == "hash_retention_days" else 30
        val = _opt_int(get(key, current.get(key, default)), label, errors, 1, 3650)
        if val is not None:
            fields[key] = val

    min_age = _opt_int(
        get("min_account_age_days", current.get("min_account_age_days", 0)),
        "Minimum account age (days)",
        errors,
        0,
        3650,
    )
    if min_age is not None:
        fields["min_account_age_days"] = min_age

    alt_policy = str(get("alt_policy", current.get("alt_policy", "standard")) or "standard").strip().lower()
    if alt_policy not in {"standard", "high_risk_review", "strict"}:
        errors.append("Anti-alt policy must be standard, high_risk_review or strict")
    else:
        fields["alt_policy"] = alt_policy

    log_cats = current.get("log_categories") if isinstance(current.get("log_categories"), dict) else {}
    raw_cats: dict[str, Any] = {}
    if isinstance(raw.get("log_categories"), dict):
        raw_cats = raw["log_categories"]
    else:
        for cat in CATEGORIES:
            form_key = f"log_cat_{cat}"
            if form_key in raw:
                raw_cats[cat] = str(raw[form_key]).lower() in {"1", "true", "yes", "on"}
    if raw_cats:
        fields["log_categories"] = normalize_log_categories(raw_cats, log_cats)

    weights_in = raw.get("weights")
    weights = dict(current.get("weights") or {})
    if isinstance(weights_in, dict):
        for key, default in DEFAULT_WEIGHTS.items():
            if key in weights_in:
                val = _opt_int(weights_in[key], f"weight {key}", errors, 0, 1000)
                if val is not None:
                    weights[key] = val
    else:
        # Form-encoded: weight_<key>
        for key in DEFAULT_WEIGHTS:
            form_key = f"weight_{key}"
            if form_key in raw:
                val = _opt_int(raw[form_key], f"weight {key}", errors, 0, 1000)
                if val is not None:
                    weights[key] = val
    # Keep only known weights; store only overrides that differ from default
    fields["weights"] = {k: v for k, v in weights.items() if k in DEFAULT_WEIGHTS and v != DEFAULT_WEIGHTS[k]}

    name = raw.get("name")
    if isinstance(name, str) and name.strip():
        fields["name"] = name.strip()[:100]

    return fields, errors
