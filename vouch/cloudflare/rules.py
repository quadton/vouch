"""Cloudflare free-plan WAF and rate-limiting rule builders.

These rules target the Vouch HTTP surface (verification pages, OAuth callback,
appeal form, dashboard, API, metrics) without matching legitimate OAuth,
verification, dashboard or health-check traffic. Only free-plan constructs
are used: custom rules and one rate-limiting rule (no managed paid rulesets).
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

VOUCH_RULE_PREFIX = "vouch_"

# Kept simple and specific. Applied in order; all are non-conflicting.
_RULE_SPECS: list[dict[str, Any]] = [
    {
        "ref": "vouch_sensitive_files",
        "description": "Vouch: block probes for sensitive or nonexistent files",
        "action": "block",
        "staging_action": "log",
        "expression": (
            '(http.request.uri.path matches "(?i)(?:^|/)(?:\\.env(?:\\..*)?|\\.git(?:/|$)|\\.svn(?:/|$)|'
            "wp-admin|wp-login\\.php|phpmyadmin|xmlrpc\\.php|server-status|actuator(?:/|$)|"
            'docker-compose\\.ya?ml|config\\.json|backup\\.(?:sql|zip|tar|gz))")'
        ),
    },
    {
        "ref": "vouch_sqli_patterns",
        "description": "Vouch: challenge common SQL injection patterns",
        "action": "managed_challenge",
        "staging_action": "log",
        "expression": (
            '(http.request.uri.path matches "(?i)(union(?:\\s|%20|\\+)+select|(?:sleep|benchmark)\\s*\\(|'
            "information_schema|xp_cmdshell|(?:'|%27)\\s*(?:or|and)\\s+\\d+\\s*=\\s*\\d+)\") or "
            '(http.request.uri.query matches "(?i)(union(?:\\s|%20|\\+)+select|(?:sleep|benchmark)\\s*\\(|'
            "information_schema|xp_cmdshell|(?:'|%27)\\s*(?:or|and)\\s+\\d+\\s*=\\s*\\d+)\")"
        ),
    },
    {
        "ref": "vouch_xss_patterns",
        "description": "Vouch: challenge common cross-site scripting patterns",
        "action": "managed_challenge",
        "staging_action": "log",
        "expression": (
            '(http.request.uri.path matches "(?i)(<script|%3cscript|javascript:|onerror\\s*=|onload\\s*=)") or '
            '(http.request.uri.query matches "(?i)(<script|%3cscript|javascript:|onerror\\s*=|onload\\s*=|document\\.cookie)")'
        ),
    },
    {
        "ref": "vouch_malformed_requests",
        "description": "Vouch: block malformed requests and traversal probes",
        "action": "block",
        "staging_action": "log",
        "expression": (
            '(http.request.method in {"TRACE" "TRACK" "CONNECT"} or http.request.uri.path contains "../" '
            'or http.request.uri.path contains "%00" or http.request.uri.path contains "%5c")'
        ),
    },
    {
        "ref": "vouch_scanner_user_agents",
        "description": "Vouch: challenge known scanner user agents",
        "action": "managed_challenge",
        "staging_action": "log",
        "expression": '(http.user_agent matches "(?i)(sqlmap|nikto|nmap|masscan|acunetix|nessus|zgrab|nuclei)")',
    },
]

RATE_LIMIT_REF = "vouch_auth_rate_limit"
RATE_LIMIT_REQUESTS_PER_PERIOD = 40
RATE_LIMIT_PERIOD_SECONDS = 60
RATE_LIMIT_MITIGATION_SECONDS = 60


def build_custom_rules(*, staging: bool = False) -> list[dict[str, Any]]:
    """Return the five free-plan custom rules for the request firewall phase.

    ``staging`` uses the non-disruptive ``log`` action where available so the
    rules can be observed before enforcement.
    """
    rules: list[dict[str, Any]] = []
    for spec in _RULE_SPECS:
        rules.append(
            {
                "ref": spec["ref"],
                "description": spec["description"],
                "expression": spec["expression"],
                "action": spec["staging_action"] if staging else spec["action"],
                "enabled": True,
            }
        )
    return rules


def build_rate_limit_rule() -> dict[str, Any]:
    """Return the single free-plan rate-limiting rule for public auth/verify endpoints."""
    return {
        "ref": RATE_LIMIT_REF,
        "description": "Vouch: limit repeated requests to sign-in, OAuth, appeal and verification endpoints",
        "expression": ('(http.request.uri.path in {"/auth/login" "/auth/callback" "/appeal" "/api/verify/check"})'),
        "action": "managed_challenge",
        "enabled": True,
        "ratelimit": {
            "characteristics": ["ip.src"],
            "period": RATE_LIMIT_PERIOD_SECONDS,
            "requests_per_period": RATE_LIMIT_REQUESTS_PER_PERIOD,
            "mitigation_timeout": RATE_LIMIT_MITIGATION_SECONDS,
        },
    }


_WRITABLE_RULE_KEYS = (
    "ref",
    "expression",
    "action",
    "description",
    "enabled",
    "action_parameters",
    "ratelimit",
    "logging",
    "exposed_credential_check",
)


def _rule_payload(rule: dict[str, Any]) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    for key in _WRITABLE_RULE_KEYS:
        if key in rule and rule[key] is not None:
            clean[key] = deepcopy(rule[key])
    return clean


def merge_vouch_rules(
    existing: list[dict[str, Any]] | None,
    new_rules: list[dict[str, Any]],
    *,
    prefix: str = VOUCH_RULE_PREFIX,
) -> list[dict[str, Any]]:
    """Keep unrelated existing rules and replace only Vouch-managed rules.

    Rules with a ref starting with ``prefix`` are replaced by ``new_rules``;
    every other existing rule is preserved in its original order.
    """
    merged: list[dict[str, Any]] = []
    for rule in existing or []:
        if not isinstance(rule, dict):
            continue
        ref = str(rule.get("ref") or "")
        if ref.startswith(prefix):
            continue
        merged.append(_rule_payload(rule))
    for rule in new_rules:
        if isinstance(rule, dict):
            merged.append(_rule_payload(rule))
    return merged


def remove_vouch_rules(
    existing: list[dict[str, Any]] | None,
    *,
    prefix: str = VOUCH_RULE_PREFIX,
) -> list[dict[str, Any]]:
    return merge_vouch_rules(existing, [], prefix=prefix)
