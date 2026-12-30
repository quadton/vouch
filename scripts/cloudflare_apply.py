#!/usr/bin/env python3
"""Audit, apply and roll back free-plan Cloudflare edge settings for Vouch.

Read-only by default. No paid features are requested and no billing settings
are touched. The API token is read only from the CLOUDFLARE_API_TOKEN
environment variable, is never printed and is never written to the backup.

Examples:
  CLOUDFLARE_API_TOKEN=... CLOUDFLARE_ZONE_ID=... python scripts/cloudflare_apply.py
  CLOUDFLARE_API_TOKEN=... CLOUDFLARE_ZONE_ID=... python scripts/cloudflare_apply.py \\
      --apply --staging --backup cloudflare-backup.json
  ... --apply --enable-bot-fight-mode --enable-always-https
  ... --apply --ssl-mode strict --enable-hsts
  ... --rollback cloudflare-backup.json

The script is designed for a self-hosted origin that is proxied by Cloudflare.
It does not create zones, buy domains, change nameservers or enable billing.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vouch.cloudflare.rules import (  # noqa: E402
    build_custom_rules,
    build_rate_limit_rule,
    merge_vouch_rules,
)

API_BASE = "https://api.cloudflare.com/client/v4"
CUSTOM_PHASE = "http_request_firewall_custom"
RATE_LIMIT_PHASE = "http_ratelimit"
SETTING_NAMES = (
    "ssl",
    "always_use_https",
    "automatic_https_rewrites",
    "security_header",
    "bot_fight_mode",
    "min_tls_version",
    "tls_1_3",
)


class CloudflareError(RuntimeError):
    """Safe API error: status and Cloudflare message only, never headers or tokens."""


class CloudflareAPI:
    def __init__(self, token: str, *, api_base: str = API_BASE, timeout: float = 15.0) -> None:
        if not token:
            raise CloudflareError("CLOUDFLARE_API_TOKEN is required")
        self._token = token
        self._api_base = api_base.rstrip("/")
        self._timeout = timeout

    def request(self, method: str, path: str, payload: Any | None = None) -> dict[str, Any]:
        import httpx

        url = f"{self._api_base}{path}"
        headers = {"Authorization": f"Bearer {self._token}", "Accept": "application/json"}
        try:
            with httpx.Client(timeout=self._timeout, follow_redirects=False) as client:
                response = client.request(method, url, json=payload, headers=headers)
        except httpx.HTTPError as exc:
            raise CloudflareError(f"request failed ({type(exc).__name__})") from exc
        try:
            body = response.json()
        except ValueError:
            body = {}
        if response.status_code >= 400 or (isinstance(body, dict) and body.get("success") is False):
            errors = body.get("errors") if isinstance(body, dict) else None
            message = "request rejected"
            if isinstance(errors, list) and errors and isinstance(errors[0], dict):
                message = str(errors[0].get("message") or message)[:200]
            raise CloudflareError(f"HTTP {response.status_code}: {message}")
        if not isinstance(body, dict):
            raise CloudflareError("unexpected API response")
        return body


def _get_entrypoint(api: CloudflareAPI, zone_id: str, phase: str) -> dict[str, Any] | None:
    try:
        return api.request("GET", f"/zones/{zone_id}/rulesets/phases/{phase}/entrypoint").get("result")
    except CloudflareError as exc:
        if "HTTP 404" in str(exc):
            return None
        raise


def audit_zone(api: CloudflareAPI, zone_id: str) -> dict[str, Any]:
    """Collect existing settings, rulesets and DNS records without changing anything."""
    zone = api.request("GET", f"/zones/{zone_id}").get("result") or {}
    settings: dict[str, Any] = {}
    for name in SETTING_NAMES:
        try:
            result = api.request("GET", f"/zones/{zone_id}/settings/{name}").get("result") or {}
            settings[name] = result.get("value")
        except CloudflareError as exc:
            settings[name] = {"error": str(exc)}
    rulesets: dict[str, Any] = {}
    for phase in (CUSTOM_PHASE, RATE_LIMIT_PHASE, "http_request_firewall_managed"):
        try:
            entry = _get_entrypoint(api, zone_id, phase)
        except CloudflareError as exc:
            rulesets[phase] = {"error": str(exc)}
            continue
        rulesets[phase] = {
            "ruleset_id": entry.get("id") if isinstance(entry, dict) else None,
            "rules": entry.get("rules", []) if isinstance(entry, dict) else [],
        }
    try:
        dnssec = api.request("GET", f"/zones/{zone_id}/dnssec").get("result")
    except CloudflareError as exc:
        dnssec = {"error": str(exc)}
    dns_records: list[dict[str, Any]] = []
    page = 1
    while page <= 20:
        body = api.request("GET", f"/zones/{zone_id}/dns_records?per_page=100&page={page}")
        result = body.get("result") or []
        if not isinstance(result, list):
            break
        for record in result:
            if not isinstance(record, dict):
                continue
            dns_records.append(
                {
                    "id": record.get("id"),
                    "type": record.get("type"),
                    "name": record.get("name"),
                    "content": record.get("content"),
                    "proxied": record.get("proxied"),
                    "ttl": record.get("ttl"),
                    "priority": record.get("priority"),
                }
            )
        info = body.get("result_info") or {}
        if page >= int(info.get("total_pages") or 1):
            break
        page += 1
    return {
        "captured_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "zone": {
            "id": zone.get("id"),
            "name": zone.get("name"),
            "status": zone.get("status"),
            "plan": (zone.get("plan") or {}).get("name") if isinstance(zone.get("plan"), dict) else None,
            "name_servers": zone.get("name_servers"),
        },
        "settings": settings,
        "rulesets": rulesets,
        "dnssec": dnssec,
        "dns_records": dns_records,
    }


def _put_phase_rules(api: CloudflareAPI, zone_id: str, phase: str, rules: list[dict[str, Any]]) -> dict[str, Any]:
    body = api.request(
        "PUT",
        f"/zones/{zone_id}/rulesets/phases/{phase}/entrypoint",
        {"rules": rules},
    )
    return body.get("result") or {}


def apply_rules(api: CloudflareAPI, zone_id: str, *, staging: bool = False) -> dict[str, Any]:
    """Merge Vouch custom rules and the single free rate-limiting rule."""
    summary: dict[str, Any] = {}
    existing_custom = _get_entrypoint(api, zone_id, CUSTOM_PHASE)
    current_rules = existing_custom.get("rules", []) if isinstance(existing_custom, dict) else []
    merged_custom = merge_vouch_rules(current_rules, build_custom_rules(staging=staging))
    result = _put_phase_rules(api, zone_id, CUSTOM_PHASE, merged_custom)
    summary["custom_rules"] = {
        "ruleset_id": result.get("id"),
        "applied": [rule["ref"] for rule in build_custom_rules(staging=staging)],
        "action_mode": "staging_log" if staging else "enforced",
    }

    existing_rl = _get_entrypoint(api, zone_id, RATE_LIMIT_PHASE)
    rl_rules = existing_rl.get("rules", []) if isinstance(existing_rl, dict) else []
    merged_rl = merge_vouch_rules(rl_rules, [build_rate_limit_rule()])
    try:
        rl_result = _put_phase_rules(api, zone_id, RATE_LIMIT_PHASE, merged_rl)
        summary["rate_limit"] = {"ruleset_id": rl_result.get("id"), "applied": ["vouch_auth_rate_limit"]}
    except CloudflareError as exc:
        summary["rate_limit"] = {
            "applied": [],
            "error": str(exc),
            "note": "Free plans include one rate-limiting rule; existing rules were not removed.",
        }
    return summary


def update_setting(api: CloudflareAPI, zone_id: str, setting: str, value: Any) -> Any:
    result = api.request("PATCH", f"/zones/{zone_id}/settings/{setting}", {"value": value}).get("result") or {}
    return result.get("value", value)


def enable_dnssec(api: CloudflareAPI, zone_id: str) -> dict[str, Any]:
    result = api.request("PATCH", f"/zones/{zone_id}/dnssec", {"status": "active"}).get("result") or {}
    return {
        "status": result.get("status"),
        "ds": result.get("ds"),
        "digest_algorithm": result.get("digest_algorithm"),
        "digest_type": result.get("digest_type"),
        "key_tag": result.get("key_tag"),
        "algorithm": result.get("algorithm"),
        "public_key": result.get("public_key"),
        "note": "Add the DS record at your registrar to finish DNSSEC activation.",
    }


def apply_settings(
    api: CloudflareAPI,
    zone_id: str,
    *,
    ssl_mode: str = "",
    enable_always_https: bool = False,
    enable_hsts: bool = False,
    enable_bot_fight_mode: bool = False,
    enable_dnssec_flag: bool = False,
) -> dict[str, Any]:
    changed: dict[str, Any] = {}
    if ssl_mode in ("strict", "full"):
        changed["ssl"] = update_setting(api, zone_id, "ssl", ssl_mode)
    if enable_always_https:
        changed["always_use_https"] = update_setting(api, zone_id, "always_use_https", "on")
        changed["automatic_https_rewrites"] = update_setting(api, zone_id, "automatic_https_rewrites", "on")
    if enable_hsts:
        changed["security_header"] = update_setting(
            api,
            zone_id,
            "security_header",
            {
                "strict_transport_security": {
                    "enabled": True,
                    "max_age": 15552000,
                    "include_subdomains": True,
                    "preload": False,
                    "nosniff": True,
                }
            },
        )
    if enable_bot_fight_mode:
        changed["bot_fight_mode"] = update_setting(api, zone_id, "bot_fight_mode", "on")
    if enable_dnssec_flag:
        changed["dnssec"] = enable_dnssec(api, zone_id)
    return changed


def rollback(api: CloudflareAPI, zone_id: str, backup: dict[str, Any]) -> dict[str, Any]:
    """Restore settings and rulesets recorded by audit_zone()."""
    restored: dict[str, Any] = {"settings": {}, "rulesets": {}}
    for name, value in (backup.get("settings") or {}).items():
        if name not in SETTING_NAMES or isinstance(value, dict):
            continue
        try:
            restored["settings"][name] = update_setting(api, zone_id, name, value)
        except CloudflareError as exc:
            restored["settings"][name] = {"error": str(exc)}
    for phase in (CUSTOM_PHASE, RATE_LIMIT_PHASE):
        entry = (backup.get("rulesets") or {}).get(phase)
        if not isinstance(entry, dict):
            continue
        rules = entry.get("rules")
        if not isinstance(rules, list):
            continue
        try:
            result = _put_phase_rules(api, zone_id, phase, rules)
            restored["rulesets"][phase] = {"ruleset_id": result.get("id"), "rules": len(rules)}
        except CloudflareError as exc:
            restored["rulesets"][phase] = {"error": str(exc)}
    dnssec = backup.get("dnssec")
    if isinstance(dnssec, dict) and dnssec.get("status") == "disabled":
        try:
            api.request("PATCH", f"/zones/{zone_id}/dnssec", {"status": "disabled"})
            restored["dnssec"] = "disabled"
        except CloudflareError as exc:
            restored["dnssec"] = {"error": str(exc)}
    return restored


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, sort_keys=True, default=str))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit/apply/rollback free Cloudflare settings for Vouch")
    parser.add_argument("--zone-id", default=os.getenv("CLOUDFLARE_ZONE_ID", "").strip(), help="Cloudflare zone ID")
    parser.add_argument("--apply", action="store_true", help="Apply Vouch WAF and rate-limit rules (writes)")
    parser.add_argument("--staging", action="store_true", help="Use log action for pattern rules during rollout")
    parser.add_argument("--backup", default="cloudflare-backup.json", help="Backup file path (never commit)")
    parser.add_argument("--rollback", default="", help="Restore from a backup JSON file")
    parser.add_argument(
        "--ssl-mode", choices=["", "full", "strict"], default="", help="Set SSL mode (verify cert first)"
    )
    parser.add_argument("--enable-always-https", action="store_true", help="Enable Always Use HTTPS and rewrites")
    parser.add_argument("--enable-hsts", action="store_true", help="Enable HSTS after HTTPS is verified")
    parser.add_argument("--enable-bot-fight-mode", action="store_true", help="Enable Bot Fight Mode (free)")
    parser.add_argument("--enable-dnssec", action="store_true", help="Enable DNSSEC and print DS record")
    args = parser.parse_args(argv)

    token = os.getenv("CLOUDFLARE_API_TOKEN", "").strip()
    if not token:
        print("CLOUDFLARE_API_TOKEN is not set. Export a scoped token in the environment.", file=sys.stderr)
        return 2
    if not args.zone_id:
        print("CLOUDFLARE_ZONE_ID or --zone-id is required.", file=sys.stderr)
        return 2
    api = CloudflareAPI(token)
    try:
        if args.rollback:
            backup = json.loads(Path(args.rollback).read_text(encoding="utf-8"))
            _print_json({"rolled_back": rollback(api, args.zone_id, backup)})
            return 0
        if not args.apply:
            current = audit_zone(api, args.zone_id)
            _print_json(current)
            print(
                "Read-only audit complete. Use --apply (optionally --staging) to add Vouch rules.",
                file=sys.stderr,
            )
            return 0
        backup = audit_zone(api, args.zone_id)
        backup_path = Path(args.backup)
        backup_path.write_text(json.dumps(backup, indent=2, sort_keys=True, default=str), encoding="utf-8")
        rules_summary = apply_rules(api, args.zone_id, staging=args.staging)
        settings_summary = apply_settings(
            api,
            args.zone_id,
            ssl_mode=args.ssl_mode,
            enable_always_https=args.enable_always_https,
            enable_hsts=args.enable_hsts,
            enable_bot_fight_mode=args.enable_bot_fight_mode,
            enable_dnssec_flag=args.enable_dnssec,
        )
        _print_json(
            {
                "zone": backup.get("zone"),
                "backup": str(backup_path),
                "rules": rules_summary,
                "settings": settings_summary,
            }
        )
        return 0
    except (CloudflareError, OSError, ValueError) as exc:
        print(f"Cloudflare operation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
