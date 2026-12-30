"""Real-PostgreSQL smoke test for the repository + verify service.

Not part of the normal test suite because it needs a local PostgreSQL server.
Run with the pgserver package installed:  python scripts/smoke_db.py
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pgserver  # type: ignore

from tests.conftest import make_settings
from tests.fakes import FakeIntel
from vouch.crypto import ip_hashes, new_token, token_hash
from vouch.db import Repository
from vouch.intel.local import is_hosting, is_tor
from vouch.verify_service import DISCORD_EPOCH_MS, CheckInput, perform_check

UTC = dt.timezone.utc
GUILD = 1001


def old_id(offset: int = 0) -> int:
    ms = int((dt.datetime.now(UTC) - dt.timedelta(days=400)).timestamp() * 1000)
    return ((ms - DISCORD_EPOCH_MS) << 22) | offset


async def main() -> None:
    data_dir = Path("/tmp/vouch-smoke-pgdata")
    if data_dir.exists():
        shutil.rmtree(data_dir, ignore_errors=True)
    server = pgserver.get_server(str(data_dir), cleanup_mode="stop")
    repo = await Repository.connect(server.get_uri())
    try:
        applied = await repo.run_migrations()
        expected = sorted(path.name for path in (ROOT / "migrations").glob("*.sql"))
        assert applied == expected, (applied, expected)
        assert await repo.run_migrations() == []
        settings = make_settings()

        guild = await repo.ensure_guild(GUILD, "Smoke Server")
        assert guild["review_threshold"] == 25 and guild["block_threshold"] == 55
        await repo.update_guild(
            GUILD, {"verified_role_id": 4242, "verification_channel_id": 4343, "log_channel_id": 4444}
        )
        await repo.update_guild(GUILD, {"weights": {"ip_vpn": 25}})
        guild = await repo.get_guild(GUILD)
        assert guild["verified_role_id"] == 4242 and guild["weights"] == {"ip_vpn": 25}

        # Token lifecycle
        raw = new_token()
        th = token_hash(settings.session_secret, raw)
        await repo.create_token(
            th, GUILD, old_id(1), "invite-a", "invite", dt.datetime.now(UTC) + dt.timedelta(hours=1)
        )
        assert await repo.consume_token(th, dt.datetime.now(UTC)) is True
        assert await repo.consume_token(th, dt.datetime.now(UTC)) is False
        assert (await repo.get_token(th))["used_at"] is not None

        intel = FakeIntel()
        intel.default.flags = set()

        async def verify(discord_id: int, username: str, ip: str, fp: str) -> dict:
            v = await repo.create_verification(GUILD, discord_id, username, "", "invite-a", "invite", None, 30)
            outcome = await perform_check(
                repo,
                settings,
                intel,
                v,
                guild,
                {"id": discord_id, "username": username, "global_name": "", "avatar": "abc"},
                CheckInput(raw_ip=ip, fingerprint=fp, browser_timezone="America/New_York"),
            )
            return outcome

        # 1. Clean pass
        a_id = old_id(1)
        out_a = await verify(a_id, "alice", "203.0.113.9", "device-alice")
        assert out_a.status == "approved" and out_a.points == 0, out_a
        assert (await repo.get_verification(out_a.verification["id"]))["card"]["clean_pct"] == 100
        ip_a, subnet_a = ip_hashes(settings.hash_pepper, "203.0.113.9")
        matches = await repo.find_hash_matches(GUILD, "ip", ip_a)
        assert len(matches) == 1 and matches[0]["status"] == "verified" and matches[0]["discord_id"] == a_id
        assert await repo.recent_join_count(GUILD, "invite-a", dt.datetime.now(UTC) - dt.timedelta(minutes=10)) == 1
        grants = await repo.pending_role_grants()
        assert [g["discord_id"] for g in grants] == [a_id]
        logs = await repo.pending_log_posts()
        assert len(logs) == 1 and isinstance(logs[0]["card"], dict)
        await repo.mark_role_applied(logs[0]["id"])
        await repo.mark_log_posted(logs[0]["id"])
        assert await repo.pending_role_grants() == [] and await repo.pending_log_posts() == []

        # 2. Same IP, different device -> verified IP (+25) and subnet (+10) -> review
        b_id = old_id(2)
        out_b = await verify(b_id, "bob", "203.0.113.9", "device-bob")
        assert out_b.status == "review" and out_b.points == 35, out_b
        assert out_b.clean_pct == 65 and out_b.card["clean_pct"] == 65, out_b
        assert any(
            link["discord_id"] == a_id and link["relation"] == "shares network with a verified member"
            for link in out_b.card["linked_accounts"]
        )
        assert await repo.recent_ip_accounts(GUILD, ip_a, dt.datetime.now(UTC) - dt.timedelta(minutes=15)) == 2

        # 3. Confirm alt -> banned list, banned hashes, clean_pct 0, alice flagged
        confirmed = await repo.confirm_alt(out_b.verification["id"], 555, "mod", "alt of alice")
        assert confirmed["status"] == "banned"
        assert confirmed["clean_pct"] == 0 and confirmed["card"]["clean_pct"] == 0
        assert confirmed["card"]["verdict"] == "block"
        stored_confirmed = await repo.get_verification(out_b.verification["id"])
        assert stored_confirmed["clean_pct"] == 0 and stored_confirmed["card"]["clean_pct"] == 0
        assert a_id in confirmed["flagged_linked_accounts"]
        banned = await repo.list_banned(GUILD)
        assert [b["discord_id"] for b in banned] == [b_id]
        flags = await repo.list_flags(GUILD)
        assert [f["discord_id"] for f in flags] == [a_id]
        pending_flags = await repo.flags_pending_role_removal()
        assert [f["discord_id"] for f in pending_flags] == [a_id]
        await repo.mark_flag_role_removed(pending_flags[0]["id"])
        assert await repo.flags_pending_role_removal() == []
        # The banned account's own name is excluded from its own later checks
        assert await repo.banned_names(GUILD, exclude_discord_id=b_id) == []
        assert await repo.banned_names(GUILD) == ["bob"]

        # 4. New account on same IP and bob's device -> inherited banned hashes -> blocked
        c_id = old_id(3)
        out_c = await verify(c_id, "carol", "203.0.113.9", "device-bob")
        assert out_c.status == "blocked" and out_c.verdict == "block", out_c
        fired = (
            set(out_c.card_signals()) if hasattr(out_c, "card_signals") else {s["key"] for s in out_c.card["signals"]}
        )
        assert {"ip_match_banned", "fingerprint_match_banned", "subnet_match_banned"} <= fired, fired

        # 5. Appeal -> approved -> whitelisted and approved
        appeal = await repo.create_appeal(
            GUILD, c_id, "carol", out_c.verification["id"], "I am a real person, please review."
        )
        assert appeal is not None
        assert await repo.create_appeal(GUILD, c_id, "carol", None, "duplicate appeal text") is None
        resolved = await repo.resolve_appeal(appeal["id"], True, 555, "mod", "checked")
        assert resolved["status"] == "approved"
        appealed_row = await repo.get_verification(out_c.verification["id"])
        assert appealed_row["status"] == "approved"
        expected_clean = max(0, min(100, 100 - int(appealed_row.get("points") or 0)))
        assert appealed_row["clean_pct"] == expected_clean
        assert appealed_row["card"]["clean_pct"] == expected_clean
        assert appealed_row["card"]["verdict"] == "pass"
        assert appealed_row["card"]["security_status"] == "verified"
        assert await repo.open_appeal_for(GUILD, c_id) is None
        grants = await repo.pending_role_grants()
        assert c_id in [g["discord_id"] for g in grants]

        # 5b. Moderator approval keeps the earned clean percentage and resets the card
        e_id = old_id(5)
        review_row = await repo.create_verification(GUILD, e_id, "erin", "", "invite-a", "invite", None, 30)
        await repo.update_verification(
            review_row["id"],
            {
                "status": "review",
                "verdict": "review",
                "points": 35,
                "clean_pct": 65,
                "card": {"verdict": "review", "points": 35, "clean_pct": 65, "security_status": "review"},
            },
        )
        approved_row = await repo.approve_verification(review_row["id"], 555, "mod", "ok")
        assert approved_row is not None
        assert approved_row["status"] == "approved" and approved_row["verdict"] == "pass"
        assert approved_row["clean_pct"] == 65 and approved_row["card"]["clean_pct"] == 65
        assert approved_row["card"]["verdict"] == "pass"
        assert approved_row["card"]["security_status"] == "verified"

        # 6. Prohibited VPN/proxy connection blocks immediately (nothing stored)
        d_id = old_id(4)
        intel.flags_by_ip["198.51.100.7"] = {"vpn", "proxy"}
        out_d = await verify(d_id, "dave", "198.51.100.7", "device-dave")
        assert out_d.status == "blocked" and out_d.verdict == "block" and out_d.points == 55, out_d
        assert out_d.clean_pct == 0 and out_d.card["clean_pct"] == 0, out_d
        ip_d, _ = ip_hashes(settings.hash_pepper, "198.51.100.7")
        assert await repo.find_hash_matches(GUILD, "ip", ip_d) == []

        # 7. Audit log reads back with dict details
        audit = await repo.list_audit(GUILD, limit=50)
        actions = {a["action"] for a in audit}
        assert {
            "verification.passed",
            "verification.review_queued",
            "verification.blocked",
            "verification.alt_confirmed",
            "appeal.approved",
        } <= actions, actions
        assert all(isinstance(a["details"], dict) for a in audit)
        called = [a for a in audit if a["action"] == "verification.alt_confirmed"][0]
        assert isinstance(called["details"]["card"], dict)

        # 8. Cleanup removes expired hashes, clears expired cards, strips old audit cards
        async with repo.pool.acquire() as conn:
            await conn.execute(
                "update identity_hashes set expires_at = now() - interval '1 day' where discord_id = $1", b_id
            )
            await conn.execute("update verifications set card = '{}'::jsonb where id = $1", out_d.verification["id"])
            await conn.execute(
                "update audit_log set created_at = now() - interval '200 days' where action = 'verification.alt_confirmed'"
            )
        counts = await repo.cleanup()
        assert counts["hashes_deleted"] >= 1, counts
        assert counts["audit_cards_cleared"] >= 1, counts
        audit = await repo.list_audit(GUILD, limit=50)
        stripped = [a for a in audit if a["action"] == "verification.alt_confirmed"][0]
        assert "card" not in stripped["details"], stripped["details"]

        # 9. No raw IP or raw fingerprint anywhere in the database text dump
        async with repo.pool.acquire() as conn:
            dump = []
            for table in (
                "guilds",
                "verification_tokens",
                "verifications",
                "identity_hashes",
                "banned_accounts",
                "account_flags",
                "appeals",
                "audit_log",
            ):
                rows = await conn.fetch(f"select row_to_json(t)::text as j from {table} t")
                dump.extend(r["j"] for r in rows)
        blob = "\n".join(dump)
        for raw_value in ("203.0.113.9", "203.0.113.0", "device-alice", "device-bob", "198.51.100.7"):
            assert raw_value not in blob, raw_value

        # 10. Bundled intel files
        assert is_hosting("104.131.10.10") is True
        assert is_hosting("8.8.8.8") is False
        tor_ip = (ROOT / "vouch" / "intel" / "data" / "tor_exits.txt").read_text().splitlines()[0]
        assert is_tor(tor_ip) is True

        print("DB SMOKE OK:", json.dumps(counts))
    finally:
        await repo.close()
        server.cleanup()


if __name__ == "__main__":
    asyncio.run(main())
