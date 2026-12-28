from __future__ import annotations

import asyncio
import uuid

from vouch.db import Repository


class _CapturePool:
    def __init__(self) -> None:
        self.sql = ""
        self.args: tuple = ()

    async def fetchrow(self, sql, *args):
        self.sql = sql
        self.args = args
        return {
            "id": args[-1],
            "alt_decision": args[0],
            "alt_confidence": args[1],
            "alt_risk": args[2],
            "alt_evidence": args[3],
        }


def test_update_verification_persists_anti_alt_fields():
    pool = _CapturePool()
    repo = Repository(pool)  # type: ignore[arg-type]
    vid = uuid.uuid4()
    evidence = [{"category": "device", "confidence": 0.8}]
    row = asyncio.run(
        repo.update_verification(
            vid,
            {
                "alt_decision": "SUSPICIOUS",
                "alt_confidence": 0.42,
                "alt_risk": 18,
                "alt_evidence": evidence,
                "status": "review",
            },
        )
    )
    assert row["alt_decision"] == "SUSPICIOUS"
    for column in ("alt_decision", "alt_confidence", "alt_risk", "alt_evidence"):
        assert f"{column} = $" in pool.sql
    assert "alt_decision" in pool.sql
    assert pool.args[-1] == vid
    assert evidence in pool.args
