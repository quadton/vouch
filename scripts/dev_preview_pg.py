"""Local dev helper: start a throwaway PostgreSQL, migrate, seed a demo guild."""
import asyncio
import datetime as dt
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pgserver  # type: ignore

DATA = Path("/tmp/vouch-preview-pg")
if DATA.exists():
    shutil.rmtree(DATA, ignore_errors=True)
server = pgserver.get_server(str(DATA), cleanup_mode="stop")
URI = server.get_uri()
SESSION_SECRET = "local-dev-session-secret-change-me"


async def setup() -> None:
    from vouch.crypto import token_hash
    from vouch.db import Repository

    repo = await Repository.connect(URI)
    await repo.run_migrations()
    await repo.ensure_guild(1001, "Vouch Demo Server")
    await repo.update_guild(1001, {"verified_role_id": 4242, "verification_channel_id": 4343, "log_channel_id": 4444})
    await repo.create_token(
        token_hash(SESSION_SECRET, "demo-token-1234567890"),
        1001,
        123456789012345678,
        "demo-invite",
        "invite",
        dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1),
    )
    await repo.add_audit(1001, None, "vouch", "guild.registered", "guild", "1001", {"demo": True})
    await repo.close()


asyncio.run(setup())
Path("/tmp/vouch-preview-db.uri").write_text(URI)
print("PG_READY", URI, flush=True)
while True:
    time.sleep(3600)
