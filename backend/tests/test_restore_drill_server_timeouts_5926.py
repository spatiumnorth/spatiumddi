"""#5926: a short server idle timeout must not free a live drill's lock.

The lock connection sat "idle in transaction" for the whole drill, so
``idle_in_transaction_session_timeout`` ended it mid-drill. The drill's live
session did the same and then could not save the verdict. Both are run here
with timeouts of half a second against phases that outlast them.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.config import settings
from app.models.backup import BackupTarget, RestoreDrill
from app.services.backup import drill as drill_mod
from app.services.backup.drill import (
    PASS,
    Assertion,
    DrillOutcome,
    _close_maintenance,
    _connect_maintenance,
    _scratch_lock_key,
    run_drill_for_target,
)
from tests.test_restore_drills import _REAL_LOCK, _wire_drill

_SHORT_MS = "500"
_LONGER_THAN_THAT = 2.0


def _short_timeouts(monkeypatch: pytest.MonkeyPatch, setting: str) -> None:
    """Every connection the drill opens starts with ``setting`` at half a
    second, as on a server configured that way."""

    def _engine(url: str, **kwargs: Any) -> Any:
        return create_async_engine(
            url, connect_args={"server_settings": {setting: _SHORT_MS}}, **kwargs
        )

    monkeypatch.setattr(drill_mod, "create_async_engine", _engine)


async def _lock_is_free(name: str) -> bool:
    engine, conn = await _connect_maintenance(str(settings.database_url))
    try:
        got = await conn.execute(
            text("SELECT pg_try_advisory_lock(CAST(:k AS bigint))"),
            {"k": _scratch_lock_key(name)},
        )
        return bool(got.scalar())
    finally:
        await _close_maintenance(engine, conn)


@pytest.mark.asyncio
@pytest.mark.parametrize("setting", ["idle_in_transaction_session_timeout", "idle_session_timeout"])
async def test_lock_holds_for_the_whole_drill(
    monkeypatch: pytest.MonkeyPatch, setting: str
) -> None:
    _wire_drill(monkeypatch, assertions=[Assertion("audit_chain_intact", PASS, "ok")])
    monkeypatch.setattr(drill_mod, "_acquire_scratch_lock", _REAL_LOCK)
    free: list[bool] = []

    async def _slow_replay(*_a: Any, scratch_db: str, **_k: Any) -> None:
        await asyncio.sleep(_LONGER_THAN_THAT)
        free.append(await _lock_is_free(scratch_db))

    monkeypatch.setattr(drill_mod, "_replay_into_scratch", _slow_replay)
    _short_timeouts(monkeypatch, setting)

    target = BackupTarget(name="t", kind="local_volume", config={}, passphrase_encrypted=b"x")
    outcome = await drill_mod._execute(target, live_db_url=str(settings.database_url))

    assert outcome.state == "passed", outcome.error
    assert free == [False]


@pytest.mark.asyncio
async def test_verdict_is_saved_after_a_drill_longer_than_the_timeout(
    monkeypatch: pytest.MonkeyPatch, db_session: AsyncSession
) -> None:
    async def _slow_drill(_target: BackupTarget, *, live_db_url: str) -> DrillOutcome:
        await asyncio.sleep(_LONGER_THAN_THAT)
        return DrillOutcome(state="passed")

    monkeypatch.setattr(drill_mod, "_execute", _slow_drill)
    name = f"t-{uuid.uuid4().hex[:8]}"
    db_session.add(
        BackupTarget(name=name, kind="local_volume", config={}, passphrase_encrypted=b"x")
    )
    await db_session.commit()

    engine = create_async_engine(
        str(settings.database_url),
        poolclass=NullPool,
        connect_args={"server_settings": {"idle_in_transaction_session_timeout": _SHORT_MS}},
    )
    try:
        maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        async with maker() as db:
            target = (
                await db.execute(select(BackupTarget).where(BackupTarget.name == name))
            ).scalar_one()
            drill = await run_drill_for_target(db, target=target)
            await db.commit()

        db_session.expire_all()
        saved = await db_session.get(RestoreDrill, drill.id)
        assert saved is not None and saved.state == "passed"
    finally:
        await engine.dispose()
        await db_session.execute(delete(BackupTarget).where(BackupTarget.name == name))
        await db_session.commit()


@pytest.mark.asyncio
async def test_a_failed_setup_closes_the_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    """``engine.dispose`` does not close a connection that is checked out."""
    closed: list[str] = []

    class _Conn:
        async def execute(self, *_a: Any, **_k: Any) -> None:
            raise RuntimeError("boom")

        async def close(self) -> None:
            closed.append("conn")

    class _Engine:
        async def connect(self) -> _Conn:
            return _Conn()

        async def dispose(self) -> None:
            closed.append("engine")

    monkeypatch.setattr(drill_mod, "create_async_engine", lambda *_a, **_k: _Engine())
    with pytest.raises(drill_mod.DrillError, match="boom"):
        await _connect_maintenance(str(settings.database_url))
    assert closed == ["conn", "engine"]
