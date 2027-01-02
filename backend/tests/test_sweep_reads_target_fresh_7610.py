"""#7610 — a regular sync reads each target just before it syncs it.

A sweep loaded its rows at the start and got the same objects back from
``db.get``, so what an operator saved while an earlier target was being synced
was not seen: a target switched off meanwhile was still asked, with its old
settings.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from sqlalchemy import delete, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from tests.test_sync_sweep_rollback import (
    _SWEEPS,
    _make_space,
    _platform_settings,
    _sweep_targets,
)

TASKS = Path(__file__).resolve().parents[1] / "app" / "tasks"


class _Summary:
    ok = True
    error = None


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["switched_off", "deleted", "changed"])
@pytest.mark.parametrize("sweep", _SWEEPS)
async def test_a_target_saved_meanwhile_is_read_again(
    db_session: AsyncSession, sweep: str, change: str
) -> None:
    space = await _make_space(db_session)
    module, reconcile_path, flag, factory = _sweep_targets(space.id)[sweep]
    await _platform_settings(db_session, **{flag: True})
    a, b = factory(), factory()
    db_session.add_all([a, b])
    await db_session.commit()
    model, ids = type(a), {a.id, b.id}
    operator = async_sessionmaker(db_session.bind, expire_on_commit=False)
    seen: list[tuple[object, int]] = []

    async def _fake_reconcile(db: AsyncSession, target):  # noqa: ANN001, ARG001
        seen.append((target.id, target.sync_interval_seconds))
        if len(seen) == 1:
            (other,) = ids - {target.id}
            async with operator() as theirs:
                where = model.id == other
                if change == "deleted":
                    await theirs.execute(delete(model).where(where))
                else:
                    values = (
                        {"enabled": False}
                        if change == "switched_off"
                        else {"sync_interval_seconds": 777}
                    )
                    await theirs.execute(update(model).where(where).values(**values))
                await theirs.commit()
        return _Summary()

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(reconcile_path, _fake_reconcile)
        result = await module._run_sweep()

    assert result["errors"] == 0, result
    if change == "changed":
        assert [interval for _, interval in seen][1:] == [777]
    else:
        assert len(seen) == 1, seen


def test_every_sweep_reads_its_target_again() -> None:
    """A new integration's sweep cannot miss it."""
    stale: list[str] = []
    checked = 0
    for path in sorted(TASKS.glob("*_sync.py")):
        # Not an integration's regular sync: a block push takes its turn per
        # target in the reconciler, where its switch is checked.
        if path.name == "block_sync.py":
            continue
        for function in ast.walk(ast.parse(path.read_text())):
            if not (isinstance(function, ast.AsyncFunctionDef) and function.name == "_run_sweep"):
                continue
            for loop in ast.walk(function):
                if not isinstance(loop, ast.For):
                    continue
                for call in ast.walk(loop):
                    if not (
                        isinstance(call, ast.Call)
                        and ast.unparse(call.func) == "db.get"
                        and isinstance(call.args[1], ast.Name)
                        and isinstance(loop.target, ast.Name)
                        and call.args[1].id == loop.target.id
                    ):
                        continue
                    checked += 1
                    if not any(k.arg == "populate_existing" for k in call.keywords):
                        stale.append(f"{path.name}:{call.lineno}")
    assert checked >= len(_SWEEPS)
    assert not stale, f"db.get in a sweep without populate_existing: {stale}"


@pytest.mark.asyncio
async def test_the_token_expiry_refresh_leaves_a_switched_off_tenant_alone(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.core.crypto import encrypt_str  # noqa: PLC0415
    from app.models.tailscale import TailscaleTenant  # noqa: PLC0415
    from app.tasks import tailscale_sync  # noqa: PLC0415

    space = await _make_space(db_session)
    _, _, _, factory = _sweep_targets(space.id)["tailscale"]
    a, b = factory(), factory()
    for tenant in (a, b):
        tenant.api_key_encrypted = encrypt_str("tskey-example")
    db_session.add_all([a, b])
    await db_session.commit()
    operator = async_sessionmaker(db_session.bind, expire_on_commit=False)
    asked: list[str] = []

    async def _enabled(db: AsyncSession, module_id: str) -> bool:  # noqa: ARG001
        return True

    async def _fetch(*, api_key: str, tailnet: str):  # noqa: ANN202, ARG001
        asked.append(tailnet)
        async with operator() as theirs:
            await theirs.execute(update(TailscaleTenant).values(enabled=False))
            await theirs.commit()

        class _Read:
            ok = False
            note = "not answered"

        return _Read()

    monkeypatch.setattr(tailscale_sync, "is_module_enabled", _enabled)
    monkeypatch.setattr("app.services.tailscale.token_expiry.fetch_token_expiry", _fetch)
    async with operator() as db:
        await tailscale_sync.refresh_token_expiry(db)
    assert len(asked) == 1
