"""#5526 — the data migration folds mis-cased / empty pool types back."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dhcp import DHCPPool, DHCPScope, DHCPServerGroup
from app.models.ipam import IPBlock, IPSpace, Subnet

_PATH = (
    Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "d5e7a2c94b16_dhcp_pool_type_normalise.py"
)


@pytest.mark.asyncio
async def test_migration_normalises_case_and_empty_leaves_unknown(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    space = IPSpace(name="s5526", description="")
    db_session.add(space)
    await db_session.flush()
    block = IPBlock(space_id=space.id, network="10.73.0.0/24", name="b")
    db_session.add(block)
    await db_session.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network="10.73.0.0/24", name="s")
    group = DHCPServerGroup(name="g5526")
    db_session.add_all([subnet, group])
    await db_session.flush()
    scope = DHCPScope(group_id=group.id, subnet_id=subnet.id, name="sc", lease_time=3600)
    db_session.add(scope)
    await db_session.flush()
    types = ["Dynamic", " EXCLUDED ", "", "xdj13-not-a-type", "reserved"]
    pools = [
        DHCPPool(
            scope_id=scope.id, start_ip=f"10.73.0.{i + 1}", end_ip=f"10.73.0.{i + 1}", pool_type=t
        )
        for i, t in enumerate(types)
    ]
    db_session.add_all(pools)
    await db_session.flush()

    spec = importlib.util.spec_from_file_location("mig5526", _PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # Run the migration's statements through op.execute against this session.
    # ``mod.op`` is the one global alembic.op module: monkeypatch puts execute
    # back, or every migration a later test runs would do nothing.
    stmts: list[str] = []
    monkeypatch.setattr(mod.op, "execute", stmts.append)
    mod.upgrade()
    for s in stmts:
        await db_session.execute(text(s))

    got = (
        (
            await db_session.execute(
                text("SELECT pool_type FROM dhcp_pool WHERE scope_id = :s ORDER BY start_ip"),
                {"s": scope.id},
            )
        )
        .scalars()
        .all()
    )
    assert got == ["dynamic", "excluded", "dynamic", "xdj13-not-a-type", "reserved"]
