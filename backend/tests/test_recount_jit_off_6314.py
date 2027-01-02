"""The block recount runs with PostgreSQL's JIT off (#6314).

With many subnets the planner's estimate for the recount passes
``jit_above_cost`` for every block, and compiling the statement took far
longer than running it, on every IPAM write. The recount turns JIT off for
its own transaction only.

The test server may have JIT off already, so each test turns it on in its
own transaction and reads the setting at the moment the sum is executed.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest
from sqlalchemy import event, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.ipam.router import _update_block_utilization
from app.models.ipam import IPBlock, IPSpace, Subnet
from app.tasks.ipam_utilization_recount import recount_utilization

# The head of ``block_subnet_contribution_sql``, in both recounts.
_BLOCK_SUM = "SUM((s.allocated_ips"


@pytest.fixture
def jit_at_block_sum() -> Iterator[list[str]]:
    """The ``jit`` setting in force each time a block sum is executed."""
    seen: list[str] = []

    def _record(conn: Connection, cursor, statement: str, *args: object) -> None:  # noqa: ANN001
        if _BLOCK_SUM in statement:
            seen.append(conn.exec_driver_sql("SELECT current_setting('jit')").scalar_one())

    event.listen(Engine, "before_cursor_execute", _record)
    try:
        yield seen
    finally:
        event.remove(Engine, "before_cursor_execute", _record)


async def _seed(db: AsyncSession) -> IPBlock:
    """A block with a child block and one /24 subnet; returns the child."""
    space = IPSpace(name=f"jit-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    parent = IPBlock(space_id=space.id, network="10.60.0.0/16", name="parent")
    db.add(parent)
    await db.flush()
    child = IPBlock(
        space_id=space.id, network="10.60.0.0/20", name="child", parent_block_id=parent.id
    )
    db.add(child)
    await db.flush()
    db.add(Subnet(space_id=space.id, block_id=child.id, network="10.60.0.0/24", total_ips=254))
    await db.commit()
    return child


async def _jit(db: AsyncSession) -> str:
    return (await db.execute(text("SELECT current_setting('jit')"))).scalar_one()


async def test_block_recount_runs_without_jit(
    db_session: AsyncSession, jit_at_block_sum: list[str]
) -> None:
    child_id = (await _seed(db_session)).id

    # One connection across the commit, as a pooled one in the app: the test
    # engine otherwise opens a new one per transaction.
    async with db_session.bind.connect() as conn, AsyncSession(bind=conn) as db:
        await db.execute(text("SET jit = on"))
        await db.commit()

        await _update_block_utilization(db, child_id)
        child = await db.get(IPBlock, child_id)

        # The block and its parent, each with JIT off.
        assert jit_at_block_sum == ["off", "off"]
        # The subnet's network and broadcast address count in the block (#2982).
        assert child is not None and child.allocated_ips == 2

        # Only for that transaction: the connection keeps its setting.
        await db.commit()
        assert await _jit(db) == "on"


async def test_hourly_recount_runs_without_jit(
    db_session: AsyncSession, jit_at_block_sum: list[str]
) -> None:
    child = await _seed(db_session)
    await db_session.execute(text("SET jit = on"))

    await recount_utilization(db_session)

    assert jit_at_block_sum == ["off"]
    await db_session.refresh(child)
    assert child.allocated_ips == 2
