"""Integration mirrors leave a locked IPAM address alone (#3361).

A reconciler adopts an operator row at an address it mirrors: it stamps its
ownership FK, after which the next sync may rewrite, re-parent or delete it,
and a mirror-owned row cannot be locked. So a row under a lock is never
adopted; the sync names it in its warnings as skipped (locked).
"""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPAddress
from tests.test_integration_space_scoping import _ADDR, _CASES, _setup

pytestmark = pytest.mark.asyncio

_ADOPTING = [k for k in _CASES if k != "paloalto"]  # the firewall mirror adopts nothing


@pytest.mark.parametrize("kind", _ADOPTING)
@pytest.mark.parametrize("level", ["edit", "delete"])
async def test_locked_operator_row_is_not_adopted(
    db_session: AsyncSession, kind: str, level: str
) -> None:
    fk, run = _CASES[kind]
    target, _, mirror_subnet = await _setup(db_session, kind)
    operator = IPAddress(
        subnet_id=mirror_subnet.id,
        address=_ADDR,
        status="allocated",
        hostname="keep",
        lock_level=level,
        locked_by="alice",
        lock_reason="change freeze",
    )
    db_session.add(operator)
    await db_session.commit()

    summary = await run(db_session, target, [_ADDR])
    await db_session.commit()
    row = await db_session.get(IPAddress, operator.id, populate_existing=True)
    assert row is not None
    assert getattr(row, fk) is None
    assert row.user_modified_at is None
    assert (row.hostname, row.status, row.subnet_id) == ("keep", "allocated", mirror_subnet.id)
    assert any(_ADDR in w and "locked" in w for w in summary.warnings), summary.warnings
