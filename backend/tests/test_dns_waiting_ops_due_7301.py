"""#7301 — once a hosted zone is taken, the changes waiting on it go out at once.

Only the given-up (``failed``) changes were queued again; one still ``pending``
kept the pause the earlier attempts gave it, up to 15 minutes.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecordOp, DNSZone
from app.services.dns import record_ops

from .dns_hosted_stand_ins import install
from .test_dns_hosted_existing_zone_7080 import ZONE, _empty, _group

pytestmark = pytest.mark.asyncio


def _waiting(zone: DNSZone, server_id: object, op: str, name: str, attempts: int) -> DNSRecordOp:
    return DNSRecordOp(
        zone_id=zone.id,
        zone_name=zone.name,
        server_id=server_id,
        op=op,
        record={"name": name, "type": "A", "value": "192.0.2.5", "ttl": 300},
        state="pending",
        attempts=attempts,
        next_attempt_at=datetime.now(UTC) + timedelta(minutes=15),
    )


@pytest.mark.parametrize("driver", ["digitalocean", "linode", "vultr"])
async def test_waiting_changes_go_out_when_the_zone_is_taken(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    world = install(monkeypatch, driver)
    _empty(world, driver)
    grp, srv = await _group(db_session, driver)
    # Still owed to the provider: the sweep's create pass takes it.
    zone = DNSZone(
        group_id=grp.id,
        name=ZONE,
        zone_type="primary",
        kind="forward",
        agentless_create_due_at=datetime.now(UTC) - timedelta(minutes=1),
    )
    db_session.add(zone)
    await db_session.commit()
    ops = []
    # One commit each: the order they were queued in is the order they go.
    for op, name in [("create", "gone"), ("create", "kept"), ("delete", "gone")]:
        row = _waiting(zone, srv.id, op, name, attempts=3)
        db_session.add(row)
        await db_session.commit()
        ops.append(row)
    fresh = _waiting(zone, srv.id, "create", "fresh", attempts=0)
    db_session.add(fresh)
    await db_session.commit()

    await record_ops.apply_pending_agentless_ops(db_session)

    for row in [*ops, fresh]:
        await db_session.refresh(row)
    assert [row.state for row in ops] == ["applied"] * 3, [row.last_error for row in ops]
    names = {n[0] for n in world.names(ZONE)}
    assert "kept" in names and "gone" not in names
    # A change that was never tried keeps the grace of its own dispatch.
    assert fresh.state == "pending" and fresh.next_attempt_at is not None
