"""The pending-ops page is served from a partial index (#5317).

``page_pending_ops`` used to walk ``ix_dns_record_op_server_created`` and test
``state`` on every heap row, so a page passed every op the server had ever
applied that was older than its first pending one. The plan is asserted here,
not the timing: with a big applied history ahead of a few pending ops, the page
must use ``ix_dns_record_op_server_pending`` and never read the applied rows.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import event, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecordOp, DNSServer, DNSServerGroup
from app.services.dns.agent_config import page_pending_ops

APPLIED = 150_000
PENDING = 50
OTHER_PENDING = 100_000


async def _server(db: AsyncSession) -> DNSServer:
    grp = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.flush()
    srv = DNSServer(
        group_id=grp.id,
        driver="technitium",
        host="10.0.0.1",
        name="ddi01",
        is_primary=True,
        is_enabled=True,
        agent_id=uuid.uuid4(),
    )
    db.add(srv)
    await db.flush()
    return srv


async def _seed(db: AsyncSession) -> DNSServer:
    srv = await _server(db)
    other = await _server(db)
    base = datetime.now(UTC) - timedelta(days=2)
    # One bulk INSERT per server: applied history first (older), then the queue.
    # A second server queues far more, so ``state`` alone is not selective.
    for sid, applied, pending in ((srv.id, APPLIED, PENDING), (other.id, 0, OTHER_PENDING)):
        await db.execute(
            text(
                "INSERT INTO dns_record_op (id, server_id, zone_name, op, record, state, "
                "attempts, created_at, seq) "
                "SELECT gen_random_uuid(), :sid, 'z.example.', 'create', "
                "jsonb_build_object('name', 'h', 'type', 'A', 'value', '192.0.2.1', 'ttl', 300), "
                "CASE WHEN g <= CAST(:applied AS int) THEN 'applied' ELSE 'pending' END, 0, "
                "CAST(:base AS timestamptz) + (g * interval '1 second'), g "
                "FROM generate_series(1, CAST(:total AS int)) g"
            ),
            {"sid": sid, "applied": applied, "total": applied + pending, "base": base},
        )
    await db.execute(text("ANALYZE dns_record_op"))
    return srv


async def test_page_returns_pending_in_queued_order(db_session: AsyncSession) -> None:
    srv = await _seed(db_session)
    page, remaining = await page_pending_ops(db_session, srv)
    assert remaining == 0
    assert len(page) == PENDING  # under the batch size
    ops = (
        (
            await db_session.execute(
                select(DNSRecordOp).where(DNSRecordOp.id.in_([uuid.UUID(p["op_id"]) for p in page]))
            )
        )
        .scalars()
        .all()
    )
    by_id = {str(o.id): o for o in ops}
    seqs = [by_id[p["op_id"]].seq for p in page]
    assert seqs == sorted(seqs) and seqs[0] == APPLIED + 1


async def test_page_plan_uses_pending_index_and_skips_applied(
    db_session: AsyncSession,
) -> None:
    srv = await _seed(db_session)
    # The statement ``page_pending_ops`` issues, with the same WHERE and ORDER BY.
    rows = (
        await db_session.execute(
            text(
                "EXPLAIN (ANALYZE, FORMAT TEXT) SELECT * FROM dns_record_op "
                "WHERE server_id = :sid AND state = 'pending' "
                "AND (next_attempt_at IS NULL OR next_attempt_at <= now()) "
                "ORDER BY created_at, seq, id LIMIT 5000"
            ),
            {"sid": srv.id},
        )
    ).all()
    plan = "\n".join(r[0] for r in rows)
    assert "ix_dns_record_op_server_pending" in plan, plan
    assert "Sort" not in plan, plan  # the index already yields (created_at, seq, id)
    assert "Rows Removed by Filter" not in plan or "Rows Removed by Filter: 0" in plan, plan


async def test_page_query_spells_state_as_a_literal(db_session: AsyncSession) -> None:
    """A bound ``state`` never proves the partial index's predicate in a generic plan."""
    srv = await _seed(db_session)
    seen: list[str] = []

    def _capture(conn, cursor, statement, params, context, executemany):  # type: ignore[no-untyped-def]
        if "FROM dns_record_op" in statement and "ORDER BY" in statement:
            seen.append(statement)

    engine = db_session.bind.sync_engine  # type: ignore[union-attr]
    event.listen(engine, "before_cursor_execute", _capture)
    try:
        await page_pending_ops(db_session, srv)
    finally:
        event.remove(engine, "before_cursor_execute", _capture)
    assert seen, "page query not captured"
    assert "dns_record_op.state = 'pending'" in seen[0], seen[0]
