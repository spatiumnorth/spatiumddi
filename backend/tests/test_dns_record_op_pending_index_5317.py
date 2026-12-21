"""The pending-ops page is served from a partial index (#5317).

``page_pending_ops`` used to walk ``ix_dns_record_op_server_created`` and test
``state`` on every heap row, so a page passed every op the server had ever
applied that was older than its first pending one. The plan is asserted here,
not the timing: the page must read ``ix_dns_record_op_server_pending`` in
queue order, with no sort over the server's history.

The plan checked is the GENERIC one, built from the very statement the page
sends. asyncpg prepares every statement, and after five executions Postgres
may switch a prepared statement to a plan that holds for any parameter value;
a partial index whose predicate is ``state = 'pending'`` is provable only from
a constant, so a bound ``state`` loses the index on the sixth poll (measured on
2.25M rows: 17 ms for five polls, then 211 ms).
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import event, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.dns import DNSRecordOp, DNSServer, DNSServerGroup
from app.services.dns.agent_config import page_pending_ops

INDEX = "ix_dns_record_op_server_pending"
# Enough history that reading it costs more than the queue, few enough rows
# that seeding stays a second or two.
APPLIED = 20_000
PENDING = 50
OTHER_PENDING = 20_000


async def _server(db: AsyncSession) -> DNSServer:
    grp = DNSServerGroup(name=f"g-{uuid.uuid4().hex[:6]}")
    db.add(grp)
    await db.flush()
    srv = DNSServer(
        group_id=grp.id,
        driver="bind9",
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
    # Statistics that know the history is there; ANALYZE in this transaction
    # counts its own uncommitted rows, and the rollback after the test drops
    # them with the rows.
    await db.execute(text("ANALYZE dns_record_op"))
    return srv


class _PageStatement:
    """Captures the page's SELECT as the driver receives it."""

    def __init__(self, db: AsyncSession) -> None:
        self.engine = db.bind.sync_engine  # type: ignore[union-attr]
        self.seen: list[tuple[str, int]] = []

    def _capture(self, conn, cursor, statement, params, context, executemany):  # type: ignore[no-untyped-def]
        if (
            statement.lstrip().upper().startswith("SELECT")
            and "FROM dns_record_op" in statement
            and "ORDER BY dns_record_op.created_at" in statement
            and "LIMIT" in statement
        ):
            self.seen.append((statement, len(params or ())))

    def __enter__(self) -> _PageStatement:
        event.listen(self.engine, "before_cursor_execute", self._capture)
        return self

    def __exit__(self, *exc: object) -> None:
        event.remove(self.engine, "before_cursor_execute", self._capture)


def _scans(node: dict[str, Any]) -> list[tuple[str, str | None]]:
    out = [(node.get("Node Type", ""), node.get("Index Name"))]
    for child in node.get("Plans", ()):
        out.extend(_scans(child))
    return out


async def _generic_plan(db: AsyncSession, statement: str, params: int) -> dict[str, Any]:
    raw = (await (await db.connection()).get_raw_connection()).driver_connection
    await raw.execute("SET LOCAL plan_cache_mode = force_generic_plan")
    await raw.execute(f"PREPARE page_5317 AS {statement}")
    try:
        args = ", ".join(["NULL"] * params)
        explained = await raw.fetchval(f"EXPLAIN (FORMAT JSON) EXECUTE page_5317({args})")
    finally:
        await raw.execute("DEALLOCATE page_5317")
    # The session's asyncpg json codec may already have decoded it.
    if isinstance(explained, str):
        explained = json.loads(explained)
    return explained[0]["Plan"]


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


async def test_generic_plan_of_the_page_reads_the_pending_index(
    db_session: AsyncSession,
) -> None:
    """The statement ``page_pending_ops`` sends, with and without the bundle
    snapshot gate, planned for any parameter values: it must scan the partial
    index (which yields ``created_at, seq, id`` order, so no sort) and never
    ``ix_dns_record_op_server_created``, which walks the applied history."""
    srv = await _seed(db_session)
    snapshot = (await db_session.execute(text("SELECT pg_current_snapshot()::text"))).scalar_one()
    with _PageStatement(db_session) as cap:
        await page_pending_ops(db_session, srv)
        await page_pending_ops(
            db_session, srv, up_to=datetime.now(UTC), visible_xacts=str(snapshot)
        )
    assert len(cap.seen) == 2, cap.seen
    for statement, params in cap.seen:
        plan = await _generic_plan(db_session, statement, params)
        scans = _scans(plan)
        dumped = json.dumps(plan, indent=1)
        assert (
            "Index Scan",
            INDEX,
        ) in scans, f"page not served from {INDEX}:\n{statement}\n{dumped}"
        assert not any(kind in ("Sort", "Incremental Sort") for kind, _ in scans), dumped
        assert not any(name == "ix_dns_record_op_server_created" for _, name in scans), dumped
